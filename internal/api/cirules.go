package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// CI trust rules: which GitHub Actions runs may deploy which of an
// organisation's apps (Deploy from Git, Part A). Anyone holding org.read
// reads them (a rule carries no secret, and deployers should see what
// deploys their apps); a person holding ci.manage at organisation scope
// writes them, each write proved with a current authenticator code
// (Ruling 7). An agent never writes one, and an integration token never
// holds ci.manage.

// repoLookupTimeout bounds the repository lookup at a rule's creation.
const repoLookupTimeout = 5 * time.Second

var (
	// errCodeRequired refuses a rule write without a current
	// authenticator code of the caller's own account: none given, a wrong
	// one, one already used, or a caller with no account (the legacy
	// owner, an integration token).
	errCodeRequired = serviceErr(KindForbidden, "forbidden: a current authenticator code is required")
	// errCodeLocked refuses a code while the account is locked by wrong
	// codes or sign-ins, the code itself unchecked.
	errCodeLocked = serviceErr(KindForbidden, "forbidden: too many wrong codes; try again in 15 minutes")
	// errCIRuleChanged refuses an update whose rule changed (a CI deploy
	// pinned it, another person wrote it) after the update read it: what
	// the update kept or replaced was decided on the version read.
	errCIRuleChanged = serviceErr(KindConflict, "the rule changed meanwhile; try again")
)

// checkCode proves the person a acts for holds their authenticator: code
// is a current code of a's own account, checked as Reauthenticate checks
// one (useCode: never accepted twice), counted against the account's
// sign-in lock, so five wrong codes lock it as five wrong sign-ins do. No
// code at all is refused before anything is counted. An actor with no
// account, an agent or a CI deploy is refused. The code reaches no log,
// error or audit entry.
func (s *Service) checkCode(ctx context.Context, a Actor, code string) error {
	if a.Account == "" || a.IsAgent() || a.IsCI() || code == "" {
		return errCodeRequired
	}
	acc, err := s.st.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) {
		return errCodeRequired
	}
	if err != nil {
		return fmt.Errorf("api: authenticator code: %w", err)
	}
	now := s.now()
	n, ok, err := s.reserve(ctx, accountKey(ctx, acc.ID), now, accountLockAfter)
	if err != nil {
		return err
	}
	if !ok {
		return errCodeLocked
	}
	good := false
	if acc.TOTP == totpConfirmed {
		if good, err = s.useCode(ctx, acc, code, now); err != nil {
			return err
		}
	}
	if !good {
		if err := s.failed(ctx, acc, n, now); err != nil {
			return err
		}
		return errCodeRequired
	}
	return nil
}

// ruleCode is checkCode for a rule write op ("create", "update",
// "delete") on the rule named target (id, "" for a creation): a refusal is
// audited ci.rule.refused with its reason ("code": none, a wrong or used
// one, or no account to hold one; "locked": the account is locked), never
// the code.
func (s *Service) ruleCode(ctx context.Context, sc *store.Scoped, a Actor, op, target, id, code string) error {
	err := s.checkCode(ctx, a, code)
	reason := ""
	switch {
	case errors.Is(err, errCodeRequired):
		reason = "code"
	case errors.Is(err, errCodeLocked):
		reason = "locked"
	default:
		return err
	}
	data := map[string]any{"reason": reason, "op": op}
	if id != "" {
		data["id"] = id
	}
	if _, aerr := s.log.With(sc).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "ci.rule.refused", Target: target,
		Data: data}); aerr != nil {
		return fmt.Errorf("api: audit CI rule refusal: %w", aerr)
	}
	return err
}

// ciAudience is the aud a CI deploy's OIDC token must carry:
// https://<public.hostname>/ci, with the default organisation's public
// hostname (a server setting), or "" while the public entry is off or has
// no hostname, when every CI deploy is refused (Ruling 17).
func (s *Service) ciAudience(ctx context.Context) (string, error) {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		return "", err
	}
	h := hostname.Canonical(snap.Public.Hostname)
	if snap.Public.Mode == settings.PublicOff || h == "" {
		return "", nil
	}
	return "https://" + h + "/ci", nil
}

func newCIRuleID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cr-" + hex.EncodeToString(b), nil
}

// ciRuleNotFound answers an id no rule of the caller's organisation has:
// one that does not exist and another organisation's alike.
func ciRuleNotFound(id string) error { return serviceErr(KindNotFound, "no CI rule %q", id) }

// ciRuleOf is req as a rule of sc's organisation, its app names turned
// into ids, with the defaults taken and validated (ciauth.ValidateRule).
// Its id, pin and bookkeeping are the caller's.
func (s *Service) ciRuleOf(ctx context.Context, sc *store.Scoped, req CIRuleRequest) (store.CIRule, error) {
	var ids []string
	for _, name := range req.Apps {
		id, err := sc.AppIDByName(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return store.CIRule{}, serviceErr(KindInvalid, "apps: no app %q in this organisation", name)
		}
		if err != nil {
			return store.CIRule{}, err
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	r := ciauth.WithDefaults(store.CIRule{
		Name: req.Name, Repository: req.Repository, RepositoryID: req.RepositoryID, OwnerID: req.OwnerID,
		Refs: req.Refs, Workflow: req.Workflow, Environment: req.Environment,
		JobWorkflowRef: req.JobWorkflowRef, JobWorkflowSHA: req.JobWorkflowSHA, Events: req.Events,
		SelfHosted: req.SelfHosted, AllApps: req.AllApps, AppIDs: ids, Mode: req.Mode,
		ImageSources: req.ImageSources, MaxPerHour: req.MaxPerHour, ExpiresAt: req.ExpiresAt,
	})
	if err := ciauth.ValidateRule(r); err != nil {
		return store.CIRule{}, serviceErr(KindInvalid, "%s", err.Error())
	}
	if !r.ExpiresAt.IsZero() && !r.ExpiresAt.After(s.now()) {
		return store.CIRule{}, serviceErr(KindInvalid, "expires_at: it is in the past")
	}
	return r, nil
}

// lookupRepoIDs asks GitHub for r's repository's IDs (Ruling 9): a public
// one's are returned with found; a private one (GitHub's 404) is not
// found. Any other answer is the refusal that asks for the IDs; the code
// the request gave is spent by then, so it also asks for a fresh one.
func (s *Service) lookupRepoIDs(ctx context.Context, r store.CIRule) (repoID, ownerID string, found bool, err error) {
	repoID, ownerID, found, err = s.github.RepoIDs(ctx, r.Repository)
	if err != nil {
		log.Printf("sheerglassd: api: CI rule %s: GitHub repository lookup: %v", r.Name, err)
		return "", "", false, serviceErr(KindUnavailable,
			"GitHub could not be asked for %s's IDs; give --repo-id and --owner-id, or try again; "+
				"use a fresh authenticator code", r.Repository)
	}
	return repoID, ownerID, found, nil
}

// ciAppNames is every app of sc by id.
func ciAppNames(ctx context.Context, sc *store.Scoped) (map[string]string, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(apps))
	for _, a := range apps {
		names[a.ID] = a.Name
	}
	return names, nil
}

// ruleAppNames are r's apps by name, sorted; an app gone is left out.
func ruleAppNames(r store.CIRule, names map[string]string) []string {
	out := []string{}
	for _, id := range r.AppIDs {
		if n, ok := names[id]; ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// orEmpty is l, or an empty list for nil (shown as [], not null).
func orEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func ciRuleView(r store.CIRule, names map[string]string, aud string) CIRuleView {
	return CIRuleView{
		ID: r.ID, Name: r.Name, Version: r.Version, Repository: r.Repository, RepositoryID: r.RepositoryID, OwnerID: r.OwnerID,
		Pinned: r.RepositoryID != "" && r.OwnerID != "", Refs: orEmpty(r.Refs), Workflow: r.Workflow, Environment: r.Environment,
		JobWorkflowRef: r.JobWorkflowRef, JobWorkflowSHA: r.JobWorkflowSHA, Events: orEmpty(r.Events), SelfHosted: r.SelfHosted,
		AllApps: r.AllApps, Apps: ruleAppNames(r, names), Mode: r.Mode, ImageSources: orEmpty(r.ImageSources),
		MaxPerHour: r.MaxPerHour, ExpiresAt: r.ExpiresAt, Enabled: r.Enabled, DisabledReason: r.DisabledReason,
		CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, LastUsedAt: r.LastUsedAt, Audience: aud,
	}
}

// ciRuleData is every field of r, for its ci.rule.* audit entries.
func ciRuleData(r store.CIRule, names map[string]string) map[string]any {
	expires := ""
	if !r.ExpiresAt.IsZero() {
		expires = r.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"id": r.ID, "name": r.Name, "version": r.Version, "repository": r.Repository,
		"repository_id": r.RepositoryID, "owner_id": r.OwnerID, "pinned": r.RepositoryID != "" && r.OwnerID != "",
		"refs": orEmpty(r.Refs), "workflow": r.Workflow, "environment": r.Environment,
		"job_workflow_ref": r.JobWorkflowRef, "job_workflow_sha": r.JobWorkflowSHA, "events": orEmpty(r.Events),
		"self_hosted": r.SelfHosted, "all_apps": r.AllApps, "apps": ruleAppNames(r, names), "app_ids": orEmpty(r.AppIDs),
		"mode": r.Mode, "image_sources": orEmpty(r.ImageSources), "max_per_hour": r.MaxPerHour, "expires_at": expires,
		"enabled": r.Enabled, "disabled_reason": r.DisabledReason,
	}
}

// ciRulesScope is the handle a rule call reads and writes through: a's
// organisation, every app, admitted by perm at organisation scope.
func (s *Service) ciRulesScope(ctx context.Context, a Actor, perm authz.Permission) (*store.Scoped, error) {
	if err := needPerm(a, perm); err != nil {
		return nil, err
	}
	return s.scope(ctx, a, perm)
}

// views are rules as the API shows them.
func (s *Service) ciRuleViews(ctx context.Context, sc *store.Scoped, rules ...store.CIRule) ([]CIRuleView, error) {
	names, err := ciAppNames(ctx, sc)
	if err != nil {
		return nil, err
	}
	aud, err := s.ciAudience(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CIRuleView, 0, len(rules))
	for _, r := range rules {
		out = append(out, ciRuleView(r, names, aud))
	}
	return out, nil
}

// CIRules lists a's organisation's trust rules, in name order (the order
// they are tried in).
func (s *Service) CIRules(ctx context.Context, a Actor) ([]CIRuleView, error) {
	sc, err := s.ciRulesScope(ctx, a, authz.OrgRead)
	if err != nil {
		return nil, err
	}
	rules, err := sc.CIRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: CI rules: %w", err)
	}
	return s.ciRuleViews(ctx, sc, rules...)
}

// CIRule is one of a's organisation's trust rules; an id it has not is
// not found, another organisation's alike.
func (s *Service) CIRule(ctx context.Context, a Actor, id string) (CIRuleView, error) {
	sc, err := s.ciRulesScope(ctx, a, authz.OrgRead)
	if err != nil {
		return CIRuleView{}, err
	}
	r, err := sc.CIRule(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return CIRuleView{}, ciRuleNotFound(id)
	}
	if err != nil {
		return CIRuleView{}, fmt.Errorf("api: CI rule: %w", err)
	}
	vs, err := s.ciRuleViews(ctx, sc, r)
	if err != nil {
		return CIRuleView{}, err
	}
	return vs[0], nil
}

// CIWorkflow is the GitHub Actions workflow template of a's
// organisation's trust rule id (Ruling 16): on a push to the rule's first
// branch, in its environment, it builds each build service of the rule's
// first app (by name; an all-apps rule's first app of the organisation)
// as the stored spec has it, pushes it to the organisation's registry and
// deploys it by digest with the SheerGlass Action, pinned by this
// server's commit. It reads like CIRule (org.read); a rule the template
// cannot be written for is refused, saying why.
func (s *Service) CIWorkflow(ctx context.Context, a Actor, id string) (string, error) {
	sc, err := s.ciRulesScope(ctx, a, authz.OrgRead)
	if err != nil {
		return "", err
	}
	r, err := sc.CIRule(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return "", ciRuleNotFound(id)
	}
	if err != nil {
		return "", fmt.Errorf("api: CI rule: %w", err)
	}
	var branch string
	for _, ref := range r.Refs {
		if b, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
			branch = b
			break
		}
	}
	if branch == "" {
		return "", serviceErr(KindInvalid, "rule %s allows no branch: the workflow template deploys on a push to a branch", r.Name)
	}
	names, err := ciAppNames(ctx, sc)
	if err != nil {
		return "", err
	}
	apps := ruleAppNames(r, names)
	if r.AllApps {
		apps = slices.Sorted(maps.Values(names))
	}
	if len(apps) == 0 {
		return "", serviceErr(KindInvalid, "rule %s names no app that exists", r.Name)
	}
	app := apps[0]
	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return "", serviceErr(KindInvalid, "app %s has no spec yet: deploy it once, then ask for the template", app)
	}
	if err != nil {
		return "", fmt.Errorf("api: the spec of app %s: %w", app, err)
	}
	sp, err := spec.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("api: the stored spec of app %s: %w", app, err)
	}
	var builds []ciauth.WorkflowBuild
	for _, name := range slices.Sorted(maps.Keys(sp.Services)) {
		if b := sp.Services[name].Build; b != nil {
			dockerfile := b.Dockerfile
			if b.DockerfileInline != "" {
				dockerfile = ""
			}
			// The spec is stored as people or a repo wrote it: a context
			// or Dockerfile goes into the template only as a clean path
			// in the repo (no URL, no expression text, nothing above it).
			if !ciauth.CleanRepoPath(b.Context) {
				return "", serviceErr(KindInvalid, "service %s of app %s builds from a context that is not a clean path in the repo: the workflow template writes only those", name, app)
			}
			if dockerfile != "" && !ciauth.CleanDockerfile(b.Context, dockerfile) {
				return "", serviceErr(KindInvalid, "service %s of app %s names a Dockerfile that is not a clean path in the repo: the workflow template writes only those", name, app)
			}
			builds = append(builds, ciauth.WorkflowBuild{Service: name, Context: b.Context, Dockerfile: dockerfile})
		}
	}
	if len(builds) == 0 {
		return "", serviceErr(KindInvalid, "app %s has no build service: the workflow template builds images", app)
	}
	aud, err := s.ciAudience(ctx)
	if err != nil {
		return "", err
	}
	if aud == "" {
		return "", serviceErr(KindInvalid, "CI deploys need the public entry: set public.mode and public.hostname")
	}
	snap, err := s.snapshot(ctx, sc.Org())
	if err != nil {
		return "", err
	}
	if snap.Registry == "" {
		return "", serviceErr(KindInvalid, "the organisation has no registry setting: set registry first")
	}
	ref, dev := actionRef()
	text, err := ciauth.Workflow(ciauth.WorkflowInput{
		Server: strings.TrimSuffix(aud, "/ci"), OrgID: sc.Org(), App: app, Branch: branch, Environment: r.Environment,
		Registry: snap.Registry, WorkflowPath: r.Workflow, Builds: builds, ActionRef: ref, Version: s.version, Dev: dev,
	})
	if err != nil {
		return "", serviceErr(KindInvalid, "rule %s: %v", r.Name, err)
	}
	return text, nil
}

// actionRef is ciauth.ActionRef, a variable so a test can stand in a
// release's or a modified tree's reference.
var actionRef = ciauth.ActionRef

// ciRuleNameTaken refuses name when another rule of sc's organisation
// than id holds it: before the code is spent (the store checks again).
func ciRuleNameTaken(ctx context.Context, sc *store.Scoped, name, id string) error {
	rules, err := sc.CIRules(ctx)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Name == name && r.ID != id {
			return errCIRuleNameTaken(name)
		}
	}
	return nil
}

func errCIRuleNameTaken(name string) error {
	return serviceErr(KindConflict, "a CI rule named %q already exists", name)
}

// CreateCIRule creates a trust rule in a's organisation, enabled. It needs
// ci.manage at organisation scope and req.Code, a current authenticator
// code of a's own account; an agent is refused whatever it holds. With no
// IDs given, GitHub is asked for the repository's (Ruling 9): a public
// one's pin the rule; a private one leaves it unpinned (its first matching
// token pins it), which the view's Pinned says; GitHub not answering
// refuses the rule. Audited ci.rule.create with every field, never the
// code.
func (s *Service) CreateCIRule(ctx context.Context, a Actor, req CIRuleRequest) (CIRuleView, error) {
	if err := refuseAgent(a, "CreateCIRule"); err != nil {
		return CIRuleView{}, err
	}
	ctx = a.with(ctx)
	sc, err := s.ciRulesScope(ctx, a, authz.CIManage)
	if err != nil {
		return CIRuleView{}, err
	}
	r, err := s.ciRuleOf(ctx, sc, req)
	if err != nil {
		return CIRuleView{}, err
	}
	if err := ciRuleNameTaken(ctx, sc, r.Name, ""); err != nil {
		return CIRuleView{}, err
	}
	if err := s.ruleCode(ctx, sc, a, "create", r.Name, "", req.Code); err != nil {
		return CIRuleView{}, err
	}
	if r.RepositoryID == "" {
		repoID, ownerID, found, err := s.lookupRepoIDs(ctx, r)
		if err != nil {
			return CIRuleView{}, err
		}
		if found {
			r.RepositoryID, r.OwnerID = repoID, ownerID
		}
	}
	if r.ID, err = newCIRuleID(); err != nil {
		return CIRuleView{}, err
	}
	now := s.now()
	r.CreatedBy, r.CreatedAt, r.UpdatedAt, r.Enabled = a.Name, now, now, true
	names, err := ciAppNames(ctx, sc)
	if err != nil {
		return CIRuleView{}, err
	}
	var out store.CIRule
	err = sc.Tx(ctx, func(tx *store.Scoped) error {
		var err error
		if out, err = tx.PutCIRule(ctx, r); err != nil {
			return err
		}
		_, err = s.log.With(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "ci.rule.create", Target: out.Name,
			Data: ciRuleData(out, names)})
		return err
	})
	if errors.Is(err, store.ErrExists) {
		return CIRuleView{}, errCIRuleNameTaken(r.Name)
	}
	if err != nil {
		return CIRuleView{}, fmt.Errorf("api: create CI rule: %w", err)
	}
	aud, err := s.ciAudience(ctx)
	if err != nil {
		return CIRuleView{}, err
	}
	return ciRuleView(out, names, aud), nil
}

// UpdateCIRule replaces every field of a's organisation's rule id with
// req's, raising its version (an approval bound to the old version is
// void); it stays enabled or disabled as it was. It needs what
// CreateCIRule needs. With no IDs given the pin is kept, unless the
// repository changes (its name compared without case): GitHub is then
// asked for the new one's, as at creation, and a pinned rule moved to a
// repository GitHub does not show is refused (the old pin would go on
// matching the old repository) until its IDs are given. Audited
// ci.rule.update with every field and the version before and after.
func (s *Service) UpdateCIRule(ctx context.Context, a Actor, id string, req CIRuleRequest) (CIRuleView, error) {
	if err := refuseAgent(a, "UpdateCIRule"); err != nil {
		return CIRuleView{}, err
	}
	ctx = a.with(ctx)
	sc, err := s.ciRulesScope(ctx, a, authz.CIManage)
	if err != nil {
		return CIRuleView{}, err
	}
	cur, err := sc.CIRule(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return CIRuleView{}, ciRuleNotFound(id)
	}
	if err != nil {
		return CIRuleView{}, fmt.Errorf("api: update CI rule: %w", err)
	}
	r, err := s.ciRuleOf(ctx, sc, req)
	if err != nil {
		return CIRuleView{}, err
	}
	if err := ciRuleNameTaken(ctx, sc, r.Name, id); err != nil {
		return CIRuleView{}, err
	}
	if err := s.ruleCode(ctx, sc, a, "update", cur.Name, id, req.Code); err != nil {
		return CIRuleView{}, err
	}
	if r.RepositoryID == "" && !strings.EqualFold(r.Repository, cur.Repository) {
		repoID, ownerID, found, err := s.lookupRepoIDs(ctx, r)
		if err != nil {
			return CIRuleView{}, err
		}
		switch {
		case found:
			r.RepositoryID, r.OwnerID = repoID, ownerID
		case cur.RepositoryID != "":
			return CIRuleView{}, serviceErr(KindInvalid, "repository: %s is not public, so GitHub cannot tell its IDs; "+
				"give them (--repo-id and --owner-id) to move this pinned rule to it", r.Repository)
		}
	}
	r.ID, r.UpdatedAt = id, s.now()
	names, err := ciAppNames(ctx, sc)
	if err != nil {
		return CIRuleView{}, err
	}
	var out store.CIRule
	err = sc.Tx(ctx, func(tx *store.Scoped) error {
		before, err := tx.CIRule(ctx, id)
		if err != nil {
			return err
		}
		if before.Version != cur.Version {
			return errCIRuleChanged
		}
		r.Enabled, r.DisabledReason = before.Enabled, before.DisabledReason
		if out, err = tx.PutCIRule(ctx, r); err != nil {
			return err
		}
		data := ciRuleData(out, names)
		data["version_before"] = before.Version
		_, err = s.log.With(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "ci.rule.update", Target: out.Name, Data: data})
		return err
	})
	switch {
	case errors.Is(err, errCIRuleChanged):
		return CIRuleView{}, errCIRuleChanged
	case errors.Is(err, store.ErrNotFound):
		return CIRuleView{}, ciRuleNotFound(id)
	case errors.Is(err, store.ErrExists):
		return CIRuleView{}, errCIRuleNameTaken(r.Name)
	case err != nil:
		return CIRuleView{}, fmt.Errorf("api: update CI rule: %w", err)
	}
	aud, err := s.ciAudience(ctx)
	if err != nil {
		return CIRuleView{}, err
	}
	return ciRuleView(out, names, aud), nil
}

// DeleteCIRule deletes a's organisation's rule id; its CI deploys are kept
// as history. It needs what CreateCIRule needs, code included. Audited
// ci.rule.delete with every field of the rule deleted.
func (s *Service) DeleteCIRule(ctx context.Context, a Actor, id, code string) error {
	if err := refuseAgent(a, "DeleteCIRule"); err != nil {
		return err
	}
	ctx = a.with(ctx)
	sc, err := s.ciRulesScope(ctx, a, authz.CIManage)
	if err != nil {
		return err
	}
	cur, err := sc.CIRule(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ciRuleNotFound(id)
	} else if err != nil {
		return fmt.Errorf("api: delete CI rule: %w", err)
	}
	if err := s.ruleCode(ctx, sc, a, "delete", cur.Name, id, code); err != nil {
		return err
	}
	names, err := ciAppNames(ctx, sc)
	if err != nil {
		return err
	}
	err = sc.Tx(ctx, func(tx *store.Scoped) error {
		r, err := tx.CIRule(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteCIRule(ctx, id); err != nil {
			return err
		}
		_, err = s.log.With(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "ci.rule.delete", Target: r.Name,
			Data: ciRuleData(r, names)})
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return ciRuleNotFound(id)
	}
	if err != nil {
		return fmt.Errorf("api: delete CI rule: %w", err)
	}
	return nil
}

// handleCIRules answers GET /v1/ci/rules (Service.CIRules).
func (s *Server) handleCIRules(w http.ResponseWriter, r *http.Request, p principal) {
	rules, err := s.CIRules(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

// handleCIRule answers GET /v1/ci/rules/{id} (Service.CIRule).
func (s *Server) handleCIRule(w http.ResponseWriter, r *http.Request, p principal) {
	rule, err := s.CIRule(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

// handleCIWorkflow answers GET /v1/ci/rules/{id}/workflow
// (Service.CIWorkflow), as YAML text.
func (s *Server) handleCIWorkflow(w http.ResponseWriter, r *http.Request, p principal) {
	text, err := s.CIWorkflow(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	io.WriteString(w, text)
}

// handleCreateCIRule answers POST /v1/ci/rules (Service.CreateCIRule).
func (s *Server) handleCreateCIRule(w http.ResponseWriter, r *http.Request, p principal) {
	var req CIRuleRequest
	if !readJSON(w, r, &req) {
		return
	}
	rule, err := s.CreateCIRule(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

// handleUpdateCIRule answers PUT /v1/ci/rules/{id} (Service.UpdateCIRule).
func (s *Server) handleUpdateCIRule(w http.ResponseWriter, r *http.Request, p principal) {
	var req CIRuleRequest
	if !readJSON(w, r, &req) {
		return
	}
	rule, err := s.UpdateCIRule(r.Context(), p.as(r.Context()), r.PathValue("id"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

// handleDeleteCIRule answers DELETE /v1/ci/rules/{id}
// (Service.DeleteCIRule). A request with an empty body (none, or an
// empty chunked one) carries no code, which the service refuses.
func (s *Server) handleDeleteCIRule(w http.ResponseWriter, r *http.Request, p principal) {
	var req CodeRequest
	body := bufio.NewReader(r.Body)
	_, peekErr := body.Peek(1)
	r.Body = struct {
		io.Reader
		io.Closer
	}{body, r.Body}
	if !errors.Is(peekErr, io.EOF) && !readJSON(w, r, &req) {
		return
	}
	if err := s.DeleteCIRule(r.Context(), p.as(r.Context()), r.PathValue("id"), req.Code); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
