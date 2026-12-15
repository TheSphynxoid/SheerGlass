package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A CI deploy: a GitHub Actions workflow proves itself with its OIDC token
// against the organisation's trust rules (Deploy from Git, Part A), and
// its deploy is queued for the app's queue (CIQueueTick) to start. The
// route checks its own credential, as sign-in does: the token never
// enters Service.authenticate, so no other route can admit it.

// ciRoutes are the only routes a CI credential (an OIDC token, a follow
// handle) is read on. Every other route answers either as an unknown
// token.
var ciRoutes = []string{"POST /v1/ci/deploy", "GET /v1/ci/follow"}

const (
	// ciMaxBody caps the body of POST /v1/ci/deploy.
	ciMaxBody = 1 << 20
	// ciRefusalWindow and ciRefusalLimit bound refused CI deploys, per
	// address and per repository id (Ruling 13): past the limit in the
	// window, the route answers 429 before verifying anything.
	ciRefusalWindow = time.Hour
	ciRefusalLimit  = 30
	// ciFollowTTL is how long a CI deploy's follow handle reads it.
	ciFollowTTL = 30 * time.Minute
	// ciRateWindow is the window of a rule's max_per_hour.
	ciRateWindow = time.Hour
)

// ciRequest is what a CI deploy stores of its request (ci_deploys.request)
// for the queue to start: the spec to deploy ("" for the app's stored
// one) and the images it sets.
type ciRequest struct {
	Spec   string            `json:"spec,omitempty"`
	Images map[string]string `json:"images,omitempty"`
}

// errCIReplay refuses a token whose jti is spent: one token, one deploy.
var errCIReplay = serviceErr(KindConflict, "this token was already used; each run step gets a fresh token")

// errCIRefused is the one answer of every refusal before a rule matches,
// whatever failed (Ruling 12): it tells nothing of what exists. id is the
// request's id, which the organisation's audit entry carries too.
func errCIRefused(id string) error {
	return serviceErrCode(KindForbidden, CodeCIRefused, "no trust rule allows this deploy (request %s)", id)
}

// ciRetry is a CI refusal answered 429, with the Retry-After it sends.
type ciRetry struct {
	err   error // a *ServiceError of KindRateLimited
	after int   // seconds; 0 sends none
}

func (e *ciRetry) Error() string { return e.err.Error() }
func (e *ciRetry) Unwrap() error { return e.err }

// errCILimited answers a caller past the refusal limit.
var errCILimited = &ciRetry{err: serviceErr(KindRateLimited, "too many refused CI deploys; try again in an hour"),
	after: int(ciRefusalWindow / time.Second)}

// ciCheck is a refusal of a CI deploy at one check, inside its work: the
// caller audits it and answers the refusal.
type ciCheck struct{ check string }

func (c *ciCheck) Error() string { return "ci: refused at " + c.check }

// ciClock is the service's clock as a clock.Clock, for the token
// verifier: the time is s.now() (the clock of sign-in, lockout and
// TOTP, which a CI token's times are checked against), the waits
// waitClock's.
type ciClock struct{ s *Service }

func (c ciClock) Now() time.Time                         { return c.s.now() }
func (c ciClock) NewTimer(d time.Duration) clock.Timer   { return c.s.waitClock().NewTimer(d) }
func (c ciClock) After(d time.Duration) <-chan time.Time { return c.s.waitClock().After(d) }
func (c ciClock) Sleep(ctx context.Context, d time.Duration) error {
	return c.s.waitClock().Sleep(ctx, d)
}

// wakeCIQueue tells the queue loop (Options.CIWake) a CI deploy was
// accepted, never blocking; with no loop it does nothing.
func (s *Service) wakeCIQueue() {
	select {
	case s.ciWake <- struct{}{}:
	default:
	}
}

// ciCall is one CI deploy's request, as it goes through the checks.
type ciCall struct {
	id      string // the request id, in a refusal's text and its audit entry
	addr    string // the limit key of the caller's address
	repoKey string // the limit key of the token's repository, once verified
	org     string // a real organisation's id, once known
	claims  *ciauth.Claims
	app     string // the request's app name, when it is a valid name
}

// DeployFromCI accepts a CI deploy: raw is the bearer, the workflow's
// OIDC JWT; addr the caller's address; approval the Approval header (a CI
// hold's id, Task 8's; not read yet). In order: the refusal limit of the
// address (Ruling 13); the token, verified with the audience
// https://<public.hostname>/ci (Ruling 17); the limit of its repository;
// the organisation; its rules and the app's id; the first rule that
// matches. Before a rule matches, every refusal is one 403 (errCIRefused)
// whatever failed, but a spent token (409) and a limit (429). After it: a
// spent token (409, before anything else is looked at), the rule's hourly
// rate (429, with the seconds until the rule allows one more; it does not
// count against the caller's refusal limits), the images and the spec
// (Rulings 10 and 11). One transaction then spends the token's jti,
// matches the rule again (and, if the rule changed, checks the images and
// the spec again against it), pins
// or renames it, supersedes the app's queued CI deploys, queues this one
// and records the rule's use, audited ci.deploy.accepted as ci:<rule>
// (source ci), with the run's provenance. The queue is woken. The answer
// carries the follow handle, shown only here. A refusal in a real
// organisation is audited ci.deploy.refused with the check that failed,
// never the token.
func (s *Service) DeployFromCI(ctx context.Context, raw, addr, approval string, req CIDeployRequest) (CIDeployResponse, error) {
	_ = approval // CI holds and their tickets come with Task 8
	ctx = audit.WithSource(ctx, SourceCI)
	call := &ciCall{id: newErrorID(), addr: "ci:addr:" + limitAddr(ctx, addr)}
	if checkApp(req.App) == nil {
		call.app = req.App
	}
	now := s.now()
	if limited, err := s.ciReserve(ctx, call.addr, now); err != nil || limited {
		return CIDeployResponse{}, orLimited(err)
	}
	if req.Org != "" && !strings.HasPrefix(req.Org, "_") {
		switch _, err := s.st.Org(ctx, req.Org); {
		case err == nil:
			call.org = req.Org
		case !errors.Is(err, store.ErrNotFound):
			return CIDeployResponse{}, fmt.Errorf("api: CI deploy: %w", err)
		}
	}

	aud, err := s.ciAudience(ctx)
	if err != nil {
		return CIDeployResponse{}, err
	}
	if aud == "" {
		// No public entry: no token can carry the audience, and none is
		// worth a key fetch.
		return CIDeployResponse{}, s.ciRefuse(ctx, call, "audience")
	}
	claims, err := s.ci.Verify(ctx, raw, aud)
	var refusal *ciauth.Refusal
	if errors.As(err, &refusal) {
		if cause := errors.Unwrap(refusal); cause != nil {
			log.Printf("sheerglassd: api: CI deploy %s: the issuer's keys: %v", call.id, cause)
		}
		return CIDeployResponse{}, s.ciRefuse(ctx, call, refusal.Check)
	}
	if err != nil {
		return CIDeployResponse{}, fmt.Errorf("api: CI deploy: %w", err)
	}
	call.claims = &claims
	if claims.RepositoryID != "" {
		call.repoKey = "ci:repo:" + claims.RepositoryID
		if limited, err := s.ciReserve(ctx, call.repoKey, now); err != nil || limited {
			return CIDeployResponse{}, orLimited(err)
		}
	}
	if call.org == "" {
		return CIDeployResponse{}, s.ciRefuse(ctx, call, "organisation")
	}

	sc := s.systemScope(call.org)
	rules, err := sc.CIRules(ctx)
	if err != nil {
		return CIDeployResponse{}, fmt.Errorf("api: CI deploy: rules: %w", err)
	}
	appID := ""
	if call.app != "" {
		switch id, err := sc.AppIDByName(ctx, call.app); {
		case err == nil:
			appID = id
		case !errors.Is(err, store.ErrNotFound):
			return CIDeployResponse{}, fmt.Errorf("api: CI deploy: %w", err)
		}
	}
	if appID == "" {
		return CIDeployResponse{}, s.ciRefuse(ctx, call, "app")
	}
	rule, res, ok := ciauth.FirstMatch(rules, claims, appID, now)
	if !ok {
		check := res.Mismatch
		if check == "" {
			check = "rule" // the organisation has no rule
		}
		return CIDeployResponse{}, s.ciRefuse(ctx, call, check)
	}

	// The caller is trusted for the app now: errors say what failed. A
	// spent token is answered first, before any other work on it (the
	// transaction's spend stays the authority).
	actor := ciActor(call.org, rule)
	switch spent, err := s.st.JTISpent(ctx, hashToken(claims.JTI)); {
	case err != nil:
		return CIDeployResponse{}, fmt.Errorf("api: CI deploy: %w", err)
	case spent:
		return CIDeployResponse{}, s.ciRefuseAfter(ctx, call, actor, "replay", errCIReplay)
	}
	if err := s.ciRate(ctx, sc, rule, now); err != nil {
		s.ciRelease(ctx, call) // the rule's own limit: not a refusal of the caller
		return CIDeployResponse{}, s.ciRefuseAfter(ctx, call, actor, "rate", err)
	}
	snap, err := s.snapshot(ctx, call.org)
	if err != nil {
		return CIDeployResponse{}, err
	}
	prev, err := storedApp(ctx, sc, req.App)
	if err != nil {
		return CIDeployResponse{}, err
	}
	stored, err := ciCheckRequest(snap.Registry, sizeNames(snap), prev, rule, req)
	if err != nil {
		return CIDeployResponse{}, s.ciRefuseAfter(ctx, call, actor, "request", err)
	}
	if h := s.beforeCIAcceptTx.Load(); h != nil {
		(*h)()
	}
	out, err := s.acceptCI(ctx, call, rule, appID, req, stored, snap, now)
	if err != nil {
		return CIDeployResponse{}, err
	}
	// An accepted deploy does not count against the caller.
	s.ciRelease(ctx, call)
	s.wakeCIQueue()
	return out, nil
}

// ciRelease takes back the attempt call counted under its address and,
// once the token verified, its repository: an accepted deploy, and a
// refusal at the rule's own hourly rate, are not refusals of the caller.
func (s *Service) ciRelease(ctx context.Context, call *ciCall) {
	for _, k := range []string{call.addr, call.repoKey} {
		if k == "" {
			continue
		}
		if err := s.st.ReleaseLoginAttempt(ctx, k); err != nil {
			log.Printf("sheerglassd: api: CI deploy %s: release a limit's count: %v", call.id, err)
		}
	}
}

// ciRequestRefusal is a refusal of the request's images or spec found
// inside acceptCI's transaction (the rule changed since its first match).
type ciRequestRefusal struct{ err error }

func (e *ciRequestRefusal) Error() string { return e.err.Error() }

// acceptCI is DeployFromCI's transaction (Ruling 4): the token's jti is
// spent, the rule matched read and matched again (a change since the first
// match counts; a rule at another version has the request's images and
// spec checked again against it, and stored is what that check gives),
// the CI actor's deploy on the app checked, the rule pinned or renamed,
// the app's queued CI deploys superseded, the deploy queued and the
// rule's use recorded, each audited. A refusal inside it rolls everything
// back and is audited after it.
func (s *Service) acceptCI(ctx context.Context, call *ciCall, matched store.CIRule, appID string, req CIDeployRequest,
	stored ciRequest, snap *settings.Snapshot, now time.Time) (CIDeployResponse, error) {
	c := *call.claims
	id, err := newCIDeployID()
	if err != nil {
		return CIDeployResponse{}, err
	}
	tok, err := newToken()
	if err != nil {
		return CIDeployResponse{}, err
	}
	handle := "sgf_" + tok
	var rule store.CIRule
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.SpendJTI(ctx, hashToken(c.JTI), c.Expiry.Add(ciauth.Skew)); err != nil {
			if errors.Is(err, store.ErrExists) {
				return errCIReplay
			}
			return err
		}
		sc := s.systemScope(call.org).In(tx)
		var err error
		switch rule, err = sc.CIRule(ctx, matched.ID); {
		case errors.Is(err, store.ErrNotFound):
			return &ciCheck{"rule"}
		case err != nil:
			return err
		}
		res := ciauth.Match(rule, c, appID, now)
		if !res.OK {
			return &ciCheck{res.Mismatch}
		}
		if rule.Version != matched.Version {
			// The rule changed since the first match: what it allows of
			// images and specs is checked again, against it.
			prev, err := storedApp(ctx, sc, req.App)
			if err != nil {
				return err
			}
			if stored, err = ciCheckRequest(snap.Registry, sizeNames(snap), prev, rule, req); err != nil {
				return &ciRequestRefusal{err}
			}
		}
		request, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		actor := ciActor(call.org, rule)
		if err := canIn(ctx, tx, actor, authz.Deploy, call.app); err != nil {
			return &ciCheck{"app"}
		}
		if err := s.ciRate(ctx, sc, rule, now); err != nil {
			return err
		}
		alog := s.log.With(sc)
		if res.Pin {
			if err := sc.PinCIRule(ctx, rule.ID, c.Repository, c.RepositoryID, c.RepositoryOwnerID); err != nil {
				return err
			}
			if _, err := alog.Append(ctx, audit.Entry{OrgID: call.org, Actor: actor.Name, Action: "ci.rule.pinned", Target: rule.Name,
				Data: map[string]any{"id": rule.ID, "repository": c.Repository, "repository_id": c.RepositoryID,
					"owner_id": c.RepositoryOwnerID, "version": rule.Version + 1}}); err != nil {
				return err
			}
		}
		if res.Renamed {
			if err := sc.RenameCIRuleRepo(ctx, rule.ID, c.Repository, c.RepositoryOwnerID); err != nil {
				return err
			}
			if _, err := alog.Append(ctx, audit.Entry{OrgID: call.org, Actor: actor.Name, Action: "ci.rule.renamed", Target: rule.Name,
				Data: map[string]any{"id": rule.ID, "repository_id": rule.RepositoryID,
					"repository_before": rule.Repository, "repository": c.Repository,
					"owner_id_before": rule.OwnerID, "owner_id": c.RepositoryOwnerID}}); err != nil {
				return err
			}
		}
		superseded, err := sc.SupersedeQueuedCI(ctx, appID, id, now)
		if err != nil {
			return err
		}
		for _, old := range superseded {
			if _, err := alog.Append(ctx, audit.Entry{OrgID: call.org, Actor: actor.Name, Action: "ci.deploy.superseded",
				Target: call.app, App: call.app, Data: map[string]any{"id": old, "by": id}}); err != nil {
				return err
			}
		}
		prov := c.Provenance(rule.Name)
		pj, err := json.Marshal(prov)
		if err != nil {
			return err
		}
		if err := sc.PutCIDeploy(ctx, store.CIDeploy{ID: id, OrgID: call.org, AppID: appID, App: call.app,
			RuleID: rule.ID, RuleName: rule.Name, State: store.CIQueued, Request: request, Provenance: pj,
			FollowHash: hashToken(handle), FollowUntil: now.Add(ciFollowTTL), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := sc.TouchCIRule(ctx, rule.ID, now); err != nil {
			return err
		}
		data, err := provenanceData(prov)
		if err != nil {
			return err
		}
		data["id"], data["state"] = id, store.CIQueued
		_, err = alog.Append(ctx, audit.Entry{OrgID: call.org, Actor: actor.Name, Action: "ci.deploy.accepted",
			Target: call.app, App: call.app, Data: data})
		return err
	})
	var check *ciCheck
	var refused *ciRequestRefusal
	var retry *ciRetry
	switch {
	case err == nil:
		return CIDeployResponse{ID: id, State: store.CIQueued, Follow: handle}, nil
	case errors.Is(err, errCIReplay):
		return CIDeployResponse{}, s.ciRefuseAfter(ctx, call, ciActor(call.org, matched), "replay", err)
	case errors.As(err, &check):
		return CIDeployResponse{}, s.ciRefuse(ctx, call, check.check)
	case errors.As(err, &refused):
		return CIDeployResponse{}, s.ciRefuseAfter(ctx, call, ciActor(call.org, matched), "request", refused.err)
	case errors.As(err, &retry):
		s.ciRelease(ctx, call)
		return CIDeployResponse{}, s.ciRefuseAfter(ctx, call, ciActor(call.org, matched), "rate", err)
	}
	return CIDeployResponse{}, fmt.Errorf("api: CI deploy: %w", err)
}

func newCIDeployID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cd-" + hex.EncodeToString(b), nil
}

// provenanceData is p as an audit entry's data: its JSON fields.
func provenanceData(p ciauth.Provenance) (map[string]any, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// ciReserve counts one attempt under key at now (the attempt is its own
// refusal record; an accepted deploy releases it) and reports whether the
// key is past the limit, in which case nothing more is looked at.
func (s *Service) ciReserve(ctx context.Context, key string, now time.Time) (bool, error) {
	n, err := s.st.ReserveLoginAttempt(ctx, key, now, ciRefusalWindow, ciRefusalLimit)
	if err != nil {
		return false, fmt.Errorf("api: CI deploy: %w", err)
	}
	return n > ciRefusalLimit, nil
}

// orLimited is err, or the limit's refusal when err is nil.
func orLimited(err error) error {
	if err != nil {
		return err
	}
	return errCILimited
}

// ciRate refuses a deploy past rule's max_per_hour: its CI deploys of the
// last hour, of every app (sc reaches every app of the organisation). The
// refusal's Retry-After is the seconds until the oldest of them leaves the
// hour.
func (s *Service) ciRate(ctx context.Context, sc *store.Scoped, rule store.CIRule, now time.Time) error {
	n, oldest, err := sc.CountCIDeploys(ctx, rule.ID, now.Add(-ciRateWindow))
	if err != nil {
		return fmt.Errorf("api: CI deploy: rate: %w", err)
	}
	if n < rule.MaxPerHour {
		return nil
	}
	after := int(ciRateWindow / time.Second)
	if !oldest.IsZero() {
		after = int((oldest.Add(ciRateWindow).Sub(now) + time.Second - 1) / time.Second)
		after = max(after, 1)
	}
	return &ciRetry{err: serviceErr(KindRateLimited, "rule %s allows %d deploys an hour", rule.Name, rule.MaxPerHour), after: after}
}

// ciRefuse audits a refusal before a rule matched (in a real organisation
// only) and returns the one answer of every such refusal.
func (s *Service) ciRefuse(ctx context.Context, call *ciCall, check string) error {
	s.auditCIRefusal(ctx, call, "ci", check)
	return errCIRefused(call.id)
}

// ciRefuseAfter audits a refusal after the rule matched (a spent token,
// the rule's rate, the request) and returns err, which says what failed.
func (s *Service) ciRefuseAfter(ctx context.Context, call *ciCall, a Actor, check string, err error) error {
	s.auditCIRefusal(ctx, call, a.Name, check)
	return err
}

// auditCIRefusal appends ci.deploy.refused to the organisation the
// request named, when it is real: the check, the request's id and, once
// the token verified, its repository, ref, commit, workflow and run. Never
// the token. A failed append is logged: the refusal stands.
func (s *Service) auditCIRefusal(ctx context.Context, call *ciCall, actor, check string) {
	if call.org == "" {
		return
	}
	data := map[string]any{"check": check, "request": call.id}
	if c := call.claims; c != nil {
		data["repository"], data["ref"], data["sha"] = c.Repository, c.Ref, c.SHA
		data["workflow_ref"], data["run_id"] = c.WorkflowRef, c.RunID
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: call.org, Actor: actor, Action: "ci.deploy.refused",
		Target: call.app, Data: data}); err != nil {
		log.Printf("sheerglassd: api: CI deploy %s: audit the refusal: %v", call.id, err)
	}
}

// ciCheckRequest checks req's images and spec against rule (Rulings 10
// and 11) and returns what the deploy stores for the queue; registry is
// the organisation's registry setting, sizes its size names, prev the
// app's stored spec (nil when it has none). Mode images: the app must
// have a stored spec; a spec sent must equal it (as parsed); the images
// set only its build services. Mode spec: a spec sent is parsed and
// validated, adds no secret reference (the CI actor reads none), and each
// image: line that differs from the stored spec's must pass the image
// check too; with none sent it is mode images' check without the spec.
// Every image is <ref>@sha256:<64 hex> from a source the rule allows. A
// refusal is a *ServiceError, which says what failed.
func ciCheckRequest(registry string, sizes []string, prev *spec.App, rule store.CIRule, req CIDeployRequest) (ciRequest, error) {
	check := func(ref, service string) error {
		if err := ciauth.CheckImage(ref, registry, req.App, service, rule.ImageSources); err != nil {
			return serviceErr(KindInvalid, "images: service %s: %v", service, err)
		}
		return nil
	}
	images := func(target *spec.App) error {
		for _, name := range slices.Sorted(maps.Keys(req.Images)) {
			svc, ok := target.Services[name]
			if !ok || svc.Build == nil {
				return serviceErr(KindInvalid, "images: service %s is not a build service of app %s", name, req.App)
			}
			if err := check(req.Images[name], name); err != nil {
				return err
			}
		}
		return nil
	}
	if rule.Mode != store.CIModeSpec || req.Spec == "" {
		switch {
		case prev == nil && rule.Mode == store.CIModeSpec:
			return ciRequest{}, serviceErr(KindInvalid, "mode spec: send the app's spec, or deploy the app once first")
		case prev == nil:
			return ciRequest{}, serviceErr(KindInvalid, "mode images deploys only an app that exists")
		}
		if req.Spec != "" {
			sent, err := spec.Parse([]byte(req.Spec))
			if err != nil || !reflect.DeepEqual(sent, prev) {
				return ciRequest{}, serviceErr(KindInvalid, "mode images: the spec sent differs from the app's; this rule may change images only")
			}
		}
		if err := images(prev); err != nil {
			return ciRequest{}, err
		}
		return ciRequest{Images: req.Images}, nil
	}
	sp, err := spec.Parse([]byte(req.Spec))
	if err != nil {
		return ciRequest{}, serviceErr(KindInvalid, "%s", err.Error())
	}
	if sp.Name != req.App {
		return ciRequest{}, serviceErr(KindInvalid, "spec name %q does not match app %q", sp.Name, req.App)
	}
	if err := sp.Validate(sizes); err != nil {
		return ciRequest{}, serviceErr(KindInvalid, "%s", err.Error())
	}
	if msg := addedSecretsRefusal(false, prev, sp); msg != "" {
		return ciRequest{}, serviceErr(KindForbidden, "%s", msg)
	}
	for _, name := range slices.Sorted(maps.Keys(sp.Services)) {
		svc := sp.Services[name]
		if svc.Image == "" {
			continue
		}
		if prev != nil {
			if old, ok := prev.Services[name]; ok && old.Image == svc.Image {
				continue // as people deployed it
			}
		}
		if err := check(svc.Image, name); err != nil {
			return ciRequest{}, err
		}
	}
	if err := images(sp); err != nil {
		return ciRequest{}, err
	}
	return ciRequest{Spec: req.Spec, Images: req.Images}, nil
}

// ciRefuseUnread is the refusal of a request whose body could not be read
// (over its limit, or not the request's JSON): counted under the
// caller's address like any refusal, and answered alike. No organisation
// is known, so nothing is audited.
func (s *Service) ciRefuseUnread(ctx context.Context, addr string) error {
	call := &ciCall{id: newErrorID(), addr: "ci:addr:" + limitAddr(ctx, addr)}
	if limited, err := s.ciReserve(ctx, call.addr, s.now()); err != nil || limited {
		return orLimited(err)
	}
	return errCIRefused(call.id)
}

// handleCIDeploy answers POST /v1/ci/deploy: the bearer is the workflow's
// OIDC token, checked by DeployFromCI itself (the route admits anyone).
// The answer, which carries the follow handle, is never cached.
func (s *Server) handleCIDeploy(w http.ResponseWriter, r *http.Request, _ principal) {
	ctx := audit.WithSource(r.Context(), audit.SourceCI)
	var body CIDeployRequest
	if err := readCIJSON(w, r, &body); err != nil {
		answerCI(w, s.ciRefuseUnread(ctx, ClientAddr(r)))
		return
	}
	res, err := s.DeployFromCI(ctx, bearer(r), ClientAddr(r), r.Header.Get("Approval"), body)
	if err != nil {
		answerCI(w, err)
		return
	}
	writeOnce(w, res)
}

// readCIJSON decodes r's body, at most ciMaxBody, into v; unlike
// readJSON it answers nothing: a body that cannot be read is refused as
// any CI deploy before a rule matches (ciRefuseUnread).
func readCIJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, ciMaxBody))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// answerCI answers a CI deploy's refusal, with Retry-After on a limit's.
func answerCI(w http.ResponseWriter, err error) {
	var retry *ciRetry
	if errors.As(err, &retry) && retry.after > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry.after))
	}
	serviceError(w, err)
}
