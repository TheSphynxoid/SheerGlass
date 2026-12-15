package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The CI queue (Ruling 5): accepted CI deploys (ci_deploys rows, state
// queued) wait per app, and CIQueueTick starts each app's once the app has
// no running deployment, through Service.deploy as the rule's CI actor (so
// a deploy rolls only what changed). Accepting a deploy supersedes the
// app's queued ones (acceptCI): a second waits, a third supersedes it. A
// deploy equal to the app's live one makes no deployment (unchanged), and
// a row queued for ciQueueTTL expires. sheerglassd runs the tick every 2 s
// and at each acceptance (Options.CIWake).

// ciQueueTTL is how long a CI deploy may wait in its app's queue.
const ciQueueTTL = 30 * time.Minute

// ciRuleChangedText is a queued deploy's failure when its rule was deleted,
// disabled, expired or no longer names the app before the deploy started.
const ciRuleChangedText = "the trust rule changed before this deploy started"

// errCIStale is deploy's refusal of a CI deploy no longer queued when its
// transaction runs (an acceptance superseded it meanwhile): nothing is
// deployed, and the row keeps the state it has.
var errCIStale = errors.New("api: the CI deploy is no longer queued")

// errCIWait is deploy's refusal of a CI deploy whose app has a running
// deployment when its transaction runs (a person's deploy began after the
// queue saw the app idle): nothing is deployed, and the row stays queued
// for a later pass.
var errCIWait = errors.New("api: the app has a running deployment")

// ciStart is what a deploy the queue starts carries (redeploy.ci): its row,
// and the run's provenance, which deploy.start records.
type ciStart struct {
	row  store.CIDeploy
	prov ciauth.Provenance
}

// CIQueueTick runs one pass of the CI queue: in every organisation with a
// queued CI deploy, each row queued for ciQueueTTL becomes expired, and
// each app with no running deployment starts its oldest queued row (the
// one acceptCI left). Starting a row reads its rule again (deleted,
// disabled, expired or no longer naming the app: failed, with
// ciRuleChangedText), checks its images and spec again against it, and
// builds the deploy: mode images deploys the stored spec, spec mode the
// row's; the row's images over the build images of the app's latest done
// deployment. Equal to the app's latest deployment, done, it becomes
// unchanged and makes no deployment; otherwise deploy runs it as the rule's
// CI actor, with the token's commit, and marks it started (failed, with
// the error's text, if deploy refuses it; still queued if deploy asks for
// a retry, or finds a deployment of the app begun meanwhile). Every
// change of a row is audited ci.deploy.<state> as ci:<rule>, source ci.
// Passes do not overlap; an error in one organisation is returned with
// the others', after every organisation had its pass.
func (s *Service) CIQueueTick(ctx context.Context) error {
	s.ciQueueMu.Lock()
	defer s.ciQueueMu.Unlock()
	ctx = audit.WithSource(ctx, SourceCI)
	orgs, err := s.st.CIQueuedOrgs(ctx)
	if err != nil {
		return fmt.Errorf("api: CI queue: %w", err)
	}
	var errs []error
	for _, org := range orgs {
		if err := s.ciQueueOrg(ctx, org); err != nil {
			errs = append(errs, fmt.Errorf("api: CI queue of organisation %s: %w", org, err))
		}
	}
	return errors.Join(errs...)
}

// ciQueueOrg is CIQueueTick's pass over org's queued rows, oldest first.
func (s *Service) ciQueueOrg(ctx context.Context, org string) error {
	sc := s.systemScope(org)
	rows, err := sc.QueuedCIDeploys(ctx)
	if err != nil {
		return err
	}
	apps, err := sc.Apps(ctx)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, a := range apps {
		names[a.ID] = a.Name
	}
	now := s.now()
	taken := map[string]bool{} // apps whose turn this pass has had
	var errs []error
	for _, row := range rows {
		if !now.Before(row.CreatedAt.Add(ciQueueTTL)) {
			app := names[row.AppID]
			if app == "" {
				app = row.App
			}
			errs = append(errs, s.ciFinish(ctx, sc, row, app, store.CIExpired, "", nil))
			continue
		}
		if taken[row.AppID] {
			continue
		}
		taken[row.AppID] = true
		app, ok := names[row.AppID]
		if !ok {
			errs = append(errs, s.ciFinish(ctx, sc, row, row.App, store.CIFailed, fmt.Sprintf("app %s no longer exists", row.App), nil))
			continue
		}
		latest, err := sc.DeploymentsLimit(ctx, app, 1)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if len(latest) > 0 && latest[0].State == DeployRunning {
			continue // the app's turn comes when its deployment ends
		}
		errs = append(errs, s.startCI(ctx, sc, row, app))
	}
	return errors.Join(errs...)
}

// startCI starts the queued CI deploy row of app (its current name), as
// CIQueueTick says. Only a transient error (of the store) is returned, for
// a later pass to try again: a refusal, and an error that would come back
// at every pass (a stored request, provenance or spec that cannot be
// read), is the row's failure, the latter as an internal error logged with
// its id. A deploy refused for a change mid-way (CodeRetry), or whose
// app's deployment began meanwhile, stays queued.
func (s *Service) startCI(ctx context.Context, sc *store.Scoped, row store.CIDeploy, app string) error {
	var req ciRequest
	var prov ciauth.Provenance
	if err := json.Unmarshal(row.Request, &req); err != nil {
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciErrorText(fmt.Errorf("CI deploy %s: its request: %w", row.ID, err)), nil)
	}
	if err := json.Unmarshal(row.Provenance, &prov); err != nil {
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciErrorText(fmt.Errorf("CI deploy %s: its provenance: %w", row.ID, err)), nil)
	}
	rule, err := sc.CIRule(ctx, row.RuleID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciRuleChangedText, nil)
	case err != nil:
		return err
	}
	if !rule.Enabled || !rule.ExpiresAt.IsZero() && !s.now().Before(rule.ExpiresAt) ||
		!rule.AllApps && !slices.Contains(rule.AppIDs, row.AppID) {
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciRuleChangedText, nil)
	}

	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, fmt.Sprintf("app %s has no spec", app), nil)
	}
	if err != nil {
		return err
	}
	prev, err := spec.Parse(raw)
	if err != nil {
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciErrorText(fmt.Errorf("CI deploy %s: the stored spec of app %s: %w", row.ID, app, err)), nil)
	}
	// What the rule allows now: it may have changed since the acceptance.
	snap, err := s.snapshot(ctx, sc.Org())
	if err != nil {
		return err
	}
	if req, err = ciCheckRequest(snap.Registry, sizeNames(snap), prev, rule,
		CIDeployRequest{Org: sc.Org(), App: app, Images: req.Images, Spec: req.Spec}); err != nil {
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciErrorText(err), nil)
	}
	target, specRaw := prev, raw
	if req.Spec != "" {
		specRaw = []byte(req.Spec)
		if target, err = spec.Parse(specRaw); err != nil {
			return s.ciFinish(ctx, sc, row, app, store.CIFailed, err.Error(), nil)
		}
	}
	deps, err := sc.Deployments(ctx, app)
	if err != nil {
		return err
	}
	var live *store.Deployment // the latest done deployment
	for i := range deps {
		if deps[i].State == DeployDone {
			live = &deps[i]
			break
		}
	}
	images := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(target.Services)) {
		if target.Services[name].Build == nil {
			continue
		}
		if img, ok := req.Images[name]; ok {
			images[name] = img
		} else if live != nil && live.Images[name] != "" {
			images[name] = live.Images[name]
		}
	}
	if len(deps) > 0 && deps[0].State == DeployDone {
		same, err := sameDeploy(ctx, sc, app, deps[0], target, images)
		if err != nil {
			return err
		}
		if same {
			return s.ciFinish(ctx, sc, row, app, store.CIUnchanged, "", map[string]any{"deployment": deps[0].ID})
		}
	}

	_, err = s.deploy(ctx, ciActor(sc.Org(), rule), app, DeployRequest{Spec: string(specRaw), Images: images, Commit: prov.SHA},
		redeploy{ci: &ciStart{row: row, prov: prov}})
	var se *ServiceError
	switch {
	case errors.Is(err, errCIStale), errors.Is(err, errCIWait):
		return nil
	case errors.As(err, &se) && se.Code == CodeRetry:
		return nil // something changed mid-way: the next pass deploys again, until the row expires
	case err != nil:
		return s.ciFinish(ctx, sc, row, app, store.CIFailed, ciErrorText(err), nil)
	}
	return nil
}

// sameDeploy reports whether deploying target with images would deploy
// app's deployment d again: the same images, and a spec equal to d's once
// parsed.
func sameDeploy(ctx context.Context, sc *store.Scoped, app string, d store.Deployment, target *spec.App, images map[string]string) (bool, error) {
	if !maps.Equal(images, d.Images) {
		return false, nil
	}
	raw, err := sc.Spec(ctx, app, d.SpecVersion)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	was, err := spec.Parse(raw)
	if err != nil {
		return false, nil
	}
	return reflect.DeepEqual(was, target), nil
}

// ciErrorText is what a CI deploy's failure says of err: a refusal's text,
// or, for an internal error (logged with an id), that id.
func ciErrorText(err error) string {
	_, body := errorAnswer(err)
	if body.ErrorID != "" {
		return "internal error (" + body.ErrorID + ")"
	}
	return body.Error
}

// ciFinish moves the queued CI deploy row of app (its current name, or
// the row's when the app is gone) to state (expired, unchanged or failed,
// with msg), audited ci.deploy.<state> with its id, the error and extra,
// as ci:<the rule's current name> (the row's when the rule is gone), so
// that the entry names what deploy.start would. A row no longer queued
// (an acceptance superseded it meanwhile) is left as it is.
func (s *Service) ciFinish(ctx context.Context, sc *store.Scoped, row store.CIDeploy, app, state, msg string, extra map[string]any) error {
	return s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		cur, err := txs.CIDeploy(ctx, row.ID)
		if err != nil {
			return err
		}
		if cur.State != store.CIQueued {
			return nil
		}
		ruleName := row.RuleName
		switch rule, err := txs.CIRule(ctx, row.RuleID); {
		case err == nil:
			ruleName = rule.Name
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		cur.State, cur.Error, cur.UpdatedAt = state, msg, s.now()
		if err := txs.PutCIDeploy(ctx, cur); err != nil {
			return err
		}
		data := map[string]any{"id": row.ID}
		if msg != "" {
			data["error"] = msg
		}
		maps.Copy(data, extra)
		_, err = s.log.In(tx).With(txs).Append(ctx, audit.Entry{OrgID: sc.Org(), Actor: "ci:" + ruleName,
			Action: "ci.deploy." + state, Target: app, App: app, Data: data})
		return err
	})
}

// ciProvenance is the run that made a deployment, from the CI deploy row
// that made it.
func ciProvenance(row store.CIDeploy) *CIProvenance {
	var p ciauth.Provenance
	if err := json.Unmarshal(row.Provenance, &p); err != nil {
		return &CIProvenance{Rule: row.RuleName}
	}
	attempt, _ := strconv.Atoi(p.RunAttempt)
	return &CIProvenance{Rule: p.Rule, Repository: p.Repository, Ref: p.Ref, SHA: p.SHA, Workflow: p.WorkflowRef,
		Environment: p.Environment, Event: p.EventName, Actor: p.Actor, RunURL: p.RunURL(), RunAttempt: attempt}
}

// FollowCI is what the follow handle (sgf_…, from an accepted CI deploy's
// answer) reads: that one CI deploy, its deployment once started and its
// approval hold while held. An unknown handle, or one past its 30 minutes,
// is errNoToken (401), as an unknown token is anywhere. The handle reads
// nothing else, and is no token on any other route.
func (s *Service) FollowCI(ctx context.Context, handle string) (CIFollowView, error) {
	if !strings.HasPrefix(handle, "sgf_") {
		return CIFollowView{}, errNoToken
	}
	now := s.now()
	row, err := s.st.CIDeployByFollow(ctx, hashToken(handle), now)
	if errors.Is(err, store.ErrNotFound) {
		return CIFollowView{}, errNoToken
	}
	if err != nil {
		return CIFollowView{}, fmt.Errorf("api: CI follow: %w", err)
	}
	out := CIFollowView{ID: row.ID, App: row.App, State: row.State, Error: row.Error}
	sc := s.systemScope(row.OrgID)
	if row.DeploymentID != "" {
		d, err := sc.Deployment(ctx, row.DeploymentID)
		switch {
		case err == nil:
			st, err := deploymentStatus(ctx, sc, d)
			if err != nil {
				return CIFollowView{}, fmt.Errorf("api: CI follow: %w", err)
			}
			out.Deployment = &st
		case !errors.Is(err, store.ErrNotFound):
			return CIFollowView{}, fmt.Errorf("api: CI follow: %w", err)
		}
	}
	if row.HoldID != "" {
		h, err := s.st.Hold(ctx, row.HoldID)
		switch {
		case err == nil && h.OrgID == row.OrgID:
			v := approvalView(h, now)
			out.Approval = &v
		case err != nil && !errors.Is(err, store.ErrNotFound):
			return CIFollowView{}, fmt.Errorf("api: CI follow: %w", err)
		}
	}
	return out, nil
}

// handleCIFollow answers GET /v1/ci/follow: the bearer is a CI deploy's
// follow handle, checked by FollowCI itself (the route admits anyone). The
// answer is never cached.
func (s *Server) handleCIFollow(w http.ResponseWriter, r *http.Request, _ principal) {
	v, err := s.FollowCI(r.Context(), bearer(r))
	switch {
	case errors.Is(err, errNoToken):
		writeError(w, http.StatusUnauthorized, errNoToken.Error())
		return
	case err != nil:
		serviceError(w, err)
		return
	}
	writeOnce(w, v)
}
