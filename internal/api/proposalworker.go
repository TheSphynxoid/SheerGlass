package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The proposal worker: the server runs a proposal's approved actions, in
// order, one at a time, through the route handlers (dispatchAs) after the
// gate, and stops at the first failure (Rulings 11, 13 and 14).

// Outcome texts the worker records on an action. None carries a value.
const (
	resultAccessEnded  = "the agent's access ended"
	resultRestarted    = "the server restarted while this action ran; its outcome is unknown"
	resultSkipped      = "an earlier action did not finish"
	resultRiskChanged  = "its risk changed since it was approved"
	resultNoDispatcher = "the server cannot run actions now"
	resultRestartSlow  = "the service did not come back running within 5 minutes"
	restartDoneWithin  = 5 * time.Minute
)

// basisChangeReasons say, for each basis field in the order they are
// checked, what a change of it means to the person.
var basisChangeReasons = []struct{ field, reason string }{
	{"app_id", "the app was renamed or replaced since"},
	{"app_name", "the app was renamed or replaced since"},
	{"deployment_id", "the app was deployed since"},
	{"deployment_state", "the app's deployment changed state since"},
	{"spec_hash", "the app's spec changed since"},
	{"env_gen", "env changed since"},
	{"secret_names_gen", "the app's secrets changed since"},
	{"grant", "the agent's access changed since"},
	{"bindings_hash", "your roles changed since"},
	{"agents_settings_hash", "the organisation's agent settings changed since"},
}

// basisDiff lists the fields where got differs from want, in
// basisChangeReasons' order.
func basisDiff(want, got Basis) []string {
	wm, gm := basisFieldMap(want), basisFieldMap(got)
	var out []string
	for _, f := range basisChangeReasons {
		if string(wm[f.field]) != string(gm[f.field]) && !slices.Contains(out, f.field) {
			out = append(out, f.field)
		}
	}
	return out
}

func basisFieldMap(b Basis) map[string]json.RawMessage {
	j, _ := marshalCanonical(b)
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(j, &m)
	for k, v := range m {
		c, _ := marshalCanonical(v)
		m[k] = c
	}
	return m
}

func basisReason(field string) string {
	for _, f := range basisChangeReasons {
		if f.field == field {
			return f.reason
		}
	}
	return "the app changed since"
}

// RunProposals is one pass of the proposal worker over every
// organisation: each approved (or running) proposal, oldest first, runs
// its next approved action or checks the one running. The first pass of
// a server's life first ends what a restart cut short (Ruling 13): an
// action left running fails with its outcome unknown and the rest are
// skipped. A failure in one proposal does not stop the others.
func (s *Service) RunProposals(ctx context.Context, now time.Time) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	first := s.proposalsStarted.CompareAndSwap(false, true)
	var errs []error
	for _, o := range orgs {
		sc := s.systemScope(o.ID)
		props, err := sc.Proposals(ctx, store.ProposalFilter{States: []string{store.ProposalApproved, store.ProposalRunning}})
		if err != nil {
			errs = append(errs, fmt.Errorf("proposals: org %s: %w", o.ID, err))
			continue
		}
		sort.SliceStable(props, func(i, j int) bool {
			if !props[i].DecidedAt.Equal(props[j].DecidedAt) {
				return props[i].DecidedAt.Before(props[j].DecidedAt)
			}
			return props[i].CreatedAt.Before(props[j].CreatedAt)
		})
		for _, p := range props {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if first {
				ended, err := s.endInterrupted(ctx, sc, p, now)
				if err != nil {
					errs = append(errs, fmt.Errorf("proposal %s: %w", p.ID, err))
				}
				if ended || err != nil {
					continue
				}
			}
			if err := s.runProposal(ctx, sc, p, now); err != nil {
				errs = append(errs, fmt.Errorf("proposal %s: %w", p.ID, err))
			}
		}
	}
	return errors.Join(errs...)
}

// endInterrupted applies Ruling 13 to p: an action left running fails
// with its outcome unknown, every later approved action is skipped and the
// proposal fails; ended says so. A proposal with no action running is
// left to run.
func (s *Service) endInterrupted(ctx context.Context, sc *store.Scoped, p store.Proposal, now time.Time) (bool, error) {
	for _, a := range p.Actions {
		if a.State == store.ActionRunning {
			if err := sc.SetActionState(ctx, p.ID, a.Idx, store.ActionRunning, store.ActionFailed, resultRestarted, "", nil, now); err != nil {
				return false, err
			}
			return true, s.endProposal(ctx, sc, p, a.Idx, store.ProposalFailed, now)
		}
	}
	return false, nil
}

// endProposal skips every approved action of p after idx and moves p to
// state (failed, voided or done).
func (s *Service) endProposal(ctx context.Context, sc *store.Scoped, p store.Proposal, idx int, state string, now time.Time) error {
	for _, a := range p.Actions {
		if a.Idx > idx && a.State == store.ActionApproved {
			if err := sc.SetActionState(ctx, p.ID, a.Idx, store.ActionApproved, store.ActionSkipped, resultSkipped, "", nil, now); err != nil {
				return err
			}
		}
	}
	return s.moveProposal(ctx, sc, p.ID, state, now)
}

// moveProposal moves proposal id to state from approved or running,
// whichever it is in.
func (s *Service) moveProposal(ctx context.Context, sc *store.Scoped, id, state string, now time.Time) error {
	err := sc.SetProposalState(ctx, id, store.ProposalRunning, state, now, "")
	if errors.Is(err, store.ErrConflict) {
		err = sc.SetProposalState(ctx, id, store.ProposalApproved, state, now, "")
	}
	return err
}

// voidFrom voids action idx of p with reason and ends p, voided.
func (s *Service) voidFrom(ctx context.Context, sc *store.Scoped, p store.Proposal, idx int, reason string, now time.Time) error {
	if err := sc.SetActionState(ctx, p.ID, idx, store.ActionApproved, store.ActionVoided, reason, "", nil, now); err != nil {
		return err
	}
	return s.endProposal(ctx, sc, p, idx, store.ProposalVoided, now)
}

// runProposal moves p on by one step: the running action is checked for
// done, and when none runs (or it just ended), the next approved action
// starts. Every action that is done at once (accepted runs, jobs,
// backups, env changes) is followed by the next in the same pass.
func (s *Service) runProposal(ctx context.Context, sc *store.Scoped, p store.Proposal, now time.Time) error {
	for {
		running := -1
		next := -1
		carried := p.Basis
		for i, a := range p.Actions {
			switch a.State {
			case store.ActionRunning:
				running = i
			case store.ActionDone:
				if len(a.CarriedBasis) > 0 {
					carried = a.CarriedBasis
				}
			case store.ActionApproved:
				if next < 0 && running < 0 {
					next = i
				}
			}
		}
		if running >= 0 {
			ended, err := s.checkRunning(ctx, sc, p, p.Actions[running], now)
			if err != nil || !ended {
				return err
			}
		} else if next < 0 {
			return s.moveProposal(ctx, sc, p.ID, store.ProposalDone, now)
		} else {
			var want Basis
			if err := json.Unmarshal(carried, &want); err != nil {
				return fmt.Errorf("the carried basis does not read: %w", err)
			}
			ended, err := s.startAction(ctx, sc, p, p.Actions[next], want, now)
			if err != nil || !ended {
				return err
			}
		}
		// Read p again: the action ended, so the next may start.
		np, err := sc.Proposal(ctx, p.ID)
		if err != nil {
			return err
		}
		if np.State != store.ProposalApproved && np.State != store.ProposalRunning {
			return nil
		}
		p = np
	}
}

// actionActor rebuilds the agent of p as it is now (accessPrincipal): the
// person's access now, narrowed by the access. ok is false when the access
// ended (gone, expired, of another organisation, or the person no longer a
// member).
func (s *Service) actionActor(ctx context.Context, sc *store.Scoped, p store.Proposal, now time.Time) (principal, bool, error) {
	g, err := s.st.Grant(ctx, p.GrantID)
	if errors.Is(err, store.ErrNotFound) {
		return principal{}, false, nil
	}
	if err != nil {
		return principal{}, false, err
	}
	if g.OrgID != sc.Org() || g.AccountID != p.AccountID {
		return principal{}, false, nil
	}
	pr, err := s.accessPrincipal(ctx, g, now)
	if errors.Is(err, errNoToken) {
		return principal{}, false, nil
	}
	return pr, err == nil, err
}

// storedRequest reads an action's stored request (canonical JSON) back.
func storedRequest(raw json.RawMessage) (HeldRequest, error) {
	var doc struct {
		Method  string              `json:"method"`
		Pattern string              `json:"pattern"`
		Path    map[string]string   `json:"path"`
		Query   map[string][]string `json:"query"`
		Body    json.RawMessage     `json:"body"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return HeldRequest{}, err
	}
	q := url.Values{}
	for k, vs := range doc.Query {
		q[k] = vs
	}
	return HeldRequest{Method: doc.Method, Pattern: doc.Pattern, Path: doc.Path, Query: q, Body: doc.Body}, nil
}

// routeOf is the perm route of pattern.
func routeOf(pattern string) (route, bool) {
	for _, rt := range actionRoutes {
		if rt.pattern == pattern && rt.method != "" {
			return rt, true
		}
	}
	return route{}, false
}

// startAction starts action pa of p (Ruling 11, steps 1 to 5): the access,
// the basis against want, the gate, then the request through its handler.
// ended is true when pa ended in this call (done, failed or voided).
func (s *Service) startAction(ctx context.Context, sc *store.Scoped, p store.Proposal, pa store.ProposalAction, want Basis, now time.Time) (ended bool, err error) {
	pr, ok, err := s.actionActor(ctx, sc, p, now)
	if err != nil {
		return false, err
	}
	if !ok {
		return true, s.voidFrom(ctx, sc, p, pa.Idx, resultAccessEnded, now)
	}
	actx := audit.WithProposal(ctx, p.ID, pa.Idx+1)
	a := pr.as(actx)
	got, err := s.basisOf(ctx, sc, a, p.AppID)
	switch {
	case isNotFoundKind(err):
		return true, s.voidFrom(ctx, sc, p, pa.Idx, basisReason("app_id"), now)
	case err != nil:
		return false, err
	}
	if diff := basisDiff(want, got); len(diff) > 0 {
		return true, s.voidFrom(ctx, sc, p, pa.Idx, basisReason(diff[0]), now)
	}
	rt, ok := routeOf(pa.Pattern)
	req, rerr := storedRequest(pa.Request)
	if !ok || rerr != nil || rt.method != pa.Method {
		return true, s.voidFrom(ctx, sc, p, pa.Idx, "the server no longer serves this request", now)
	}
	dec, err := s.agentGate(actx, a, rt, req, doorProposal)
	if err != nil {
		return false, err
	}
	switch {
	case dec.Verdict == gateRefuse:
		return true, s.voidFrom(ctx, sc, p, pa.Idx, dec.Reason, now)
	case dec.Risk.Risky != pa.Risky:
		return true, s.voidFrom(ctx, sc, p, pa.Idx, resultRiskChanged, now)
	case !holdAllowed(actx, a.Access, a.Org, rt.method, p.AppID):
		return true, s.voidFrom(ctx, sc, p, pa.Idx, basisReason("grant"), now)
	}
	d := s.dispatcher()
	if d == nil {
		if err := sc.SetActionState(ctx, p.ID, pa.Idx, store.ActionApproved, store.ActionFailed, resultNoDispatcher, "", nil, now); err != nil {
			return false, err
		}
		return true, s.endProposal(ctx, sc, p, pa.Idx, store.ProposalFailed, now)
	}
	if p.State == store.ProposalApproved {
		if err := sc.SetProposalState(ctx, p.ID, store.ProposalApproved, store.ProposalRunning, now, ""); err != nil {
			return false, err
		}
	}
	if err := sc.SetActionState(ctx, p.ID, pa.Idx, store.ActionApproved, store.ActionRunning, "", "", nil, now); err != nil {
		return false, err
	}
	return s.runAction(actx, sc, p, pa, pr, rt, req, now)
}

// runAction dispatches pa's request as the agent pr (an agent door:
// agentGate(doorProposal) has judged it, in startAction) and records what
// it made. A 2xx answer is accepted; any other fails pa with the answer's
// error. A deploy, redeploy or restart then runs until checkRunning finds
// it done; anything else is done once accepted.
func (s *Service) runAction(ctx context.Context, sc *store.Scoped, p store.Proposal, pa store.ProposalAction, pr principal, rt route, req HeldRequest, now time.Time) (bool, error) {
	status, body := s.dispatcher().dispatchAs(ctx, pr, rt, req)
	if status < 200 || status > 299 {
		var eb ErrorBody
		msg := http.StatusText(status)
		if json.Unmarshal(body, &eb) == nil && eb.Error != "" {
			msg = eb.Error
		}
		return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, msg, now)
	}
	made := ""
	switch pa.Method {
	case "Deploy", "Redeploy":
		var res DeployResponse
		if json.Unmarshal(body, &res) != nil || res.DeploymentID == "" {
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, "the answer names no deployment", now)
		}
		made = res.DeploymentID
	case "RestartService":
		var res RestartResponse
		if json.Unmarshal(body, &res) != nil || res.Gen == 0 {
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, "the answer names no restart", now)
		}
		j, err := json.Marshal(restartMade{Service: res.Service, Gen: res.Gen, At: res.At})
		if err != nil {
			return false, err
		}
		made = string(j)
	default:
		return true, s.finishAction(ctx, sc, p, pa, "", now)
	}
	if err := sc.SetActionState(ctx, p.ID, pa.Idx, store.ActionRunning, store.ActionRunning, "", made, nil, now); err != nil {
		return false, err
	}
	pa.MadeID, pa.State, pa.StartedAt = made, store.ActionRunning, now
	return s.checkRunning(ctx, sc, p, pa, now)
}

// restartMade is what a restart action made: the service, its generation
// and when it was asked.
type restartMade struct {
	Service string    `json:"service"`
	Gen     int64     `json:"gen"`
	At      time.Time `json:"at"`
}

// checkRunning checks the running action pa for done (Ruling 14). ended
// is false while it still runs.
func (s *Service) checkRunning(ctx context.Context, sc *store.Scoped, p store.Proposal, pa store.ProposalAction, now time.Time) (bool, error) {
	switch pa.Method {
	case "Deploy", "Redeploy":
		if pa.MadeID == "" {
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, resultRestarted, now)
		}
		d, err := sc.Deployment(ctx, pa.MadeID)
		if errors.Is(err, store.ErrNotFound) {
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, "its deployment is gone", now)
		}
		if err != nil {
			return false, err
		}
		switch d.State {
		case DeployDone:
			return true, s.finishAction(ctx, sc, p, pa, pa.MadeID, now)
		case DeployFailed:
			msg := "the deployment failed"
			if d.Error != "" {
				msg += ": " + d.Error
			}
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, msg, now)
		}
		return false, nil
	case "RestartService":
		var m restartMade
		if json.Unmarshal([]byte(pa.MadeID), &m) != nil || m.Gen == 0 {
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, resultRestarted, now)
		}
		app, err := appNameOf(ctx, sc, p.AppID)
		if err != nil {
			return false, err
		}
		cs, err := s.reportedContainersNow(ctx, sc)
		if err != nil {
			return false, err
		}
		for _, c := range cs {
			if c.App == app && c.Service == m.Service && c.State == "running" && c.Health != "unhealthy" && c.StartedAt.After(m.At) {
				return true, s.finishAction(ctx, sc, p, pa, pa.MadeID, now)
			}
		}
		if now.Sub(pa.StartedAt) >= restartDoneWithin {
			return true, s.failAction(ctx, sc, p, pa, store.ActionRunning, resultRestartSlow, now)
		}
		return false, nil
	}
	return true, s.finishAction(ctx, sc, p, pa, "", now)
}

// appNameOf is the current name of the app with id appID, "" when sc sees
// none.
func appNameOf(ctx context.Context, sc *store.Scoped, appID string) (string, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range apps {
		if a.ID == appID {
			return a.Name, nil
		}
	}
	return "", nil
}

// failAction fails pa (from state from) with msg, skips the rest and fails
// p.
func (s *Service) failAction(ctx context.Context, sc *store.Scoped, p store.Proposal, pa store.ProposalAction, from, msg string, now time.Time) error {
	if err := sc.SetActionState(ctx, p.ID, pa.Idx, from, store.ActionFailed, msg, "", nil, now); err != nil {
		return err
	}
	return s.endProposal(ctx, sc, p, pa.Idx, store.ProposalFailed, now)
}

// finishAction marks pa done and decides what the next action is checked
// against (Ruling 11): the basis now, when it differs from the one pa ran
// on only in fields pa's method changes itself and, for a deploy,
// redeploy or restart, the latest deployment or restart is pa's own.
// Otherwise the next approved action is voided, naming the first field
// changed by someone else.
func (s *Service) finishAction(ctx context.Context, sc *store.Scoped, p store.Proposal, pa store.ProposalAction, made string, now time.Time) error {
	var want Basis
	carried := p.Basis
	for _, a := range p.Actions {
		if a.Idx < pa.Idx && a.State == store.ActionDone && len(a.CarriedBasis) > 0 {
			carried = a.CarriedBasis
		}
	}
	if err := json.Unmarshal(carried, &want); err != nil {
		return fmt.Errorf("the carried basis does not read: %w", err)
	}
	foreign := ""
	var next json.RawMessage
	pr, ok, err := s.actionActor(ctx, sc, p, now)
	if err != nil {
		return err
	}
	if !ok {
		foreign = resultAccessEnded
	} else {
		got, err := s.basisOf(ctx, sc, pr.as(ctx), p.AppID)
		switch {
		case isNotFoundKind(err):
			foreign = basisReason("app_id")
		case err != nil:
			return err
		default:
			for _, f := range basisDiff(want, got) {
				if !slices.Contains(basisEffects[pa.Method], f) {
					foreign = basisReason(f)
					break
				}
			}
			if foreign == "" {
				foreign, err = s.ownLatest(ctx, sc, p.AppID, pa.Method, made, got)
				if err != nil {
					return err
				}
			}
			if foreign == "" {
				if next, err = marshalCanonical(got); err != nil {
					return err
				}
			}
		}
	}
	if err := sc.SetActionState(ctx, p.ID, pa.Idx, store.ActionRunning, store.ActionDone, "", made, next, now); err != nil {
		return err
	}
	if foreign == "" {
		return nil
	}
	for _, a := range p.Actions {
		if a.Idx > pa.Idx && a.State == store.ActionApproved {
			return s.voidFrom(ctx, sc, p, a.Idx, foreign, now)
		}
	}
	return nil
}

// ownLatest checks that the latest deployment (for a deploy or redeploy)
// or restart (for a restart) of the app is the one made, and says what
// changed when it is not.
func (s *Service) ownLatest(ctx context.Context, sc *store.Scoped, appID, method, made string, got Basis) (string, error) {
	switch method {
	case "Deploy", "Redeploy":
		if got.DeploymentID != made {
			return basisReason("deployment_id"), nil
		}
	case "RestartService":
		var m restartMade
		if json.Unmarshal([]byte(made), &m) != nil {
			return "", errors.New("the restart made does not read")
		}
		gens, err := sc.RestartGens(ctx, appID)
		if err != nil {
			return "", err
		}
		if gens[m.Service] != m.Gen {
			return "the service was restarted again since", nil
		}
	}
	return "", nil
}

// isNotFoundKind reports whether err is a KindNotFound ServiceError.
func isNotFoundKind(err error) bool {
	var se *ServiceError
	return errors.As(err, &se) && se.Kind == KindNotFound
}
