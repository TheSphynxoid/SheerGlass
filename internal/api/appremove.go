package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Removing an app that was never deployed: one made by a typing error, say.
// Nothing of it was made on a node, so removing it is records only. It has
// two steps, as a move has: PlanRemoveApp says everything that goes with
// the app, and the removal carries the digest of the plan that was shown.
//
// Whatever is kept under the app's name or id goes (store.RemoveApp), but
// for the audit log. Access limited to the app is revoked, never narrowed,
// exactly as a move does it: an empty limit would mean every app. An app
// with any record of a deployment is refused.

// appRemoveAction is the audit action of a removal: its data names the
// secrets, overrides, rules and access that went, never a value.
const appRemoveAction = "app.remove"

// removePlanChanged refuses a removal whose plan is no longer the one shown.
const removePlanChanged = "what removing app %q takes with it changed since you looked, so nothing was removed; look again"

// AppRemovePlan is everything that goes with an app that was never
// deployed: its secrets and dashboard overrides by name, the access limited
// to it (lines as a move's plan has them), the notification rules, how many
// people's mutes, and how many requests that wait for approval are refused.
// Digest is of all that but the approvals; the removal carries it. Never a
// value.
type AppRemovePlan struct {
	App       string   `json:"app"`
	Secrets   []string `json:"secrets"`
	Overrides []string `json:"overrides"`
	Dropped   []string `json:"dropped"`
	Rules     []string `json:"rules"`
	Mutes     int      `json:"mutes"`
	Approvals int      `json:"approvals"`
	Digest    string   `json:"digest"`
}

// RemoveAppRequest is the body of POST /v1/apps/{app}/remove: the digest of
// the plan that was confirmed.
type RemoveAppRequest struct {
	Plan string `json:"plan"`
}

// canRemoveApps refuses a unless it may both rename an app and set its
// secrets, on the organisation: making an app needs the one or the other,
// and neither permission holds the other.
func canRemoveApps(a Actor) error {
	if err := needPerm(a, authz.AppManage); err != nil {
		return err
	}
	return needPerm(a, authz.SecretsWrite)
}

// planRemoveApp is the plan of removing app, and app's id, read through own,
// a handle on every app bound to tx. It refuses an app that isn't there, is
// being renamed or moved, or was deployed.
func (s *Service) planRemoveApp(ctx context.Context, tx *store.Store, own *store.Scoped, app string) (AppRemovePlan, string, error) {
	recs, err := own.AppRecords(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return AppRemovePlan{}, "", appNotFound(app)
	}
	if err != nil {
		return AppRemovePlan{}, "", err
	}
	if err := s.refuseChanging(ctx, own, app, recs.ID); err != nil {
		return AppRemovePlan{}, "", err
	}
	if len(recs.Deployed) > 0 {
		return AppRemovePlan{}, "", serviceErr(KindConflict, "app %q was deployed, or something of it ran, so it can't be removed: only an app that was never deployed can", app)
	}
	p := AppRemovePlan{App: app, Overrides: nonNil(recs.Overrides), Secrets: []string{}, Rules: []string{}, Mutes: recs.Mutes}
	for _, r := range recs.RulesRemoved {
		p.Rules = append(p.Rules, fmt.Sprintf("%s is deleted: it is for this app alone", r))
	}
	for _, r := range recs.RulesNarrowed {
		p.Rules = append(p.Rules, fmt.Sprintf("%s stays, for its other apps", r))
	}
	ms, err := s.vault.List(ctx, own, app)
	if err != nil {
		return AppRemovePlan{}, "", err
	}
	var set []time.Time
	for _, m := range ms {
		p.Secrets, set = append(p.Secrets, m.Name), append(set, m.SetAt)
	}
	org, err := tx.Org(ctx, own.Org())
	if err != nil {
		return AppRemovePlan{}, "", err
	}
	d, err := own.AppAccess(ctx, recs.ID)
	if err != nil {
		return AppRemovePlan{}, "", err
	}
	if p.Dropped, err = s.accessLines(ctx, tx, own, app, org.Slug, d); err != nil {
		return AppRemovePlan{}, "", err
	}
	// The approvals are shown, and not in the digest: the request of an
	// agent to remove the app is one of them.
	if p.Digest, err = digestOf(struct {
		Plan  AppRemovePlan
		AppID string
		Set   []time.Time
	}{p, recs.ID, set}); err != nil {
		return AppRemovePlan{}, "", err
	}
	p.Approvals = d.Holds
	return p, recs.ID, nil
}

// PlanRemoveApp says what removing a's organisation's app app, which was
// never deployed, takes with it, and the digest RemoveApp needs. It writes
// nothing. An app that was deployed is refused (KindConflict). It needs
// app.manage and secrets.write on the organisation, and membership.
func (s *Service) PlanRemoveApp(ctx context.Context, a Actor, app string) (AppRemovePlan, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "PlanRemoveApp"); err != nil {
		return AppRemovePlan{}, err
	}
	if err := canRemoveApps(a); err != nil {
		return AppRemovePlan{}, err
	}
	if err := checkApp(app); err != nil {
		return AppRemovePlan{}, err
	}
	all, err := s.scope(ctx, a, authz.AppManage)
	if err != nil {
		return AppRemovePlan{}, err
	}
	var p AppRemovePlan
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		var err error
		p, _, err = s.planRemoveApp(ctx, tx, all.In(tx), app)
		return err
	})
	return p, err
}

// RemoveApp removes a's organisation's app app, which was never deployed,
// with everything PlanRemoveApp says, if plan is still the digest of that;
// it returns what went. The check that it was never deployed, the plan and
// the removal are one transaction. The name is free at once, and a new app
// with it is another one. Audited as app.remove, each secret as
// secret.delete and a member left without any role as member.remove.
func (s *Service) RemoveApp(ctx context.Context, a Actor, app, plan string) (AppRemovePlan, error) {
	ctx = a.with(ctx)
	if err := canRemoveApps(a); err != nil {
		return AppRemovePlan{}, err
	}
	if err := checkApp(app); err != nil {
		return AppRemovePlan{}, err
	}
	if plan == "" {
		return AppRemovePlan{}, serviceErr(KindInvalid, "removing an app needs the digest of its plan (plan): read what goes with it first, then confirm that plan")
	}
	all, err := s.scope(ctx, a, authz.AppManage)
	if err != nil {
		return AppRemovePlan{}, err
	}
	s.heldHook(heldTx, app)
	var p AppRemovePlan
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		own := all.In(tx)
		var id string
		var err error
		if p, id, err = s.planRemoveApp(ctx, tx, own, app); err != nil {
			return err
		}
		if p.Digest != plan {
			return serviceErrCode(KindConflict, CodePlanChanged, removePlanChanged, app)
		}
		if err := s.dropAccess(ctx, tx, own, a, app, id, s.now(), "removed"); err != nil {
			return err
		}
		for _, name := range p.Secrets {
			if _, err := s.vault.Delete(ctx, own, app, name, a.Name); err != nil {
				return err
			}
		}
		// While the app is there, so that the entry has its id.
		if _, err := s.log.With(own).Append(ctx, audit.Entry{OrgID: own.Org(), Actor: a.Name, Action: appRemoveAction, Target: app, App: app,
			Data: map[string]any{"secrets": p.Secrets, "overrides": p.Overrides, "dropped": p.Dropped, "rules": p.Rules}}); err != nil {
			return err
		}
		_, err = own.RemoveApp(ctx, app)
		return err
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return AppRemovePlan{}, err
		}
		return AppRemovePlan{}, fmt.Errorf("api: remove app %s: %w", app, err)
	}
	return p, nil
}

// removeAppRule holds every removal of an app. The summary says what goes
// with it, and the approval is void once that changed. A request without a
// plan is refused by its method whatever is stored.
func removeAppRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	var body RemoveAppRequest
	app := req.Path["app"]
	if !decodeBody(req, &body) || body.Plan == "" || checkApp(app) != nil {
		return Risk{}, nil
	}
	p, err := s.PlanRemoveApp(ctx, a, app)
	summary := "remove the app " + app + ", which was never deployed, for good"
	if err == nil {
		var with []string
		if len(p.Secrets) > 0 {
			with = append(with, plural(len(p.Secrets), "secret")+" ("+strings.Join(p.Secrets, ", ")+")")
		}
		with = append(with, p.Dropped...)
		if len(with) > 0 {
			summary += ", with " + strings.Join(with, "; ")
		}
	}
	return plannedRisk(summary, body.Plan, p.Digest, err)
}

// handlePlanRemoveApp answers GET /v1/apps/{app}/remove
// (Service.PlanRemoveApp).
func (s *Server) handlePlanRemoveApp(w http.ResponseWriter, r *http.Request, p principal) {
	plan, err := s.PlanRemoveApp(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// handleRemoveApp answers POST /v1/apps/{app}/remove (Service.RemoveApp).
func (s *Server) handleRemoveApp(w http.ResponseWriter, r *http.Request, p principal) {
	var req RemoveAppRequest
	if !readJSON(w, r, &req) {
		return
	}
	plan, err := s.RemoveApp(r.Context(), p.as(r.Context()), r.PathValue("app"), req.Plan)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}
