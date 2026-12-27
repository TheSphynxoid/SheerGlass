package api

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// handleRedeploy answers POST /v1/apps/{app}/redeploy (Service.Redeploy);
// with ?dry_run=true it answers the plan only (Service.PlanRedeploy).
func (s *Server) handleRedeploy(w http.ResponseWriter, r *http.Request, p principal) {
	dryRun, ok := dryRunParam(w, r)
	if !ok {
		return
	}
	var req RedeployRequest
	if !readJSON(w, r, &req) {
		return
	}
	app := r.PathValue("app")
	if dryRun {
		plan, err := s.PlanRedeploy(r.Context(), p.as(r.Context()), app, req.DeploymentID)
		if err != nil {
			serviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, RedeployResponse{Plan: plan})
		return
	}
	res, err := s.Redeploy(r.Context(), p.as(r.Context()), app, req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// redeployInputs is what a redeploy runs: the latest spec with the images
// the plan chose.
type redeployInputs struct {
	plan        RedeployPlan
	spec        []byte
	specVersion int
	images      map[string]string
	commit      string // the chosen deployment's
}

// errRefused is a redeploy refused while planning (audited as deploy.failed
// by Redeploy, not by a dry run).
type errRefused struct{ *ServiceError }

func (e errRefused) Unwrap() error { return e.ServiceError }

// planRedeploy works out a redeploy of deploymentID ("" = the latest). The
// images are the latest deployment's, overlaid with the chosen one's for the
// services in the current spec. KindNotFound for an unknown deployment (or
// another app's); KindInvalid for a service that builds an image that no
// deployment has one for.
func (s *Service) planRedeploy(ctx context.Context, sc *store.Scoped, app, deploymentID string) (redeployInputs, error) {
	var in redeployInputs
	if err := checkApp(app); err != nil {
		return in, err
	}
	raw, specVersion, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return in, s.noSpec(ctx, sc, app)
	}
	if unreadable(err) {
		return in, serviceErr(KindConflict, "the stored spec of app %q can't be read: deploy it again from its file", app)
	}
	if err != nil {
		return in, err
	}
	sp, err := spec.Parse(raw)
	if err != nil {
		return in, err
	}
	deps, err := sc.DeploymentsLimit(ctx, app, 1)
	if err != nil {
		return in, err
	}
	if len(deps) == 0 {
		return in, errRefused{serviceErr(KindNotFound, "app %q has no deployments", app).(*ServiceError)}
	}
	latest, chosen := deps[0], deps[0]
	if deploymentID != "" && deploymentID != latest.ID {
		chosen, err = sc.Deployment(ctx, deploymentID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && chosen.App != app) {
			return in, serviceErr(KindNotFound, "app %q has no deployment %q", app, deploymentID)
		}
		if err != nil {
			return in, err
		}
	}
	in.spec, in.specVersion, in.commit = raw, specVersion, chosen.Commit
	in.images = map[string]string{}
	in.plan = RedeployPlan{From: chosen.ID, Changes: []ImageChange{}, Ignored: []string{}}
	for _, svc := range slices.Sorted(maps.Keys(sp.Services)) {
		to, ok := chosen.Images[svc]
		if !ok {
			to, ok = latest.Images[svc]
		}
		if !ok {
			if sp.Services[svc].Build != nil {
				return in, errRefused{serviceErr(KindInvalid, "service %q has no image in any deployment; deploy it with sheerglass deploy", svc).(*ServiceError)}
			}
			continue
		}
		in.images[svc] = to
		if from := latest.Images[svc]; from != to {
			in.plan.Changes = append(in.plan.Changes, ImageChange{Service: svc, From: from, To: to})
		}
	}
	for _, svc := range slices.Sorted(maps.Keys(chosen.Images)) {
		if _, ok := sp.Services[svc]; !ok {
			in.plan.Ignored = append(in.plan.Ignored, svc)
		}
	}
	// An image stored before the rule may hold a password: refused as a new
	// one is, before anything is held or written.
	if msg, err := newImagesRefusal(ctx, sc, app, nil, sp, in.images); err != nil {
		return in, err
	} else if msg != "" {
		return in, errRefused{serviceErr(KindInvalid, "%s", msg).(*ServiceError)}
	}
	return in, nil
}

// PlanRedeploy reports what Redeploy would change; it writes nothing.
func (s *Service) PlanRedeploy(ctx context.Context, a Actor, app, deploymentID string) (RedeployPlan, error) {
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return RedeployPlan{}, err
	}
	in, err := s.planRedeploy(ctx, sc, app, deploymentID)
	var ref errRefused
	if errors.As(err, &ref) {
		err = ref.ServiceError
	}
	return in.plan, err
}

// Redeploy runs the latest deployment again, or a chosen earlier
// deployment's images, with the latest spec, the current overrides and
// secrets. It goes through Deploy's path (the same checks, audit and
// recompose); deploy.start data gains redeploy_of.
func (s *Service) Redeploy(ctx context.Context, a Actor, app string, req RedeployRequest) (RedeployResponse, error) {
	return s.redeployApp(ctx, a, app, req, redeploy{})
}

// redeployApp is Redeploy with what rd adds (its of and specVersion are
// set here): a domain change's redeploy rewrites the tunnel's routes even
// when the app has no domain before or after, and an access change's
// stores the change with its deployment.
func (s *Service) redeployApp(ctx context.Context, a Actor, app string, req RedeployRequest, rd redeploy) (RedeployResponse, error) {
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, deployPerm(rd.domainChange))
	if err != nil {
		return RedeployResponse{}, err
	}
	in, err := s.planRedeploy(ctx, sc, app, req.DeploymentID)
	var ref errRefused
	if errors.As(err, &ref) {
		depID, idErr := newDeploymentID()
		if idErr != nil {
			return RedeployResponse{}, idErr
		}
		if err := s.auditDeployFailed(ctx, a, app, depID, ref.Message, false); err != nil {
			return RedeployResponse{}, err
		}
		return RedeployResponse{}, ref.ServiceError
	}
	if err != nil {
		return RedeployResponse{}, err
	}
	rd.of, rd.specVersion = in.plan.From, in.specVersion
	res, err := s.deploy(ctx, a, app, DeployRequest{Spec: string(in.spec), Images: in.images, Commit: in.commit}, rd)
	if err != nil {
		return RedeployResponse{}, err
	}
	return RedeployResponse{DeployResponse: res, Plan: in.plan}, nil
}
