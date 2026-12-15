package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// RestartResponse is what RestartService did: the service's new restart
// generation, when it was raised, and the nodes whose assignment now
// replaces the service's containers.
type RestartResponse struct {
	App     string    `json:"app"`
	Service string    `json:"service"`
	Gen     int64     `json:"gen"`
	At      time.Time `json:"at"`
	Nodes   []string  `json:"nodes"`
}

// handleRestartService answers POST /v1/apps/{app}/services/{service}/restart
// (Service.RestartService).
func (s *Server) handleRestartService(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	res, err := s.RestartService(r.Context(), p.as(r.Context()), app, r.PathValue("service"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// RestartService restarts one service of app without a new deployment: it
// raises the service's restart generation and composes the app's nodes
// again, in one transaction, then audits service.restart. Compose puts the
// generation into the service's containers, so their config hash changes
// and each node's agent replaces them through the service's update mode
// (a start-first service rolls with no downtime). An unknown app, or a
// service its latest spec lacks, is KindNotFound; an app with a deployment
// running, or on no node, is KindConflict.
func (s *Service) RestartService(ctx context.Context, a Actor, app, service string) (RestartResponse, error) {
	ctx = a.with(ctx)
	if err := checkApp(app); err != nil {
		return RestartResponse{}, err
	}
	if !appNameRe.MatchString(service) {
		return RestartResponse{}, serviceErr(KindInvalid, "service is not a valid service name")
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return RestartResponse{}, err
	}
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return RestartResponse{}, err
	}
	if appID == "" {
		return RestartResponse{}, serviceErr(KindNotFound, "app %q not found", app)
	}
	s.heldHook(heldRead, app)
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return RestartResponse{}, err
	}
	if sp == nil {
		return RestartResponse{}, serviceErr(KindNotFound, "app %q not found", app)
	}
	if _, ok := sp.Services[service]; !ok {
		return RestartResponse{}, serviceErr(KindNotFound, "app %q has no service %q", app, service)
	}
	frags, err := fragments(ctx, sc)
	if err != nil {
		return RestartResponse{}, err
	}
	var nodeIDs []string
	for _, f := range frags {
		if f.app == app && !slices.Contains(nodeIDs, f.node) {
			nodeIDs = append(nodeIDs, f.node)
		}
	}
	if len(nodeIDs) == 0 {
		return RestartResponse{}, serviceErr(KindConflict, "app %q runs on no node; deploy it first", app)
	}
	all, err := s.st.AllNodes(ctx)
	if err != nil {
		return RestartResponse{}, err
	}
	names := map[string]string{}
	for _, n := range all {
		names[n.ID] = n.Name
	}
	// Vault reads happen before the transaction (see recompose).
	in, err := s.nodeInputs(ctx, nodeIDs, nil)
	if err != nil {
		return RestartResponse{}, err
	}
	at := s.now()
	res := RestartResponse{App: app, Service: service, At: at, Nodes: []string{}}
	var woken []string
	s.heldHook(heldTx, app)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		if err := s.refuseChanging(ctx, txs, app, appID); err != nil {
			return err
		}
		busy, err := txs.AppBusy(ctx, app, at)
		if err != nil {
			return err
		}
		if busy.Deployments > 0 {
			return serviceErr(KindConflict, "%s is deploying; restart after it ends", app)
		}
		if res.Gen, err = txs.BumpRestart(ctx, appID, service, a.Name, at); err != nil {
			return err
		}
		effects, w, err := s.recomposeIn(ctx, tx, nodeIDs, names, in)
		if err != nil {
			return err
		}
		woken = w
		for _, e := range effects {
			res.Nodes = append(res.Nodes, e.Node)
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "service.restart",
			Target: app + "/" + service, App: app,
			Data: map[string]any{"app": app, "service": service, "gen": res.Gen, "nodes": res.Nodes}})
		return err
	})
	if err != nil {
		return RestartResponse{}, err
	}
	for _, id := range woken {
		s.wakeNode(id)
	}
	return res, nil
}

// restartRule judges a restart: risky ("brief downtime") when the service
// is stop-first and is running and not unhealthy now, since stopping it
// takes down what works; otherwise (start-first, which rolls, or a service
// already down or unhealthy) not risky.
func restartRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	app, service := req.Path["app"], req.Path["service"]
	r := Risk{Summary: fmt.Sprintf("restart %s of %s", service, app)}
	sc, err := s.ruleScope(ctx, a, authz.Deploy)
	if sc == nil || err != nil {
		return Risk{}, err
	}
	sp, err := storedApp(ctx, sc, app)
	if err != nil || sp == nil {
		return r, nil // RestartService refuses it: it does nothing
	}
	sv, ok := sp.Services[service]
	if !ok || updateMode(sv) != "stop-first" {
		return r, nil
	}
	cs, err := s.reportedContainersNow(ctx, sc)
	if err != nil {
		return Risk{}, err
	}
	for _, c := range cs {
		if c.App == app && c.Service == service && c.State == "running" && c.Health != "unhealthy" {
			r.Risky, r.Summary = true, fmt.Sprintf("restart %s of %s: brief downtime", service, app)
			return r, nil
		}
	}
	return r, nil
}
