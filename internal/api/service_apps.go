package api

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Reads of apps for the Apps and App pages, the API and the CLI. Each is
// scoped to org; an app that is not there is KindNotFound.

const (
	// DefaultDeployments is how many deployments Deployments returns when
	// no limit is given, and how many AppDetail lists.
	DefaultDeployments = 20
	// MaxDeployments caps the limit of Deployments.
	MaxDeployments = 100
)

// DeriveAppStatus is the status of an app from its latest deployment d
// (nil: never deployed) and what the nodes report of its containers st.
// The Overview badge is a finer wording of the same decision: Deploying,
// Failed, Unknown (and Waiting, when no container is reported yet),
// then Unhealthy and Restarting (degraded) and Running.
func DeriveAppStatus(d *Deployment, st AppContainers) string {
	switch {
	case d == nil:
		return StatusNone
	case d.State == DeployFailed:
		return StatusFailed
	case d.State != DeployDone:
		return StatusDeploying
	case st.Unknown:
		return StatusUnknown
	case st.Failed > 0, st.Restarting > 0:
		return StatusDegraded
	case st.Running == 0:
		return StatusUnknown // no containers reported yet
	}
	return StatusRunning
}

// appNodes returns the names of the nodes holding each of sc's apps'
// fragments, and every node's name by ID.
func (s *Service) appNodes(ctx context.Context, sc *store.Scoped) (map[string][]string, map[string]string, error) {
	nodes, err := s.st.Nodes(ctx, sc.Org())
	if err != nil {
		return nil, nil, err
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	frags, err := fragmentRows(ctx, sc) // their places only
	if err != nil {
		return nil, nil, err
	}
	out := map[string][]string{}
	for _, f := range frags {
		n, ok := names[f.node]
		if !ok {
			n = f.node
		}
		out[f.app] = append(out[f.app], n)
	}
	for _, ns := range out {
		sort.Strings(ns)
	}
	return out, names, nil
}

// summary builds app's summary from its latest spec raw.
func (s *Service) summary(ctx context.Context, sc *store.Scoped, app string, raw []byte, states map[string]AppContainers, nodes map[string][]string) (AppSummary, error) {
	sum := AppSummary{Name: app, Domains: []string{}, Node: strings.Join(nodes[app], ", ")}
	if a, err := listsAside(effectiveSpec(ctx, sc, app, raw)); err == nil {
		if ds := domains(a); len(ds) > 0 {
			sum.Domains = ds
		}
	}
	ds, err := sc.DeploymentsLimit(ctx, app, 1)
	if err != nil {
		return AppSummary{}, err
	}
	if len(ds) > 0 {
		sum.LatestDeployment = toDeployment(ds[0])
	}
	sum.Status = DeriveAppStatus(sum.LatestDeployment, states[app])
	return sum, nil
}

// undeployedApps lists sc's apps that have no spec, by name: apps that were
// never deployed. Each exists, whether or not it holds a secret: it can have
// roles and tokens limited to it, and it holds its name, so it is listed
// until it is removed (RemoveApp).
func undeployedApps(ctx context.Context, sc *store.Scoped, deployed []string) ([]string, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range apps {
		if !slices.Contains(deployed, a.Name) {
			out = append(out, a.Name)
		}
	}
	return out, nil
}

// undeployed reports whether app, which has no spec, is one of
// undeployedApps.
func (s *Service) undeployed(ctx context.Context, sc *store.Scoped, app string) (bool, error) {
	id, err := readAppID(ctx, sc, app)
	return id != "", err
}

// noSpec is the answer for what needs the spec of app, which has none: that it
// was never deployed, if sc reaches such an app, else that there is none.
func (s *Service) noSpec(ctx context.Context, sc *store.Scoped, app string) error {
	if ok, err := s.undeployed(ctx, sc, app); err != nil {
		return err
	} else if ok {
		return serviceErr(KindConflict, "app %q was never deployed: deploy it first", app)
	}
	return serviceErr(KindNotFound, "app %q has no spec", app)
}

// undeployedSummary is the summary of an app that was never deployed.
func undeployedSummary(app string) AppSummary {
	return AppSummary{Name: app, Status: StatusNone, Domains: []string{}}
}

// Apps lists the apps a may read (app.read), by name, each with its
// status, node, domains and latest deployment. An app that was never
// deployed is among them, with StatusNone.
func (s *Service) Apps(ctx context.Context, a Actor) ([]AppSummary, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	return s.apps(ctx, sc)
}

// apps is Apps over sc's apps.
func (s *Service) apps(ctx context.Context, sc *store.Scoped) ([]AppSummary, error) {
	apps, err := specApps(ctx, sc)
	if err != nil {
		return nil, err
	}
	waiting, err := undeployedApps(ctx, sc, apps)
	if err != nil {
		return nil, err
	}
	out := []AppSummary{}
	for _, app := range waiting {
		out = append(out, undeployedSummary(app))
	}
	if len(apps) == 0 {
		return out, nil
	}
	states, err := s.appContainerStates(ctx, sc)
	if err != nil {
		return nil, err
	}
	nodes, _, err := s.appNodes(ctx, sc)
	if err != nil {
		return nil, err
	}
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil && !unreadable(err) { // one that can't be read is listed without its domains
			return nil, err
		}
		sum, err := s.summary(ctx, sc, app, raw, states, nodes)
		if err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	slices.SortFunc(out, func(a, b AppSummary) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// undeployedDetail is the detail of an app that was never deployed.
func undeployedDetail(ctx context.Context, sc *store.Scoped, app string) (AppDetail, error) {
	d := AppDetail{AppSummary: undeployedSummary(app), Spec: []SpecField{}, Exposed: []ExposedDomain{},
		Containers: []AppContainer{}, Resources: []string{}, Deployments: []Deployment{}}
	return d, setAppState(ctx, sc, &d)
}

// setAppState reads into d what is being done to its app as a whole.
func setAppState(ctx context.Context, sc *store.Scoped, d *AppDetail) error {
	state, since, err := sc.AppState(ctx, d.Name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if state != store.AppStateNone {
		d.State, d.StateSince = state, timePtr(since)
	}
	return nil
}

// App returns one app: its summary, the latest spec with an explanation
// of each value, the containers its nodes report, its last
// DefaultDeployments deployments and its own warnings (WarnOlderBuild).
// An app a may not read (app.read) is KindNotFound, as an unknown one is.
// One that was never deployed has StatusNone, spec version 0 and nothing
// else.
func (s *Service) App(ctx context.Context, a Actor, app string) (AppDetail, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return AppDetail{}, err
	}
	raw, version, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		if ok, err := s.undeployed(ctx, sc, app); err != nil {
			return AppDetail{}, err
		} else if !ok {
			return AppDetail{}, serviceErr(KindNotFound, "app %q not found", app)
		}
		return undeployedDetail(ctx, sc, app)
	}
	if err != nil {
		return AppDetail{}, err
	}
	states, err := s.appContainerStates(ctx, sc)
	if err != nil {
		return AppDetail{}, err
	}
	nodes, names, err := s.appNodes(ctx, sc)
	if err != nil {
		return AppDetail{}, err
	}
	sum, err := s.summary(ctx, sc, app, raw, states, nodes)
	if err != nil {
		return AppDetail{}, err
	}
	d := AppDetail{AppSummary: sum, SpecVersion: version, Spec: []SpecField{}, Exposed: []ExposedDomain{},
		Containers: []AppContainer{}, Resources: []string{}}
	if a, err := spec.Parse(raw); err == nil {
		ovr, err := sc.Overrides(ctx, app)
		if err != nil {
			return AppDetail{}, err
		}
		dom := domainOverrides(ovr)
		gates, routeGates, err := s.listGates(ctx, sc, app)
		if err != nil {
			return AppDetail{}, err
		}
		for _, rn := range slices.Sorted(maps.Keys(a.Routes)) {
			r := a.Routes[rn]
			d.Routes = append(d.Routes, RouteAccess{Route: rn, Domain: r.Domain, Port: r.Port,
				Everybody: r.Allow == nil, Allow: wireList(r.Allow), Gate: routeGates[rn]})
		}
		for _, sn := range slices.Sorted(maps.Keys(a.Services)) {
			e := a.Services[sn].Expose
			if e == nil {
				continue
			}
			x := ExposedDomain{Service: sn, Domain: e.Domain, FileDomain: e.Domain, Access: accessOf(app, sn, a.Services[sn], ovr).ServiceAccess}
			x.Access.Gate = gates[sn]
			if o, ok := dom[sn]; ok {
				x.Domain, x.Overridden = o.Value, true // "" for one that can't be read
			}
			d.Exposed = append(d.Exposed, x)
		}
		docs := spec.FieldDocs()
		for _, f := range spec.Fields(a) {
			d.Spec = append(d.Spec, SpecField{Path: f.Path, Value: f.Value, Explain: docs[f.Key]})
		}
		for rn, res := range a.Resources {
			d.Resources = append(d.Resources, rn)
			if res.Volume == nil {
				d.LogResources = append(d.LogResources, rn)
			}
		}
		sort.Strings(d.Resources)
		sort.Strings(d.LogResources)
		for _, jn := range slices.Sorted(maps.Keys(a.Jobs)) {
			j := a.Jobs[jn]
			info := JobInfo{Name: jn, Service: j.Service, Command: nonNil(j.Command), Schedule: j.Schedule,
				Timezone: j.Timezone, Concurrency: j.Concurrency}
			if sched, err := j.Cron(); err == nil {
				info.Next = timePtr(nextFire(sched, time.Now()))
			}
			d.Jobs = append(d.Jobs, info)
		}
	}
	cs, err := s.reportedContainersNow(ctx, sc)
	if err != nil {
		return AppDetail{}, err
	}
	for _, c := range cs {
		if c.App == app {
			n, ok := names[c.NodeID]
			if !ok {
				n = c.NodeID
			}
			d.Containers = append(d.Containers, AppContainer{Node: n, ContainerState: c.ContainerState})
		}
	}
	if d.Deployments, err = s.deployments(ctx, sc, app, DefaultDeployments); err != nil {
		return AppDetail{}, err
	}
	if d.Warnings, err = olderBuildWarningsOf(ctx, s.st, sc, app); err != nil {
		return AppDetail{}, err
	}
	gate, err := s.gateClosedWarnings(ctx, sc, app, nil)
	if err != nil {
		return AppDetail{}, err
	}
	d.Warnings = append(d.Warnings, gate...)
	closedRoutes, err := s.routeClosedWarnings(ctx, sc, app)
	if err != nil {
		return AppDetail{}, err
	}
	d.Warnings = append(d.Warnings, closedRoutes...)
	unreadAccess, err := accessUnreadableWarnings(ctx, sc, app)
	if err != nil {
		return AppDetail{}, err
	}
	d.Warnings = append(d.Warnings, unreadAccess...)
	direct, err := s.directWarnings(ctx, sc, app)
	if err != nil {
		return AppDetail{}, err
	}
	d.Warnings = append(d.Warnings, direct...)
	if err := setAppState(ctx, sc, &d); err != nil {
		return AppDetail{}, err
	}
	if err := s.renameNotice(ctx, sc, a, app, &d); err != nil {
		return AppDetail{}, err
	}
	return d, nil
}

// Deployments lists an app's deployments, newest first: limit of them, 0
// meaning DefaultDeployments, at most MaxDeployments. A negative limit is
// KindInvalid. An app a may not read (app.read) is KindNotFound, as an
// unknown one is.
func (s *Service) Deployments(ctx context.Context, a Actor, app string, limit int) ([]Deployment, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	return s.deployments(ctx, sc, app, limit)
}

// deployments is Deployments through sc.
func (s *Service) deployments(ctx context.Context, sc *store.Scoped, app string, limit int) ([]Deployment, error) {
	switch {
	case limit < 0:
		return nil, serviceErr(KindInvalid, "limit must be a non-negative number")
	case limit == 0:
		limit = DefaultDeployments
	case limit > MaxDeployments:
		limit = MaxDeployments
	}
	if _, _, err := sc.LatestSpec(ctx, app); errors.Is(err, store.ErrNotFound) {
		if ok, err := s.undeployed(ctx, sc, app); err != nil {
			return nil, err
		} else if !ok {
			return nil, serviceErr(KindNotFound, "app %q not found", app)
		}
		return []Deployment{}, nil
	} else if err != nil && !unreadable(err) {
		return nil, err
	}
	ds, err := sc.DeploymentsLimit(ctx, app, limit)
	if err != nil {
		return nil, err
	}
	out := make([]Deployment, len(ds))
	for i, d := range ds {
		out[i] = *toDeployment(d)
	}
	return out, nil
}

// ListSecrets lists an app's secret names with when each was last set,
// never a value. app may be the platform's own (backup.PlatformApp). An app
// that isn't there is KindNotFound. It is member-only.
func (s *Service) ListSecrets(ctx context.Context, a Actor, app string) ([]SecretInfo, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "ListSecrets"); err != nil {
		return nil, err
	}
	if app != backup.PlatformApp {
		if err := checkApp(app); err != nil {
			return nil, err
		}
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	ms, err := s.vault.List(ctx, sc, app)
	if errors.Is(err, store.ErrOutOfScope) {
		return nil, serviceErr(KindNotFound, "app %q not found", app)
	}
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 && app != backup.PlatformApp {
		if ok, err := s.undeployed(ctx, sc, app); err != nil {
			return nil, err
		} else if !ok {
			return nil, appNotFound(app)
		}
	}
	out := make([]SecretInfo, len(ms))
	for i, m := range ms {
		out[i] = SecretInfo{Name: m.Name, UpdatedAt: m.SetAt}
		if app == backup.PlatformApp {
			out[i].ManagedBy = settingsGroupOf(m.Name)
			if out[i].Box, err = s.boxSecret(ctx, a.Org, m.Name); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// handleApps answers GET /v1/apps (Service.Apps).
func (s *Server) handleApps(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.Apps(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleApp answers GET /v1/apps/{app} (Service.App).
func (s *Server) handleApp(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.App(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDeployments answers GET /v1/apps/{app}/deployments?limit=
// (Service.Deployments).
func (s *Server) handleDeployments(w http.ResponseWriter, r *http.Request, p principal) {
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a non-negative number")
			return
		}
		limit = n
	}
	out, err := s.Deployments(r.Context(), p.as(r.Context()), r.PathValue("app"), limit)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSecrets answers GET /v1/apps/{app}/secrets (Service.ListSecrets).
func (s *Server) handleSecrets(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.ListSecrets(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// settingsGroupOf is the Settings group whose secret setting is kept in the
// vault under name ("" when none is).
func settingsGroupOf(name string) string {
	for _, e := range settings.All() {
		if e.VaultName == name {
			return string(e.Group)
		}
	}
	return ""
}

// UndeployedApps lists, by name, the apps that exist and were never
// deployed, of those a may read (app.read): those of Apps with StatusNone,
// without reading what the others are.
func (s *Service) UndeployedApps(ctx context.Context, a Actor) ([]string, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	deployed, err := specApps(ctx, sc)
	if err != nil {
		return nil, err
	}
	return undeployedApps(ctx, sc, deployed)
}
