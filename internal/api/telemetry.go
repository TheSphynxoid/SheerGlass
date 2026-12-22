package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// Telemetry in deploys and queries. One node (setting telemetry.node) holds
// the collector and stores; its assignment ends with them, after the
// ingress containers, and every other container there logs through the
// fluentd driver to sg-otel. Services placed there get the platform env
// (OTLP endpoint, resource attributes); other nodes get neither. Logs and
// metrics are read from the stores on 127.0.0.1, where sheerglassd runs.

// telemetryPlatform is what compose needs to add the telemetry containers.
type telemetryPlatform struct {
	conf     config.TelemetryConf
	nodeID   string
	nodeName string
}

// telemetryNode returns the telemetry node's platform part under snap,
// nil when telemetry is off or its node is not registered.
func telemetryNode(snap *settings.Snapshot, nodes []store.Node) *telemetryPlatform {
	tel := snap.Telemetry
	if tel.Node == "" {
		return nil
	}
	for _, n := range nodes {
		if n.Name == tel.Node {
			return &telemetryPlatform{conf: tel, nodeID: n.ID, nodeName: n.Name}
		}
	}
	return nil
}

// platformEnv is the resolver's PlatformEnv for app under snap: the
// telemetry env for services placed on the telemetry node, none elsewhere
// (nil without telemetry).
func platformEnv(snap *settings.Snapshot, org, app string) func(string, store.Node) map[string]string {
	node := snap.Telemetry.Node
	if node == "" {
		return nil
	}
	return func(service string, n store.Node) map[string]string {
		if n.Name != node {
			return nil
		}
		return telemetry.PlatformEnv(org, app, service)
	}
}

// appNetKey is an app network as a composed assignment labels it: the
// organisation and app (its current name) of the labels, and its name.
type appNetKey struct{ org, app, net string }

// add makes every container of a, the composed assignment of the telemetry
// node, ship its logs to sg-otel, then appends the telemetry containers,
// network and volumes; sg-otel joins every app network of a and receives
// that app's OTLP there (an app network is one labelled with its
// organisation and app; any other is not joined). A network name that two
// apps share (a name clash kept from before v0.16.0) says nothing of which
// app sent what, so sg-otel does not join it and its apps' OTLP is not
// received until the clash is resolved.
//
// What arrives on an app network is stamped with the app's data identity
// (idents, by the network's labels and name), which a rename or a move
// never changes: sg-otel's configuration, and so sg-otel, stays as it was
// through one, and no two apps' identities are alike. A network with no
// identity in idents is stamped with its labels.
//
// stats says that the node's agent measures the containers and sends the
// figures to VictoriaMetrics itself (it announced stats=1): the assignment
// then names the store's port (model.Assignment.Stats), and sg-otel gets no
// Docker socket, unless the operator chose to keep it
// (telemetry.collector_docker_socket), when the agent is sent no port.
func (t *telemetryPlatform) add(org, deployment string, a *model.Assignment, idents map[appNetKey]store.DataIdentity, stats bool) error {
	byName := map[string]telemetry.AppNet{}
	shared := map[string]bool{}
	for _, n := range a.Networks {
		org, app := n.Labels[resolve.LabelOrg], n.Labels[resolve.LabelApp]
		if app == resolve.PlatformApp || org == "" || app == "" {
			continue
		}
		an := telemetry.AppNet{Name: n.Name, Org: org, App: app}
		if d, ok := idents[appNetKey{org: org, app: app, net: n.Name}]; ok {
			an.Org, an.App = d.Org, d.Name
		}
		if was, ok := byName[n.Name]; ok && was != an {
			shared[n.Name] = true
		}
		byName[n.Name] = an
	}
	var nets []telemetry.AppNet
	for name, an := range byName {
		if !shared[name] {
			nets = append(nets, an)
		}
	}
	for i := range a.Containers {
		if err := telemetry.ShipLogs(&a.Containers[i]); err != nil {
			return err
		}
	}
	cs, ns, vs, err := telemetry.Platform(t.conf, org, deployment, t.nodeName, nets, stats)
	if err != nil {
		return err
	}
	if stats && !telemetry.SocketForCollector(t.conf, stats) {
		a.Stats = &model.StatsTarget{Port: t.conf.VMPort, Host: t.nodeName}
	}
	a.Containers = append(a.Containers, cs...)
	a.Networks = append(a.Networks, ns...)
	a.Volumes = append(a.Volumes, vs...)
	return nil
}

// DefaultLogsSince is how far back logs go when since is not given.
const DefaultLogsSince = time.Hour

// telemetryOff is the KindConflict of log and metric reads without
// telemetry.
func telemetryOff() error {
	return serviceErr(KindConflict, "telemetry is off: sheerglass settings set telemetry.enabled=true "+
		"(with telemetry.images pinned), or Settings › Telemetry")
}

// telemetryQueryOf returns org's telemetry query client, or telemetryOff.
func (s *Service) telemetryQueryOf(ctx context.Context, org string) (*telemetry.Query, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	q := s.telemetryQuery(org, snap)
	if q == nil {
		return nil, telemetryOff()
	}
	return q, nil
}

// storeError logs a telemetry store failure and returns it as
// KindUnavailable without its detail.
func storeError(err error) error {
	log.Printf("sheerglassd: api: %v", err)
	return serviceErr(KindUnavailable, "the telemetry store did not answer (see the server log)")
}

// checkLogsTarget checks the app and the optional service name of a logs
// read.
func checkLogsTarget(app, service string) error {
	if err := checkApp(app); err != nil {
		return err
	}
	if service != "" && !appNameRe.MatchString(service) {
		return serviceErr(KindInvalid, "service or resource name %q must match %s", service, appNameRe)
	}
	return nil
}

// handleLogs streams an app's logs as text (Service.Logs):
// GET /v1/apps/{app}/logs?service=&since=&follow=. since is a Go duration
// (default 1h); follow keeps the stream open for new lines until the
// client goes away.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request, p principal) {
	app := r.PathValue("app")
	q := r.URL.Query()
	service := q.Get("service")
	if err := checkLogsTarget(app, service); err != nil {
		serviceError(w, err)
		return
	}
	since := DefaultLogsSince
	if v := q.Get("since"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("since %q must be a positive duration like 1h or 15m", v))
			return
		}
		since = d
	}
	var follow bool
	if v := q.Get("follow"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("follow %q must be true or false", v))
			return
		}
		follow = b
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	body, err := s.Logs(ctx, p.as(ctx), app, service, since, follow)
	if err != nil {
		serviceError(w, err)
		return
	}
	defer body.Close()
	if follow {
		// A followed stream outlives its token's checks: check again every
		// recheck and end the stream once they fail (a revoked or expired
		// token, a lost permission, a removed member).
		recheck := s.logsRecheck
		if recheck == 0 {
			recheck = defaultLogsRecheck
		}
		go func() {
			tick := time.NewTicker(recheck)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					ok := s.stillAllowed(ctx, r, p, authz.LogsRead, app, "Logs")
					if h := s.afterLogsRecheck.Load(); h != nil {
						(*h)(ok)
					}
					if !ok {
						cancel()
						body.Close()
						return
					}
				}
			}
		}()
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	defer rc.SetWriteDeadline(time.Time{}) // a kept-alive connection serves on without it
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			// A client that takes nothing of a write for the idle time is
			// cut, not held until TCP gives up. The deadline is set before
			// each write, so a quiet follow, writing nothing, is not cut.
			_ = rc.SetWriteDeadline(time.Now().Add(s.idle()))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return // the stream ended, or the store failed mid-stream
		}
	}
}

// defaultLogsRecheck is how often a followed log stream checks its
// principal again, unless the service sets logsRecheck.
const defaultLogsRecheck = 5 * time.Second

// stillAllowed reports whether the request r, admitted as p by a route
// needing perm on app, would still be admitted, and still pass method's
// membership check: its bearer token authenticates again as the same
// principal (same org and account, not revoked or expired), with its
// access read again, holding perm on app, and its account is still a
// member. A failed check is logged without the token.
func (s *Service) stillAllowed(ctx context.Context, r *http.Request, p principal, perm authz.Permission, app, method string) bool {
	now, err := s.authenticate(ctx, bearer(r))
	if err != nil {
		if !errors.Is(err, errNoToken) && ctx.Err() == nil {
			log.Printf("sheerglassd: api: recheck of a %s stream: %v", method, err)
		}
		return false
	}
	if now.kind != p.kind || now.org != p.org || now.accountID != p.accountID || now.org == "" {
		return false
	}
	if now.kind == kindBox {
		return false // the box token reaches no stream
	}
	if err := s.can(ctx, now.as(ctx), perm, app); err != nil {
		return false
	}
	return s.requireMember(ctx, now.as(ctx), method) == nil
}

// Logs opens app's log lines (of one service or resource, or all with
// service "": a service wins a name it shares with a resource) from
// since ago (a positive duration of at most 24 h). Neither a past read nor
// a follow needs telemetry. A past read reads the app's nodes, and with
// telemetry on it reads the telemetry node's containers from the store
// instead (pastLogs). With follow the same past part is read up to now,
// then the stream stays open for the nodes' new lines (every node holding
// the app, the telemetry node included) until ctx ends or the caller
// closes it (followLogs); too many open follows is KindConflict. The
// caller closes it. It is member-only.
func (s *Service) Logs(ctx context.Context, a Actor, app, service string, since time.Duration, follow bool) (io.ReadCloser, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "Logs"); err != nil {
		return nil, err
	}
	org := a.Org
	if err := checkLogsTarget(app, service); err != nil {
		return nil, err
	}
	// logs.read on the app, before anything is read: the telemetry store
	// is read by app name, not through a handle, and an app outside a's
	// scope answers as an unknown one does.
	if err := s.can(ctx, a, authz.LogsRead, app); err != nil {
		return nil, err
	}
	if err := checkLogsSince(since); err != nil {
		return nil, err
	}
	// The app's nodes and containers are read through the reader's handle,
	// taken before anything else is read.
	sc, err := s.scope(ctx, a, authz.LogsRead)
	if err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	q := s.telemetryQuery(org, snap)
	if follow {
		return s.followLogs(ctx, snap, q, sc, app, service, since)
	}
	return s.pastLogs(ctx, snap, q, sc, app, service, since, s.now())
}

// handleMetrics answers GET /v1/apps/{app}/metrics (Service.Metrics).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, p principal) {
	if v := r.URL.Query().Get("range"); v != "" {
		rng, err := time.ParseDuration(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("range %q must be a duration like 1h or 24h", v))
			return
		}
		ser, err := s.MetricsSeries(r.Context(), p.as(r.Context()), r.PathValue("app"), rng)
		if err != nil {
			serviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ser)
		return
	}
	sum, err := s.Metrics(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

// Metrics returns app's recent resource use per service. It needs
// app.read on app; an app outside a's scope answers as an unknown one.
// Telemetry off is KindConflict; the store not answering is
// KindUnavailable.
func (s *Service) Metrics(ctx context.Context, a Actor, app string) (MetricsSummary, error) {
	if err := checkApp(app); err != nil {
		return MetricsSummary{}, err
	}
	if err := s.can(ctx, a, authz.AppRead, app); err != nil {
		return MetricsSummary{}, err
	}
	org := a.Org
	q, err := s.telemetryQueryOf(ctx, org)
	if err != nil {
		return MetricsSummary{}, err
	}
	ref, err := s.metricsRef(ctx, a, app)
	if err != nil {
		return MetricsSummary{}, err
	}
	sum, err := q.Metrics(ctx, app, ref)
	if err != nil {
		return MetricsSummary{}, storeError(err)
	}
	return sum, nil
}

// Metrics series bounds.
const (
	MinMetricsRange = 5 * time.Minute
	MaxMetricsRange = 7 * 24 * time.Hour
	minSeriesStep   = 15 * time.Second
)

// MetricsSeries returns app's CPU and memory over the last rng (5m to 7d,
// else KindInvalid), at a step of rng/60 (at least 15s). It needs app.read
// on app, as Metrics does. Telemetry off is KindConflict; the store not
// answering is KindUnavailable.
func (s *Service) MetricsSeries(ctx context.Context, a Actor, app string, rng time.Duration) (Series, error) {
	if err := checkApp(app); err != nil {
		return Series{}, err
	}
	if err := s.can(ctx, a, authz.AppRead, app); err != nil {
		return Series{}, err
	}
	org := a.Org
	if rng < MinMetricsRange || rng > MaxMetricsRange {
		return Series{}, serviceErr(KindInvalid, "range must be between %s and %s", MinMetricsRange, MaxMetricsRange)
	}
	q, err := s.telemetryQueryOf(ctx, org)
	if err != nil {
		return Series{}, err
	}
	ref, err := s.metricsRef(ctx, a, app)
	if err != nil {
		return Series{}, err
	}
	step := max(rng/60, minSeriesStep).Truncate(time.Second)
	ser, err := q.Series(ctx, app, ref, rng, step)
	if err != nil {
		return Series{}, storeError(err)
	}
	return ser, nil
}

// maxRefRuns is how many runs, the newest, a logs read selects by id.
// Older runs live in the window are not selected (docs/follow-ups.md).
const maxRefRuns = 200

// appTelemetryRef is what selects app's telemetry, read through sc (the
// reader's handle): its recorded container names (objects of kind
// container, with a pending rename's target), and, when runs is set, the
// ids of its runs live between from and until among its newest
// maxRefRuns. All of it belongs to the app's id, whatever it is called
// now: a renamed or moved app keeps its own lines, and a new app given a
// freed name has other container names and runs, so it reads none of
// them. A container name in the app's fragments that was never recorded
// for it (a legacy name another app, perhaps of another organisation,
// recorded first) is left out: by name alone it would select the other
// app's lines. An app outside sc's apps selects nothing.
func appTelemetryRef(ctx context.Context, sc *store.Scoped, app string, runs bool, from, until time.Time) (telemetry.AppRef, error) {
	var ref telemetry.AppRef
	objs, err := sc.Objects(ctx, app)
	if err != nil {
		return ref, err
	}
	for _, o := range objs {
		if o.Kind != string(names.Container) {
			continue
		}
		for _, n := range []string{o.Name, o.NextName} {
			if n != "" {
				ref.Containers = append(ref.Containers, n)
			}
		}
	}
	slices.Sort(ref.Containers)
	ref.Containers = slices.Compact(ref.Containers)
	if !runs {
		return ref, nil
	}
	rs, err := sc.Runs(ctx, app, "", maxRefRuns) // newest first, bounded
	if err != nil {
		return ref, err
	}
	for _, r := range rs {
		if r.CreatedAt.Before(until) && (r.FinishedAt.IsZero() || !r.FinishedAt.Before(from)) {
			ref.Runs = append(ref.Runs, r.ID)
		}
	}
	slices.Sort(ref.Runs)
	return ref, nil
}

// metricsRef is app's telemetry selector for a metrics read by a (its
// containers: runs have no series in the summary).
func (s *Service) metricsRef(ctx context.Context, a Actor, app string) (telemetry.AppRef, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return telemetry.AppRef{}, err
	}
	return appTelemetryRef(ctx, sc, app, false, time.Time{}, time.Time{})
}
