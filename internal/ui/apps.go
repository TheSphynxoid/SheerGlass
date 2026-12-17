package ui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Apps list and the one-app page, with its three live parts: the
// deployment timeline and the log tail (event streams) and the metrics
// chart's data (metrics.json).

const (
	// timelineDeployments is how many deployments the page lists.
	timelineDeployments = 20
	// defaultLogSince and defaultMetricsRange are what the panels ask for.
	defaultLogSince     = time.Hour
	defaultMetricsRange = time.Hour
	// maxLogLine bounds one log line the stream will read.
	maxLogLine = 1 << 20
	// maxLogSince caps how far back a log stream starts.
	maxLogSince = 24 * time.Hour
)

// when formats t for a table; zero is a dash.
func when(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("Mon 2 Jan 15:04")
}

// neverDeployed reports whether a is an app that exists and was never
// deployed.
func neverDeployed(a api.AppSummary) bool {
	return a.Status == api.StatusNone && a.LatestDeployment == nil
}

// appsPage lists the org's apps. With ?new its New app dialog is open: the
// button is a link to that, for a browser without scripts.
func (u *UI) appsPage(w http.ResponseWriter, r *http.Request, q *request) {
	var v *pages.NewAppView
	if r.URL.Query().Has("new") {
		v = &pages.NewAppView{Open: true}
	}
	u.appsPageWith(w, r, q, http.StatusOK, nil, v)
}

// removedNote says that the app ?removed= names was removed, where its
// removal leads; nil when it names none, or one that is there.
func removedNote(r *http.Request, apps []api.AppSummary) *pages.Notice {
	app := r.URL.Query().Get("removed")
	if !regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`).MatchString(app) || contains(appNames(apps), app) {
		return nil
	}
	return &pages.Notice{Section: "apps", Message: app + " was removed."}
}

// appsPageWith renders the Apps page; with d, its Deploy dialog open (a
// preview, or a refusal), with v its New app dialog.
func (u *UI) appsPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, d *pages.DeployDialogView, v *pages.NewAppView) {
	ctx := r.Context()
	apps, err := u.svc.Apps(ctx, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	states, err := u.svc.AppContainerStates(ctx, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	var rows []pages.AppsRow
	for _, a := range apps {
		row := pages.AppsRow{Name: a.Name, Href: "/apps/" + url.PathEscape(a.Name),
			Domain: strings.Join(a.Domains, ", "), Node: a.Node}
		if row.Domain == "" {
			row.Domain = "—"
		}
		if row.Node == "" {
			row.Node = "—"
		}
		row.StatusKind, row.Status = appStatus(api.AppStatus{LatestDeployment: a.LatestDeployment}, states[a.Name])
		if d := a.LatestDeployment; d != nil {
			row.DeployID, row.Deployed = d.ID, when(d.StartedAt)
		} else {
			row.Deployed = "—"
		}
		rows = append(rows, row)
	}
	// Deploying a spec from here names its app in the spec: offered to
	// whoever deploys on the organisation.
	p := pages.AppsProps{Layout: u.shell(r, q, "Apps", "apps"), Rows: rows, CSRF: q.csrf(), Notice: removedNote(r, apps),
		CanDeploy: q.actor.HoldsAll(authz.SetOf(authz.Deploy)), Deploy: d}
	// A new app starts with its first secret, which somebody sets who may
	// set any app's.
	if q.actor.HoldsAll(authz.SetOf(authz.SecretsWrite)) {
		if v == nil {
			v = &pages.NewAppView{}
		}
		v.CSRF, p.New = q.csrf(), v
	}
	render(w, r, code, pages.Apps(p))
}

// serviceRefusal answers a service refusal (a missing app, telemetry off) with the
// service's own status and message.
func serviceRefusal(w http.ResponseWriter, err error) {
	code, msg := api.ErrorStatus(err)
	http.Error(w, msg, code)
}

// The app's sections: each GET route renders one (appSection).

func (u *UI) appPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecOverview)
}
func (u *UI) appDeploymentsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecDeployments)
}
func (u *UI) appDomainsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecDomains)
}
func (u *UI) appEnvPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecEnv)
}
func (u *UI) appResourcesPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecResources)
}
func (u *UI) appBackupsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecBackups)
}
func (u *UI) appLogsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecLogs)
}
func (u *UI) appSettingsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecSettings)
}
func (u *UI) appAuditPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, pages.SecAudit)
}

// appSection shows section sec of one app.
func (u *UI) appSection(w http.ResponseWriter, r *http.Request, q *request, sec string) {
	p, err := u.appProps(r, q, r.PathValue("app"), sec)
	if err != nil {
		appFailed(w, err)
		return
	}
	render(w, r, http.StatusOK, pages.App(p))
}

// appFailed answers an error of reading the app: a service refusal with its
// status, anything else as a 500.
func appFailed(w http.ResponseWriter, err error) {
	if code, _ := api.ErrorStatus(err); code != http.StatusInternalServerError {
		serviceRefusal(w, err)
		return
	}
	internalError(w, err)
}

// appProps is what section sec of the app shows, and what its actions
// answer with a part of. Every section reads the app, its deployments, env,
// secrets and backups; the rest is read for its own section only.
func (u *UI) appProps(r *http.Request, q *request, app, sec string) (pages.AppProps, error) {
	ctx := r.Context()
	d, err := u.svc.App(ctx, q.actor, app)
	if err != nil {
		return pages.AppProps{}, err
	}
	states, err := u.svc.AppContainerStates(ctx, q.actor)
	if err != nil {
		return pages.AppProps{}, err
	}
	telemetry, err := u.svc.TelemetryOn(ctx, q.actor)
	if err != nil {
		return pages.AppProps{}, err
	}
	title := app
	if sec != pages.SecOverview {
		title = app + " · " + pages.SectionLabel(sec)
	}
	p := pages.AppProps{Layout: u.shell(r, q, title, "apps"), Section: sec, Name: app, CSRF: q.csrf(), SpecVersion: d.SpecVersion,
		Domain: strings.Join(d.Domains, ", "), Node: d.Node, Telemetry: telemetry}
	p.NotDeployed = neverDeployed(d.AppSummary)
	// A viewer reads no logs of the app: its section is the chart alone.
	p.NoLogs = u.svc.Admit(r.Context(), q.actor, api.Check{Kind: api.CheckApp, Perm: authz.LogsRead}, app) != nil
	if p.NoLogs && sec == pages.SecLogs {
		p.Layout.Title = app + " · Metrics"
	}
	p.Layout.Context = pages.AppNav(app, sec, !p.NotDeployed, p.NoLogs)
	p.Actions = u.appActions(r, q, app)
	if p.NotDeployed {
		p.Actions.Targets = nil // a move is for a deployed app
		p.Actions.CanRemove = q.actor.HoldsAll(authz.SetOf(authz.AppManage, authz.SecretsWrite))
	}
	p.StatusKind, p.Status = appStatus(api.AppStatus{LatestDeployment: d.LatestDeployment}, states[app])
	if d.RenamedFrom != "" {
		p.RenamedFrom, p.RenamedAt = d.RenamedFrom, when(*d.RenamedAt)
	}
	p.RenameWarning = d.RenameWarning
	if p.Domain == "" {
		p.Domain = "—"
	}
	if p.Node == "" {
		p.Node = "—"
	}
	for i, sf := range d.Spec {
		explain := sf.Explain
		// A run of rows that mean the same thing (each env variable of a
		// service, say) explains it once, on the first row.
		if i > 0 && d.Spec[i-1].Explain == explain {
			explain = ""
		}
		p.Spec = append(p.Spec, pages.SpecRow{Path: sf.Path, Value: sf.Value, Explain: explain})
	}
	for _, c := range d.Containers {
		p.Containers = append(p.Containers, pages.ContainerRow{Node: c.Node, Name: c.Name, State: c.State, Health: c.Health, Error: c.Error})
	}
	for _, w := range d.Warnings {
		if w.Kind == api.WarnOlderBuild {
			p.OlderBuild = w.Message
		}
	}
	ds, err := u.svc.Deployments(ctx, q.actor, app, timelineDeployments)
	if err != nil {
		return p, err
	}
	p.Deployments, p.Now = deploymentRows(ds), u.now()
	p.Live = len(ds) > 0 && ds[0].State == api.DeployRunning
	p.EventsURL = "/apps/" + url.PathEscape(app) + "/events"

	// The env view and its services. Not being able to resolve it (a
	// service refusal, say a secret that is gone) is said, not fatal.
	// An app never deployed has none.
	if !p.NotDeployed {
		env, err := u.svc.Env(ctx, q.actor, app)
		switch {
		case err == nil:
			p.Env = envServices(env)
		default:
			_, p.EnvError = api.ErrorStatus(err)
		}
	}
	for _, s := range p.Env {
		p.Services = append(p.Services, s.Name)
	}

	secrets, err := u.svc.ListSecrets(ctx, q.actor, app)
	if err != nil {
		return p, err
	}
	for _, s := range secrets {
		p.Secrets = append(p.Secrets, pages.SecretRow{Name: s.Name, Set: when(s.UpdatedAt)})
	}
	bs, err := u.svc.Backups(ctx, q.actor)
	if err != nil {
		return p, err
	}
	for _, b := range bs {
		if strings.HasPrefix(b.Resource, app+"/") {
			p.Backups = append(p.Backups, backupRow(b))
		}
	}

	if p.NotDeployed && sec != pages.SecSettings && sec != pages.SecAudit {
		return p, nil // the section says that it comes with a deploy
	}
	switch sec {
	case pages.SecLogs:
		// Without telemetry the panel reads the past hour from the nodes.
		base := pages.SectionPath(app, pages.SecLogs)
		if telemetry {
			p.MetricsURL = "/apps/" + url.PathEscape(app) + "/metrics.json?range=1h"
		}
		if p.NoLogs {
			break
		}
		sources := logSources(p.Services, d.LogResources)
		svc := r.URL.Query().Get("service")
		if !contains(sources, svc) {
			svc = ""
		}
		stream := url.Values{"since": {"1h"}}
		if svc != "" {
			stream.Set("service", svc)
		}
		p.LogsURL = "/apps/" + url.PathEscape(app) + "/logs/stream?" + stream.Encode()
		p.LogFilters = append(p.LogFilters, pages.LogFilter{Name: "All", Href: base, Active: svc == ""})
		for _, s := range sources {
			p.LogFilters = append(p.LogFilters, pages.LogFilter{Name: s, Href: base + "?service=" + url.QueryEscape(s), Active: svc == s})
		}
	case pages.SecDomains:
		u.domainsProps(r, q, &p, d)
	case pages.SecResources:
		p.Resources = resourceRows(d, p.Backups)
	case pages.SecSettings:
		if o, ok := u.orgReads(q.actor); ok {
			// Who reaches the app: an organisation reader's view (an app-scoped
			// member sees no member list).
			if p.People, err = o.peopleOn(ctx, app); err != nil {
				return p, err
			}
		}
		p.SpecOverrides = map[string]string{}
		for _, x := range d.Exposed {
			if x.Overridden {
				p.SpecOverrides["services."+x.Service+".expose.domain"] = x.Domain
			}
		}
	case pages.SecRuns:
		if err := u.runsProps(r, q, &p, d); err != nil {
			return p, err
		}
	case pages.SecAudit:
		es, err := u.svc.Audit(ctx, q.actor, api.AuditQuery{App: app, Newest: true, Limit: appAuditEntries})
		if err != nil {
			return p, err
		}
		p.Audit = auditRows(es)
		p.AuditHref = auditHref(pages.AuditFilters{App: app}, 0)
	}
	return p, nil
}

// appAuditEntries is how many entries the app's Audit section lists.
const appAuditEntries = 50

// resourceRows are the app's resources with the spec fields below each and
// its backup state.
func resourceRows(d api.AppDetail, backups []pages.BackupRow) []pages.ResourceRow {
	var out []pages.ResourceRow
	for _, name := range d.Resources {
		row := pages.ResourceRow{Name: name}
		prefix := "resources." + name + "."
		for _, f := range d.Spec {
			if rest, ok := strings.CutPrefix(f.Path, prefix); ok {
				row.Fields = append(row.Fields, pages.SpecRow{Path: rest, Value: f.Value, Explain: f.Explain})
			}
		}
		for _, f := range row.Fields {
			switch {
			case f.Path == "postgres":
				row.Type = "postgres"
			case f.Path == "volume" || strings.HasPrefix(f.Path, "volume."):
				row.Type = "volume"
			}
		}
		for _, b := range backups {
			if b.Name == name {
				row.Kind, row.Word = b.Kind, b.Word
				for _, t := range strings.Split(b.Targets, ", ") {
					if t != "" && t != "—" {
						row.Targets = append(row.Targets, t)
					}
				}
			}
		}
		out = append(out, row)
	}
	return out
}

// logSources are the log filters of an app: its services, then the
// resources that run containers (a database), but for one that shares a
// service's name (a read of that name is the service's).
func logSources(services, resources []string) []string {
	out := slices.Clone(services)
	for _, rn := range resources {
		if !contains(out, rn) {
			out = append(out, rn)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// envServices is the env view as rows, services and variables sorted.
func envServices(env map[string][]api.EnvVar) []pages.EnvService {
	var out []pages.EnvService
	for name, vars := range env {
		svc := pages.EnvService{Name: name}
		for _, v := range vars {
			row := pages.EnvRow{Name: v.Name, Value: v.Value, Secret: v.Secret, Source: sourceWord(v.Source),
				Key: name + "." + v.Name, Overridden: v.Overridden, Unseen: v.Unseen, UnseenSHA256: v.UnseenSHA256, UnseenWhy: v.UnseenWhy}
			switch {
			case v.Overridden && v.Conflict:
				row.Note = "replaces the spec file's value"
			case v.Overridden:
				row.Note = "set in the dashboard, also in the spec file"
			case v.Conflict:
				row.Note = "the spec file sets a different value"
			}
			svc.Vars = append(svc.Vars, row)
		}
		out = append(out, svc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// sourceWord is where an env value comes from, in words.
func sourceWord(s string) string {
	switch s {
	case "file":
		return "Spec file"
	case "dashboard":
		return "Dashboard override"
	case "platform":
		return "Platform"
	case "resource":
		return "Resource"
	case "secret":
		return "Secret"
	}
	return s
}

// shortCommit is a recorded commit as people read it: the first 7
// characters, keeping a "-dirty" mark (as `sheerglass app` prints it), and
// "—" when none was recorded.
func shortCommit(c string) string {
	if c == "" {
		return "—"
	}
	sha, dirty := strings.CutSuffix(c, "-dirty")
	sha = sha[:min(len(sha), 7)]
	if dirty {
		sha += "-dirty"
	}
	return sha
}

// deploymentRows is ds as the timeline's rows.
func deploymentRows(ds []api.Deployment) []pages.DeployRow {
	rows := make([]pages.DeployRow, 0, len(ds))
	for _, d := range ds {
		row := pages.DeployRow{ID: d.ID, State: d.State, SpecVersion: d.SpecVersion, Actor: d.Actor,
			Started: when(d.StartedAt), At: d.StartedAt.UTC(), Error: d.Error, Commit: shortCommit(d.Commit)}
		switch d.State {
		case api.DeployRunning:
			row.Kind, row.Word = components.StatusDeploying.Badge()
			row.Took = "—"
		case api.DeployDone:
			row.Kind, row.Word = components.StatusDone.Badge()
		case api.DeployFailed:
			row.Kind, row.Word = components.StatusFailed.Badge()
		default:
			row.Kind, row.Word = components.StatusUnknown.Badge()
		}
		if d.State != api.DeployRunning {
			row.Took = "—"
			if !d.FinishedAt.IsZero() && !d.StartedAt.IsZero() {
				row.Took = d.FinishedAt.Sub(d.StartedAt).Round(time.Second).String()
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// backupBadge is the badge of a backup state, the one mapping the app page
// and the Backups page share.
func backupBadge(state string) (components.BadgeKind, string) {
	switch state {
	case backup.StateOff:
		return components.StatusOff.Badge()
	case backup.StateFailed:
		return components.StatusFailed.Badge()
	case backup.StateUnverified:
		return components.StatusUnverified.Badge()
	case backup.StateProtectedOffbox:
		return components.StatusProtected.Badge()
	case backup.StateOnBoxOnly:
		return components.StatusOnBoxOnly.Badge()
	}
	return components.StatusUnknown.Badge()
}

// backupRow is backup status b as a row.
func backupRow(b api.BackupStatus) pages.BackupRow {
	row := pages.BackupRow{Resource: b.Resource, App: b.Resource[:max(strings.Index(b.Resource, "/"), 0)],
		Name: b.Resource[strings.Index(b.Resource, "/")+1:], Cost: b.EstMonthlyCost, Targets: strings.Join(b.Targets, ", "), LastOK: "never", LastCheck: "never", Error: b.LastError}
	if b.NoKeys != "" {
		row.Error = strings.TrimSpace(row.Error + " " + b.NoKeys)
	}
	if !b.LastOK.IsZero() {
		row.LastOK = when(b.LastOK)
	}
	if !b.LastCheck.IsZero() {
		row.LastCheck = when(b.LastCheck)
	}
	if b.SizeBytes > 0 {
		row.Size = volume.Human(b.SizeBytes)
	} else {
		row.Size = "—"
	}
	if row.Targets == "" {
		row.Targets = "—"
	}
	if b.EstMonthlyCost != "" {
		row.Cost = "≈ " + b.EstMonthlyCost + " (est.)"
	}
	row.Kind, row.Word = backupBadge(b.State)
	return row
}

// appKnown answers 404 (and reports false) for an app that has no spec.
func (u *UI) appKnown(w http.ResponseWriter, r *http.Request, a api.Actor, app string) bool {
	if _, err := u.svc.Deployments(r.Context(), a, app, 1); err != nil {
		serviceRefusal(w, err)
		return false
	}
	return true
}

// timeline is an app's deployments as the timeline's rows, with whether the
// latest is still running.
func (u *UI) timeline(ctx context.Context, a api.Actor, app string) ([]pages.DeployRow, bool, error) {
	ds, err := u.svc.Deployments(ctx, a, app, timelineDeployments)
	if err != nil {
		return nil, false, err
	}
	return deploymentRows(ds), len(ds) > 0 && ds[0].State == api.DeployRunning, nil
}

// renderTimeline is rows as the fragment an event carries. Its relative
// times change as time goes by, so the stream compares rows, never this.
func (u *UI) renderTimeline(ctx context.Context, app, csrf string, rows []pages.DeployRow) (string, error) {
	var buf bytes.Buffer
	err := pages.DeploymentTimeline(pages.TimelineProps{App: app, CSRF: csrf, Now: u.now(), Rows: rows}).Render(ctx, &buf)
	return buf.String(), err
}

// appEvents streams the deployment timeline: a `deployment` event with the
// re-rendered timeline at once and whenever it changes, and a `finished`
// event, the last, once the latest deployment is no longer running (the
// page closes its connection on it, so the browser does not reconnect).
// It also ends when the client goes, the session does, or the server shuts
// down.
func (u *UI) appEvents(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming is not supported", http.StatusInternalServerError)
		return
	}
	if !u.appKnown(w, r, q.actor, app) {
		return
	}
	last, running, err := u.timeline(r.Context(), q.actor, app)
	if err != nil {
		internalError(w, err)
		return
	}
	page, err := u.renderTimeline(r.Context(), app, q.csrf(), last)
	if err != nil {
		internalError(w, err)
		return
	}
	s, ok := newSSE(w, r)
	if !ok {
		return
	}
	if s.event("deployment", page) != nil {
		return
	}
	if !running {
		s.event("finished", "")
		return
	}
	var lastErr string
	tick := time.NewTicker(u.every)
	defer tick.Stop()
	beat := time.NewTicker(u.heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-s.done():
			return
		case <-u.shutdown:
			return
		case <-beat.C:
			if s.comment("keep-alive") != nil {
				return
			}
		case <-tick.C:
			if _, err := u.sessions.Valid(r.Context(), q.cookie); err != nil {
				return
			}
			cur, running, err := u.timeline(r.Context(), q.actor, app)
			if err == nil {
				page, err = u.renderTimeline(r.Context(), app, q.csrf(), cur)
			}
			if err != nil {
				if msg := err.Error(); msg != lastErr {
					lastErr = msg
					log.Printf("sheerglassd: ui: timeline event: %v", err)
				}
				var se *api.ServiceError
				if errors.As(err, &se) && se.Kind == api.KindNotFound {
					return // the app is gone
				}
				continue
			}
			lastErr = ""
			if !slices.Equal(cur, last) {
				last = cur
				if s.event("deployment", page) != nil {
					return
				}
			}
			if !running {
				s.event("finished", "")
				return
			}
		}
	}
}

// logLine is one log line as the event data the page appends: escaped,
// because htmx swaps the data in as HTML.
func logLine(line string) string {
	line = strings.TrimRight(line, "\r\n")
	return `<div class="sg-log-line">` + html.EscapeString(line) + `</div>`
}

// logStream tails the app's logs (one service's with ?service=) from
// ?since= ago: one `line` event per line, each a div of escaped text. It
// ends with the client, the session or the server, and closes the
// upstream read with it.
func (u *UI) logStream(w http.ResponseWriter, r *http.Request, q *request) {
	if lr, ok := u.appLogReadsOr(w, r, q.actor, r.PathValue("app")); ok {
		u.streamLogs(w, r, q, lr)
	}
}

// logSince is ?since= (default 1h, positive, at most maxLogSince); a bad one is
// answered 400 and reported false.
func logSince(w http.ResponseWriter, r *http.Request) (time.Duration, bool) {
	v := r.URL.Query().Get("since")
	if v == "" {
		return defaultLogSince, true
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		http.Error(w, fmt.Sprintf("since %q must be a positive duration like 15m or 1h", v), http.StatusBadRequest)
		return 0, false
	}
	if d > maxLogSince {
		http.Error(w, "since must be at most "+maxLogSince.String(), http.StatusBadRequest)
		return 0, false
	}
	return d, true
}

// lastLogTime is the Last-Event-ID of a reconnecting log stream: the time
// of the last line the page got. false without one, or when it is not a
// time.
func lastLogTime(r *http.Request) (time.Time, bool) {
	v := r.Header.Get("Last-Event-ID")
	if v == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	return t, err == nil
}

// streamLogs is logStream for app, shared with the Logs page's stream.
func (u *UI) streamLogs(w http.ResponseWriter, r *http.Request, q *request, lr appLogReader) {
	app := lr.app
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming is not supported", http.StatusInternalServerError)
		return
	}
	since, ok := logSince(w, r)
	if !ok {
		return
	}
	// A reconnect (the browser's own retry after a network blip) names the
	// time of the last line it got: read from just before it and skip what
	// it already has, rather than replay the window.
	resume, resuming := lastLogTime(r)
	if resuming {
		since = min(since, max(time.Since(resume)+time.Second, time.Second))
	}
	if _, err := lr.deployments(r.Context(), 1); err != nil {
		serviceRefusal(w, err)
		return
	}
	// The stream follows with or without telemetry: the past lines, then
	// the nodes' live ones.
	body, err := lr.logs(r.Context(), r.URL.Query().Get("service"), since, true)
	if err != nil {
		serviceRefusal(w, err)
		return
	}
	defer body.Close()
	s, ok := newSSE(w, r)
	if !ok {
		return
	}
	lines := make(chan string)
	stop := make(chan struct{})
	defer close(stop)
	var scanErr error // read after lines is closed
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(body)
		// The scanner's limit is maxLogLine: a longer line ends the stream.
		sc.Buffer(make([]byte, 64<<10), maxLogLine)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-stop:
				return
			}
		}
		scanErr = sc.Err()
	}()
	tick := time.NewTicker(u.every)
	defer tick.Stop()
	beat := time.NewTicker(u.heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-s.done():
			return
		case <-u.shutdown:
			return
		case <-beat.C:
			if s.comment("keep-alive") != nil {
				return
			}
		case <-tick.C:
			if _, err := u.sessions.Valid(r.Context(), q.cookie); err != nil {
				return
			}
		case l, ok := <-lines:
			if !ok {
				// The follow ended (a server error or shutdown): say so and
				// close the page's connection, so it does not reconnect and
				// replay the logs.
				if scanErr != nil && r.Context().Err() == nil {
					log.Printf("sheerglassd: ui: log stream of %s: %v", app, scanErr)
				}
				if s.event("line", `<div class="sg-log-line sg-log-end">Log stream ended — reload to resume</div>`) == nil {
					s.event("ended", "")
				}
				return
			}
			at, timed := api.LogLineTime([]byte(l))
			if resuming {
				if !timed || !at.After(resume) {
					continue // the page has it (a marker before the first new line, too)
				}
				resuming = false
			}
			var err error
			if timed {
				err = s.eventID("line", at.UTC().Format(time.RFC3339Nano), logLine(l))
			} else {
				err = s.event("line", logLine(l))
			}
			if err != nil {
				return
			}
		}
	}
}

// appMetrics answers the chart's data (uplotData) for ?range= (default 1h).
func (u *UI) appMetrics(w http.ResponseWriter, r *http.Request, q *request) {
	if ar, ok := u.appReadsOr(w, r, q.actor, r.PathValue("app")); ok {
		u.serveMetrics(w, r, q, ar)
	}
}

// serveMetrics is appMetrics for app, shared with the Logs page.
func (u *UI) serveMetrics(w http.ResponseWriter, r *http.Request, q *request, ar appReader) {
	if _, err := ar.deployments(r.Context(), 1); err != nil {
		serviceRefusal(w, err)
		return
	}
	rng := defaultMetricsRange
	if v := r.URL.Query().Get("range"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			http.Error(w, fmt.Sprintf("range %q must be a duration like 1h or 24h", v), http.StatusBadRequest)
			return
		}
		rng = d
	}
	ser, err := ar.series(r.Context(), rng)
	if err != nil {
		serviceRefusal(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(uplotData(ser)); err != nil {
		log.Printf("sheerglassd: ui: metrics.json: %v", err)
	}
}
