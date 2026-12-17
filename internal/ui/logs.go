package ui

import (
	"log"
	"net/http"
	"net/url"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Logs and metrics page: one app's live log tail and CPU and memory
// charts. The logs API is per app, so the page needs an app (?app=, the
// first app by default); there is no org-wide log read. The stream and the
// metrics data are the app page's (streamLogs, serveMetrics).

// logWindows are the "since" choices of the page.
var logWindows = []string{"15m", "1h", "6h", "24h"}

// logsApp is ?app=, answered 400 when absent.
func logsApp(w http.ResponseWriter, r *http.Request) (string, bool) {
	app := r.URL.Query().Get("app")
	if app == "" {
		http.Error(w, "app is required", http.StatusBadRequest)
		return "", false
	}
	return app, true
}

// logsStream tails ?app='s logs: the app page's stream.
func (u *UI) logsStream(w http.ResponseWriter, r *http.Request, q *request) {
	if app, ok := logsApp(w, r); ok {
		if lr, ok := u.appLogReadsOr(w, r, q.actor, app); ok {
			u.streamLogs(w, r, q, lr)
		}
	}
}

// logsMetrics answers ?app='s chart data: the app page's metrics.json.
func (u *UI) logsMetrics(w http.ResponseWriter, r *http.Request, q *request) {
	if app, ok := logsApp(w, r); ok {
		if ar, ok := u.appReadsOr(w, r, q.actor, app); ok {
			u.serveMetrics(w, r, q, ar)
		}
	}
}

// logsHref is the page's own link for the given filters.
func logsHref(app, service, since string) string {
	v := url.Values{"app": {app}}
	if service != "" {
		v.Set("service", service)
	}
	if since != "" && since != "1h" {
		v.Set("since", since)
	}
	return "/logs?" + v.Encode()
}

// logsPage is the page, for ?app=&service=&since=.
func (u *UI) logsPage(w http.ResponseWriter, r *http.Request, q *request) {
	ctx := r.Context()
	if _, ok := logSince(w, r); !ok {
		return
	}
	sinceText := r.URL.Query().Get("since")
	if sinceText == "" {
		sinceText = "1h"
	}
	telemetry, err := u.svc.TelemetryOn(ctx, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.LogsProps{Layout: u.shell(r, q, "Logs and metrics", "logs"), Telemetry: telemetry}
	apps, err := u.svc.Apps(ctx, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	app := r.URL.Query().Get("app")
	var names []string
	for _, a := range apps {
		if !neverDeployed(a) {
			// Only the apps whose logs the session reads: a viewer reads none.
			if u.svc.Admit(ctx, q.actor, api.Check{Kind: api.CheckApp, Perm: authz.LogsRead}, a.Name) == nil {
				names = append(names, a.Name)
			}
		} else if a.Name == app {
			// Its own page says that it has none yet.
			http.Redirect(w, r, pages.SectionPath(app, pages.SecLogs), http.StatusSeeOther)
			return
		}
	}
	switch {
	case app == "" && len(names) > 0:
		app = names[0]
	case app != "" && !contains(names, app):
		http.Error(w, "no such app", http.StatusNotFound)
		return
	}
	if app == "" {
		p.Unread = len(apps) > 0
		render(w, r, http.StatusOK, pages.Logs(p))
		return
	}
	ar, ok := u.appReadsOr(w, r, q.actor, app)
	if !ok {
		return
	}
	var services, resources []string
	switch env, err := ar.env(ctx); {
	case err == nil:
		for _, s := range envServices(env) {
			services = append(services, s.Name)
		}
	default:
		log.Printf("sheerglassd: ui: logs page: services of %s: %v", app, err)
	}
	switch d, err := ar.detail(ctx); {
	case err == nil:
		resources = d.LogResources
	default:
		log.Printf("sheerglassd: ui: logs page: resources of %s: %v", app, err)
	}
	services = logSources(services, resources)
	svc := r.URL.Query().Get("service")
	if !contains(services, svc) {
		svc = ""
	}

	p.App, p.Window = app, sinceText
	for _, n := range names {
		p.Apps = append(p.Apps, pages.LogFilter{Name: n, Href: logsHref(n, "", sinceText), Active: n == app})
	}
	if len(services) > 0 {
		p.Services = append(p.Services, pages.LogFilter{Name: "All", Href: logsHref(app, "", sinceText), Active: svc == ""})
		for _, s := range services {
			p.Services = append(p.Services, pages.LogFilter{Name: s, Href: logsHref(app, s, sinceText), Active: svc == s})
		}
	}
	for _, win := range logWindows {
		p.Windows = append(p.Windows, pages.LogFilter{Name: win, Href: logsHref(app, svc, win), Active: win == sinceText})
	}
	stream := url.Values{"app": {app}}
	if svc != "" {
		stream.Set("service", svc)
	}
	stream.Set("since", sinceText)
	p.LogsURL = "/logs/stream?" + stream.Encode()
	if telemetry {
		p.MetricsURL = "/logs/metrics.json?" + url.Values{"app": {app}, "range": {sinceText}}.Encode()
	}
	render(w, r, http.StatusOK, pages.Logs(p))
}
