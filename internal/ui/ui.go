package ui

import (
	"context"
	"net/http"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// Options are what the UI is built over.
type Options struct {
	Service  *api.Service
	Sessions *session.Store
	Assets   *Assets
	Version  string
	// Listen is the address sheerglassd listens on (host:port). When set,
	// state-changing requests must name it as their Host (against DNS
	// rebinding); empty skips that check.
	Listen string
	// StreamEvery and Heartbeat set how often an event stream re-renders and
	// sends a keep-alive comment; zero is the default (5s, 15s).
	StreamEvery, Heartbeat time.Duration
	// Shutdown, when set, ends the event streams as it is cancelled
	// (sheerglassd cancels it on SIGTERM). Ordinary requests are untouched:
	// they drain in the server's own shutdown.
	Shutdown context.Context
	// ZonesTimeout bounds the Cloudflare calls that list zones for the
	// Cloudflare settings page; past it the page falls back to the JSON
	// field. Zero is the default (6s).
	ZonesTimeout time.Duration
}

// UI is the web UI's handlers. sheerglassd mounts Handler at "/" and
// AssetHandler at "/assets/", next to the API at "/v1/", on one listener.
type UI struct {
	svc      *api.Service
	sessions *session.Store
	assets   *Assets
	version  string
	listen   string
	mux      *http.ServeMux

	// every and heartbeat are how often the Overview stream re-renders and
	// sends a comment; spark shares metrics series between its clients.
	every, heartbeat time.Duration
	shutdown         <-chan struct{} // nil: never
	spark            sparkCache
	verify           verifyCache
	// zonesTimeout bounds the zone picker's Cloudflare calls.
	zonesTimeout time.Duration
}

// Route is one UI route: an HTTP method and a ServeMux pattern.
type Route struct {
	Method, Pattern string
}

// guard is what a route needs before its handler runs.
type guard int

const (
	// public routes need nothing (the sign-in page).
	public guard = iota + 1
	// sameOrigin routes change state without a session (sign-in): the
	// Origin must be this server.
	sameOrigin
	// page routes need a session.
	page
	// stream routes are page routes for event streams: a session, checked
	// without touching it, so a stream (and its reconnects) never keeps an
	// idle session alive.
	stream
	// action routes change state: a session, the CSRF token and the
	// Origin.
	action
)

// routes is the UI's one route table: New registers it and Routes lists
// it, so they cannot drift.
var routes = []struct {
	Route
	guard guard
	h     func(*UI, http.ResponseWriter, *http.Request, *request)
}{
	{Route{http.MethodGet, "/sign-in"}, public, (*UI).signInPage},
	{Route{http.MethodPost, "/sign-in"}, sameOrigin, (*UI).signIn},
	{Route{http.MethodPost, "/sign-out"}, action, (*UI).signOut},
	{Route{http.MethodPost, "/sign-out-everywhere"}, action, (*UI).signOutEverywhere},
	{Route{http.MethodGet, "/{$}"}, page, (*UI).overview},
	{Route{http.MethodGet, "/events/overview"}, stream, (*UI).overviewEvents},
	{Route{http.MethodGet, "/apps"}, page, (*UI).appsPage},
	{Route{http.MethodGet, "/apps/{app}"}, page, (*UI).appPage},
	{Route{http.MethodGet, "/apps/{app}/deployments"}, page, (*UI).appDeploymentsPage},
	{Route{http.MethodGet, "/apps/{app}/domains"}, page, (*UI).appDomainsPage},
	{Route{http.MethodGet, "/apps/{app}/env"}, page, (*UI).appEnvPage},
	{Route{http.MethodGet, "/apps/{app}/resources"}, page, (*UI).appResourcesPage},
	{Route{http.MethodGet, "/apps/{app}/backups"}, page, (*UI).appBackupsPage},
	{Route{http.MethodGet, "/apps/{app}/logs"}, page, (*UI).appLogsPage},
	{Route{http.MethodGet, "/apps/{app}/settings"}, page, (*UI).appSettingsPage},
	{Route{http.MethodGet, "/apps/{app}/audit"}, page, (*UI).appAuditPage},
	{Route{http.MethodGet, "/apps/{app}/runs"}, page, (*UI).appRunsPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}"}, page, (*UI).appRunPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}/output"}, stream, (*UI).runOutput},
	{Route{http.MethodGet, "/apps/{app}/events"}, stream, (*UI).appEvents},
	{Route{http.MethodGet, "/apps/{app}/logs/stream"}, stream, (*UI).logStream},
	{Route{http.MethodGet, "/apps/{app}/metrics.json"}, page, (*UI).appMetrics},
	{Route{http.MethodGet, "/audit"}, page, (*UI).auditPage},
	{Route{http.MethodGet, "/logs"}, page, (*UI).logsPage},
	{Route{http.MethodGet, "/logs/stream"}, stream, (*UI).logsStream},
	{Route{http.MethodGet, "/logs/metrics.json"}, page, (*UI).logsMetrics},
	{Route{http.MethodPost, "/apps/{app}/env"}, action, (*UI).setEnv},
	{Route{http.MethodPost, "/apps/{app}/env/reset"}, action, (*UI).resetEnv},
	{Route{http.MethodPost, "/apps/{app}/secrets"}, action, (*UI).setSecret},
	{Route{http.MethodPost, "/apps/{app}/backups/run"}, action, (*UI).backupRun},
	{Route{http.MethodPost, "/apps/{app}/backups/check"}, action, (*UI).backupCheck},
	{Route{http.MethodPost, "/apps/{app}/redeploy/preview"}, action, (*UI).redeployPreview},
	{Route{http.MethodPost, "/apps/{app}/redeploy"}, action, (*UI).redeploy},
	{Route{http.MethodPost, "/apps/{app}/domains/preview"}, action, (*UI).domainPreview},
	{Route{http.MethodPost, "/apps/{app}/domains"}, action, (*UI).setDomain},
	{Route{http.MethodPost, "/apps/{app}/domains/reset"}, action, (*UI).resetDomain},
	{Route{http.MethodPost, "/apps/{app}/jobs/{job}/run"}, action, (*UI).runJob},
	{Route{http.MethodPost, "/apps/{app}/runs/{id}/stop"}, action, (*UI).stopRun},
	{Route{http.MethodPost, "/checklist/{item}/dismiss"}, action, (*UI).dismissChecklist},
	{Route{http.MethodPost, "/checklist/{item}/restore"}, action, (*UI).restoreChecklist},
	{Route{http.MethodPost, "/recovery-key/confirm"}, action, (*UI).confirmRecoveryKey},
	{Route{http.MethodGet, "/nodes"}, page, (*UI).nodesPage},
	{Route{http.MethodPost, "/nodes/join-token"}, action, (*UI).mintJoinToken},
	{Route{http.MethodGet, "/backups"}, page, (*UI).backupsPage},
	{Route{http.MethodPost, "/backups/run"}, action, (*UI).backupsRun},
	{Route{http.MethodPost, "/backups/check"}, action, (*UI).backupsCheck},
	{Route{http.MethodGet, "/dns"}, page, (*UI).dnsPage},
	{Route{http.MethodPost, "/dns/delete"}, action, (*UI).dnsDelete},
	{Route{http.MethodGet, "/secrets"}, page, (*UI).secretsPage},
	{Route{http.MethodPost, "/secrets/{app}"}, action, (*UI).setSecretPage},
	{Route{http.MethodGet, "/settings"}, page, (*UI).settingsFirst},
	{Route{http.MethodGet, "/settings/updates"}, page, (*UI).updatesPage},
	{Route{http.MethodGet, "/settings/updates/status"}, page, (*UI).updatesStatus},
	{Route{http.MethodPost, "/settings/updates"}, action, (*UI).updatesUpgrade},
	{Route{http.MethodGet, "/settings/{group}"}, page, (*UI).settingsGroup},
	{Route{http.MethodPost, "/settings/{group}/preview"}, action, (*UI).settingsPreview},
	{Route{http.MethodPost, "/settings/{group}"}, action, (*UI).settingsSave},
}

// New builds the UI over o.
func New(o Options) *UI {
	u := &UI{svc: o.Service, sessions: o.Sessions, assets: o.Assets, version: o.Version, listen: o.Listen, mux: http.NewServeMux(),
		every: o.StreamEvery, heartbeat: o.Heartbeat, zonesTimeout: o.ZonesTimeout}
	if o.Shutdown != nil {
		u.shutdown = o.Shutdown.Done()
	}
	if u.every <= 0 {
		u.every = defaultOverviewEvery
	}
	if u.heartbeat <= 0 {
		u.heartbeat = defaultHeartbeat
	}
	if u.zonesTimeout <= 0 {
		u.zonesTimeout = defaultZonesTimeout
	}
	for _, rt := range routes {
		u.mux.Handle(rt.Method+" "+rt.Pattern, u.wrap(rt.guard, rt.h))
	}
	return u
}

// Routes lists the UI's routes.
func (u *UI) Routes() []Route {
	out := make([]Route, len(routes))
	for i, rt := range routes {
		out[i] = rt.Route
	}
	return out
}

// Handler serves the UI's pages and actions, with the security headers on
// every response, 404 included.
func (u *UI) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		u.mux.ServeHTTP(w, r)
	})
}

// AssetHandler serves the embedded assets (Assets.Handler) with the
// security headers.
func (u *UI) AssetHandler() http.Handler {
	h := u.assets.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		h.ServeHTTP(w, r)
	})
}
