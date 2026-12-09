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
	// Surface is the listener the UI is built for (api.PrivateSurface or
	// api.PublicSurface); required: New panics on the zero value. A public
	// one serves only the public-class routes.
	Surface api.Surface
	// PublicHost is the public hostname (public.hostname), read per request;
	// a public request must name it as its Host and 'https://'+Host as its
	// Origin. Required for a public Surface.
	PublicHost func() string
}

// UI is the web UI's handlers. sheerglassd mounts Handler at "/" and
// AssetHandler at "/assets/", next to the API at "/v1/", on one listener.
type UI struct {
	svc        *api.Service
	sessions   *session.Store
	assets     *Assets
	version    string
	listen     string
	mux        *http.ServeMux
	surface    api.Surface
	publicHost func() string

	// every and heartbeat are how often the Overview stream re-renders and
	// sends a comment; spark shares metrics series between its clients.
	every, heartbeat time.Duration
	shutdown         <-chan struct{} // nil: never
	spark            sparkCache
	verify           verifyCache
	// zonesTimeout bounds the zone picker's Cloudflare calls.
	zonesTimeout time.Duration
	// actorOf is who a session acts as: its account, with its role's perms
	// in the session's organisation (sessionActor). An error that
	// api.IsUnauthenticated reports ends the session; tests swap actorOf
	// before serving.
	actorOf func(context.Context, session.Session) (api.Actor, error)
}

// Route is one UI route: an HTTP method and a ServeMux pattern.
type Route struct {
	Method, Pattern string
	// Class is which listener serves the route (api.Class): required, and
	// New panics on a route without one.
	Class api.Class
}

// guard is what a route needs before its handler runs.
type guard int

const (
	// public routes need nothing (the sign-in page, the invite and
	// authenticator pages).
	public guard = iota + 1
	// sameOrigin routes change state without a session (sign-in, accepting
	// an invite, setting up an authenticator): the Origin must be this
	// server.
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
	// platform routes are the operator's: a session whose account is an
	// operator (the CSRF token and Origin too, for a POST). Anyone else
	// gets 404, not 403: the section's existence is not advertised.
	platform
)

// What a route needs of the session's actor. Every route behind a session
// reads the org, so each need includes PermRead. A route needs at least
// the perms of every *api.Service method its handler reaches
// (api.MethodPerms; TestRoutePermCoversReachedMethods).
const (
	needNone     api.Perm = 0 // public and sameOrigin routes: no session
	needRead              = api.PermRead
	needDeploy            = api.PermRead | api.PermDeploy
	needWrite             = api.PermRead | api.PermWrite
	needSecrets           = api.PermRead | api.PermSecrets
	needMembers           = api.PermRead | api.PermMembers
	needOperator          = api.PermRead | api.PermOperator
	// needSession is any signed-in session, an operator's of no
	// organisation included (it has no PermRead): signing out.
	needSession api.Perm = 0
	// needPlatform is what a platform route needs: the operator flag. An
	// operator of no organisation has nothing else.
	needPlatform = api.PermOperator
	needSettings = api.PermRead | api.PermWrite | api.PermSecrets // SaveSettings can repoint backup targets
)

// routes is the UI's one route table: New registers it and Routes lists
// it, so they cannot drift.
var routes = []struct {
	Route
	guard guard
	need  api.Perm
	h     func(*UI, http.ResponseWriter, *http.Request, *request)
}{
	{Route{http.MethodGet, "/sign-in", api.ClassPublic}, public, needNone, (*UI).signInPage},
	{Route{http.MethodPost, "/sign-in", api.ClassPublic}, sameOrigin, needNone, (*UI).signIn},
	{Route{http.MethodGet, "/invite", api.ClassPublic}, public, needNone, (*UI).invitePage},
	{Route{http.MethodGet, "/invite/{code}", api.ClassPublic}, public, needNone, (*UI).invitePage},
	{Route{http.MethodPost, "/invite", api.ClassPublic}, sameOrigin, needNone, (*UI).acceptInvite},
	{Route{http.MethodGet, "/enrol", api.ClassPublic}, public, needNone, (*UI).enrolPage},
	{Route{http.MethodPost, "/enrol", api.ClassPublic}, sameOrigin, needNone, (*UI).enrol},
	{Route{http.MethodPost, "/org/switch", api.ClassPublic}, action, needSession, (*UI).switchOrg},
	{Route{http.MethodPost, "/org/leave", api.ClassPublic}, action, needRead, (*UI).leaveOrg},
	{Route{http.MethodGet, "/account", api.ClassPublic}, page, needRead, (*UI).accountPage},
	{Route{http.MethodPost, "/account/totp/rotate", api.ClassPublic}, action, needRead, (*UI).rotateTOTP},
	{Route{http.MethodPost, "/account/totp/rotate/confirm", api.ClassPublic}, action, needRead, (*UI).confirmRotateTOTP},
	{Route{http.MethodGet, "/members", api.ClassPublic}, page, needRead, (*UI).membersPage},
	{Route{http.MethodPost, "/members/invite", api.ClassPublic}, action, needWrite, (*UI).makeInvite},
	{Route{http.MethodPost, "/members/{account}/role", api.ClassPublic}, action, needMembers, (*UI).setMemberRole},
	{Route{http.MethodPost, "/members/{account}/remove", api.ClassPublic}, action, needMembers, (*UI).removeMember},
	{Route{http.MethodGet, "/tokens", api.ClassPublic}, page, needRead, (*UI).tokensPage},
	{Route{http.MethodPost, "/tokens", api.ClassPublic}, action, needRead, (*UI).createToken},
	{Route{http.MethodPost, "/tokens/{id}/revoke", api.ClassPublic}, action, needRead, (*UI).revokeToken},
	{Route{http.MethodPost, "/grants/{id}/revoke", api.ClassPublic}, action, needRead, (*UI).revokeGrant},
	// The consent pages for agent access: public entry only (publicOnly).
	{Route{http.MethodGet, "/device", api.ClassPublic}, page, needRead, (*UI).devicePage},
	{Route{http.MethodPost, "/device", api.ClassPublic}, action, needRead, (*UI).deviceConsent},
	{Route{http.MethodGet, "/oauth/authorize", api.ClassPublic}, page, needRead, (*UI).authorizePage},
	{Route{http.MethodPost, "/oauth/authorize", api.ClassPublic}, action, needRead, (*UI).authorizeConsent},
	// Approvals: a person decides their agents' held requests, after
	// proving their authenticator. Served on both listeners: a hold's
	// approval_url names the public hostname.
	{Route{http.MethodGet, "/approvals", api.ClassPublic}, page, needRead, (*UI).approvalsPage},
	{Route{http.MethodGet, "/approvals/{id}", api.ClassPublic}, page, needRead, (*UI).approvalPage},
	{Route{http.MethodPost, "/approvals/reauth", api.ClassPublic}, action, needRead, (*UI).approvalReauth},
	{Route{http.MethodPost, "/approvals/{id}/approve", api.ClassPublic}, action, needRead, (*UI).approveHold},
	{Route{http.MethodPost, "/approvals/{id}/deny", api.ClassPublic}, action, needRead, (*UI).denyHold},
	{Route{http.MethodPost, "/approvals/{id}/fill", api.ClassPublic}, action, needSecrets, (*UI).fillHold},
	{Route{http.MethodPost, "/sign-out", api.ClassPublic}, action, needSession, (*UI).signOut},
	{Route{http.MethodPost, "/sign-out-everywhere", api.ClassPublic}, action, needSession, (*UI).signOutEverywhere},
	{Route{http.MethodGet, "/platform", api.ClassPrivate}, platform, needPlatform, (*UI).platformOverview},
	{Route{http.MethodGet, "/platform/orgs", api.ClassPrivate}, platform, needPlatform, (*UI).platformOrgsPage},
	{Route{http.MethodGet, "/platform/orgs/{slug}", api.ClassPrivate}, platform, needPlatform, (*UI).platformOrgPage},
	{Route{http.MethodGet, "/platform/accounts", api.ClassPrivate}, platform, needPlatform, (*UI).platformAccountsPage},
	{Route{http.MethodGet, "/platform/audit", api.ClassPrivate}, platform, needPlatform, (*UI).platformAuditPage},
	{Route{http.MethodPost, "/platform/invites", api.ClassPrivate}, platform, needPlatform, (*UI).platformInvite},
	{Route{http.MethodPost, "/platform/accounts/{account}/operator", api.ClassPrivate}, platform, needPlatform, (*UI).platformOperator},
	{Route{http.MethodPost, "/platform/accounts/{account}/unlock", api.ClassPrivate}, platform, needPlatform, (*UI).platformUnlock},
	{Route{http.MethodPost, "/platform/accounts/{account}/reset-totp", api.ClassPrivate}, platform, needPlatform, (*UI).platformResetTOTP},
	{Route{http.MethodGet, "/{$}", api.ClassPublic}, page, needRead, (*UI).overview},
	{Route{http.MethodGet, "/events/overview", api.ClassPublic}, stream, needRead, (*UI).overviewEvents},
	{Route{http.MethodGet, "/apps", api.ClassPublic}, page, needRead, (*UI).appsPage},
	{Route{http.MethodGet, "/apps/{app}", api.ClassPublic}, page, needRead, (*UI).appPage},
	{Route{http.MethodGet, "/apps/{app}/deployments", api.ClassPublic}, page, needRead, (*UI).appDeploymentsPage},
	{Route{http.MethodGet, "/apps/{app}/domains", api.ClassPublic}, page, needRead, (*UI).appDomainsPage},
	{Route{http.MethodGet, "/apps/{app}/env", api.ClassPublic}, page, needRead, (*UI).appEnvPage},
	{Route{http.MethodGet, "/apps/{app}/resources", api.ClassPublic}, page, needRead, (*UI).appResourcesPage},
	{Route{http.MethodGet, "/apps/{app}/backups", api.ClassPublic}, page, needRead, (*UI).appBackupsPage},
	{Route{http.MethodGet, "/apps/{app}/logs", api.ClassPublic}, page, needRead, (*UI).appLogsPage},
	{Route{http.MethodGet, "/apps/{app}/settings", api.ClassPublic}, page, needRead, (*UI).appSettingsPage},
	{Route{http.MethodGet, "/apps/{app}/audit", api.ClassPublic}, page, needRead, (*UI).appAuditPage},
	{Route{http.MethodGet, "/apps/{app}/runs", api.ClassPublic}, page, needRead, (*UI).appRunsPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}", api.ClassPublic}, page, needRead, (*UI).appRunPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}/output", api.ClassPublic}, stream, needRead, (*UI).runOutput},
	{Route{http.MethodGet, "/apps/{app}/events", api.ClassPublic}, stream, needRead, (*UI).appEvents},
	{Route{http.MethodGet, "/apps/{app}/logs/stream", api.ClassPublic}, stream, needRead, (*UI).logStream},
	{Route{http.MethodGet, "/apps/{app}/metrics.json", api.ClassPublic}, page, needRead, (*UI).appMetrics},
	{Route{http.MethodGet, "/audit", api.ClassPublic}, page, needRead, (*UI).auditPage},
	{Route{http.MethodGet, "/logs", api.ClassPublic}, page, needRead, (*UI).logsPage},
	{Route{http.MethodGet, "/logs/stream", api.ClassPublic}, stream, needRead, (*UI).logsStream},
	{Route{http.MethodGet, "/logs/metrics.json", api.ClassPublic}, page, needRead, (*UI).logsMetrics},
	{Route{http.MethodPost, "/apps/{app}/env", api.ClassPublic}, action, needDeploy, (*UI).setEnv},
	{Route{http.MethodPost, "/apps/{app}/env/reset", api.ClassPublic}, action, needDeploy, (*UI).resetEnv},
	{Route{http.MethodPost, "/apps/{app}/secrets", api.ClassPublic}, action, needSecrets, (*UI).setSecret},
	{Route{http.MethodPost, "/apps/{app}/backups/run", api.ClassPublic}, action, needDeploy, (*UI).backupRun},
	{Route{http.MethodPost, "/apps/{app}/backups/check", api.ClassPublic}, action, needDeploy, (*UI).backupCheck},
	{Route{http.MethodPost, "/apps/{app}/redeploy/preview", api.ClassPublic}, action, needDeploy, (*UI).redeployPreview},
	{Route{http.MethodPost, "/apps/{app}/redeploy", api.ClassPublic}, action, needDeploy, (*UI).redeploy},
	{Route{http.MethodPost, "/apps/{app}/domains/preview", api.ClassPublic}, action, needRead, (*UI).domainPreview},
	{Route{http.MethodPost, "/apps/{app}/domains", api.ClassPublic}, action, needDeploy, (*UI).setDomain},
	{Route{http.MethodPost, "/apps/{app}/domains/reset", api.ClassPublic}, action, needDeploy, (*UI).resetDomain},
	{Route{http.MethodPost, "/apps/{app}/jobs/{job}/run", api.ClassPublic}, action, needDeploy, (*UI).runJob},
	{Route{http.MethodPost, "/apps/{app}/runs/{id}/stop", api.ClassPublic}, action, needDeploy, (*UI).stopRun},
	{Route{http.MethodPost, "/checklist/{item}/dismiss", api.ClassPrivate}, action, needSettings, (*UI).dismissChecklist},
	{Route{http.MethodPost, "/checklist/{item}/restore", api.ClassPrivate}, action, needSettings, (*UI).restoreChecklist},
	{Route{http.MethodPost, "/recovery-key/confirm", api.ClassPrivate}, action, needWrite, (*UI).confirmRecoveryKey},
	{Route{http.MethodGet, "/nodes", api.ClassPrivate}, page, needRead, (*UI).nodesPage},
	{Route{http.MethodPost, "/nodes/join-token", api.ClassPrivate}, action, needOperator, (*UI).mintJoinToken},
	{Route{http.MethodGet, "/backups", api.ClassPublic}, page, needRead, (*UI).backupsPage},
	{Route{http.MethodPost, "/backups/run", api.ClassPublic}, action, needDeploy, (*UI).backupsRun},
	{Route{http.MethodPost, "/backups/check", api.ClassPublic}, action, needDeploy, (*UI).backupsCheck},
	{Route{http.MethodGet, "/dns", api.ClassPrivate}, page, needRead, (*UI).dnsPage},
	{Route{http.MethodPost, "/dns/delete", api.ClassPrivate}, action, needWrite, (*UI).dnsDelete},
	{Route{http.MethodGet, "/secrets", api.ClassPublic}, page, needRead, (*UI).secretsPage},
	{Route{http.MethodPost, "/secrets/{app}", api.ClassPublic}, action, needSecrets, (*UI).setSecretPage},
	{Route{http.MethodGet, "/settings", api.ClassPrivate}, page, needRead, (*UI).settingsFirst},
	{Route{http.MethodGet, "/settings/updates", api.ClassPrivate}, page, needRead, (*UI).updatesPage},
	{Route{http.MethodGet, "/settings/updates/status", api.ClassPrivate}, page, needRead, (*UI).updatesStatus},
	{Route{http.MethodPost, "/settings/updates", api.ClassPrivate}, action, needOperator, (*UI).updatesUpgrade},
	{Route{http.MethodGet, "/settings/{group}", api.ClassPrivate}, page, needRead, (*UI).settingsGroup},
	{Route{http.MethodPost, "/settings/{group}/preview", api.ClassPrivate}, action, needSettings, (*UI).settingsPreview},
	{Route{http.MethodPost, "/settings/{group}", api.ClassPrivate}, action, needSettings, (*UI).settingsSave},
}

// New builds the UI over o.
func New(o Options) *UI {
	u := &UI{svc: o.Service, sessions: o.Sessions, assets: o.Assets, version: o.Version, listen: o.Listen, mux: http.NewServeMux(), surface: o.Surface, publicHost: o.PublicHost,
		every: o.StreamEvery, heartbeat: o.Heartbeat, zonesTimeout: o.ZonesTimeout, actorOf: nil}
	u.actorOf = u.sessionActor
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
	if !o.Surface.Valid() {
		panic("ui: New: the zero Surface; use api.PrivateSurface or api.PublicSurface")
	}
	if o.Surface.IsPublic() && o.PublicHost == nil {
		panic("ui: New: a public Surface needs PublicHost")
	}
	for _, rt := range routes {
		if !rt.Class.Valid() {
			panic("ui: route " + rt.Method + " " + rt.Pattern + ": no class")
		}
		if !u.serves(rt.Route) {
			continue
		}
		u.mux.Handle(rt.Method+" "+rt.Pattern, u.wrap(rt.Route, rt.guard, rt.need, rt.h))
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

// Served lists the routes this UI's surface registers: all of them on the
// private surface, the public-class ones on a public surface.
func (u *UI) Served() []Route {
	var out []Route
	for _, rt := range routes {
		if u.serves(rt.Route) {
			out = append(out, rt.Route)
		}
	}
	return out
}

// serves reports whether this UI's surface registers rt: its class admits
// it, and a publicOnly route only on a public surface.
func (u *UI) serves(rt Route) bool {
	return u.surface.Admits(rt.Class) && (!publicOnly[rt.Pattern] || u.surface.IsPublic())
}

// Handler serves the UI's pages and actions, with the security headers on
// every response, 404 included.
func (u *UI) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		if u.surface.IsPublic() {
			// Whatever wraps it, this UI answers as the public one: Secure
			// cookies, the public origin.
			r = r.WithContext(api.WithPublic(r.Context()))
			if !api.HasClientAddr(r.Context()) {
				// Not behind api.PublicEntry: never serve under the proxy's address.
				http.Error(w, "public listener misassembled: no client address", http.StatusInternalServerError)
				return
			}
		}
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
