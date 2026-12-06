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
	// actorOf is who a session acts as: its account, with its role's perms
	// in the session's organisation (sessionActor). An error that
	// api.IsUnauthenticated reports ends the session; tests swap actorOf
	// before serving.
	actorOf func(context.Context, session.Session) (api.Actor, error)
}

// Route is one UI route: an HTTP method and a ServeMux pattern.
type Route struct {
	Method, Pattern string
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
	{Route{http.MethodGet, "/sign-in"}, public, needNone, (*UI).signInPage},
	{Route{http.MethodPost, "/sign-in"}, sameOrigin, needNone, (*UI).signIn},
	{Route{http.MethodGet, "/invite"}, public, needNone, (*UI).invitePage},
	{Route{http.MethodGet, "/invite/{code}"}, public, needNone, (*UI).invitePage},
	{Route{http.MethodPost, "/invite"}, sameOrigin, needNone, (*UI).acceptInvite},
	{Route{http.MethodGet, "/enrol"}, public, needNone, (*UI).enrolPage},
	{Route{http.MethodPost, "/enrol"}, sameOrigin, needNone, (*UI).enrol},
	{Route{http.MethodPost, "/org/switch"}, action, needSession, (*UI).switchOrg},
	{Route{http.MethodPost, "/org/leave"}, action, needRead, (*UI).leaveOrg},
	{Route{http.MethodGet, "/account"}, page, needRead, (*UI).accountPage},
	{Route{http.MethodPost, "/account/totp/rotate"}, action, needRead, (*UI).rotateTOTP},
	{Route{http.MethodPost, "/account/totp/rotate/confirm"}, action, needRead, (*UI).confirmRotateTOTP},
	{Route{http.MethodGet, "/members"}, page, needRead, (*UI).membersPage},
	{Route{http.MethodPost, "/members/invite"}, action, needWrite, (*UI).makeInvite},
	{Route{http.MethodPost, "/members/{account}/role"}, action, needMembers, (*UI).setMemberRole},
	{Route{http.MethodPost, "/members/{account}/remove"}, action, needMembers, (*UI).removeMember},
	{Route{http.MethodGet, "/tokens"}, page, needRead, (*UI).tokensPage},
	{Route{http.MethodPost, "/tokens"}, action, needRead, (*UI).createToken},
	{Route{http.MethodPost, "/tokens/{id}/revoke"}, action, needRead, (*UI).revokeToken},
	{Route{http.MethodPost, "/sign-out"}, action, needSession, (*UI).signOut},
	{Route{http.MethodPost, "/sign-out-everywhere"}, action, needSession, (*UI).signOutEverywhere},
	{Route{http.MethodGet, "/platform"}, platform, needPlatform, (*UI).platformOverview},
	{Route{http.MethodGet, "/platform/orgs"}, platform, needPlatform, (*UI).platformOrgsPage},
	{Route{http.MethodGet, "/platform/orgs/{slug}"}, platform, needPlatform, (*UI).platformOrgPage},
	{Route{http.MethodGet, "/platform/accounts"}, platform, needPlatform, (*UI).platformAccountsPage},
	{Route{http.MethodGet, "/platform/audit"}, platform, needPlatform, (*UI).platformAuditPage},
	{Route{http.MethodPost, "/platform/invites"}, platform, needPlatform, (*UI).platformInvite},
	{Route{http.MethodPost, "/platform/accounts/{account}/operator"}, platform, needPlatform, (*UI).platformOperator},
	{Route{http.MethodPost, "/platform/accounts/{account}/unlock"}, platform, needPlatform, (*UI).platformUnlock},
	{Route{http.MethodPost, "/platform/accounts/{account}/reset-totp"}, platform, needPlatform, (*UI).platformResetTOTP},
	{Route{http.MethodGet, "/{$}"}, page, needRead, (*UI).overview},
	{Route{http.MethodGet, "/events/overview"}, stream, needRead, (*UI).overviewEvents},
	{Route{http.MethodGet, "/apps"}, page, needRead, (*UI).appsPage},
	{Route{http.MethodGet, "/apps/{app}"}, page, needRead, (*UI).appPage},
	{Route{http.MethodGet, "/apps/{app}/deployments"}, page, needRead, (*UI).appDeploymentsPage},
	{Route{http.MethodGet, "/apps/{app}/domains"}, page, needRead, (*UI).appDomainsPage},
	{Route{http.MethodGet, "/apps/{app}/env"}, page, needRead, (*UI).appEnvPage},
	{Route{http.MethodGet, "/apps/{app}/resources"}, page, needRead, (*UI).appResourcesPage},
	{Route{http.MethodGet, "/apps/{app}/backups"}, page, needRead, (*UI).appBackupsPage},
	{Route{http.MethodGet, "/apps/{app}/logs"}, page, needRead, (*UI).appLogsPage},
	{Route{http.MethodGet, "/apps/{app}/settings"}, page, needRead, (*UI).appSettingsPage},
	{Route{http.MethodGet, "/apps/{app}/audit"}, page, needRead, (*UI).appAuditPage},
	{Route{http.MethodGet, "/apps/{app}/runs"}, page, needRead, (*UI).appRunsPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}"}, page, needRead, (*UI).appRunPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}/output"}, stream, needRead, (*UI).runOutput},
	{Route{http.MethodGet, "/apps/{app}/events"}, stream, needRead, (*UI).appEvents},
	{Route{http.MethodGet, "/apps/{app}/logs/stream"}, stream, needRead, (*UI).logStream},
	{Route{http.MethodGet, "/apps/{app}/metrics.json"}, page, needRead, (*UI).appMetrics},
	{Route{http.MethodGet, "/audit"}, page, needRead, (*UI).auditPage},
	{Route{http.MethodGet, "/logs"}, page, needRead, (*UI).logsPage},
	{Route{http.MethodGet, "/logs/stream"}, stream, needRead, (*UI).logsStream},
	{Route{http.MethodGet, "/logs/metrics.json"}, page, needRead, (*UI).logsMetrics},
	{Route{http.MethodPost, "/apps/{app}/env"}, action, needDeploy, (*UI).setEnv},
	{Route{http.MethodPost, "/apps/{app}/env/reset"}, action, needDeploy, (*UI).resetEnv},
	{Route{http.MethodPost, "/apps/{app}/secrets"}, action, needSecrets, (*UI).setSecret},
	{Route{http.MethodPost, "/apps/{app}/backups/run"}, action, needDeploy, (*UI).backupRun},
	{Route{http.MethodPost, "/apps/{app}/backups/check"}, action, needDeploy, (*UI).backupCheck},
	{Route{http.MethodPost, "/apps/{app}/redeploy/preview"}, action, needDeploy, (*UI).redeployPreview},
	{Route{http.MethodPost, "/apps/{app}/redeploy"}, action, needDeploy, (*UI).redeploy},
	{Route{http.MethodPost, "/apps/{app}/domains/preview"}, action, needRead, (*UI).domainPreview},
	{Route{http.MethodPost, "/apps/{app}/domains"}, action, needDeploy, (*UI).setDomain},
	{Route{http.MethodPost, "/apps/{app}/domains/reset"}, action, needDeploy, (*UI).resetDomain},
	{Route{http.MethodPost, "/apps/{app}/jobs/{job}/run"}, action, needDeploy, (*UI).runJob},
	{Route{http.MethodPost, "/apps/{app}/runs/{id}/stop"}, action, needDeploy, (*UI).stopRun},
	{Route{http.MethodPost, "/checklist/{item}/dismiss"}, action, needSettings, (*UI).dismissChecklist},
	{Route{http.MethodPost, "/checklist/{item}/restore"}, action, needSettings, (*UI).restoreChecklist},
	{Route{http.MethodPost, "/recovery-key/confirm"}, action, needWrite, (*UI).confirmRecoveryKey},
	{Route{http.MethodGet, "/nodes"}, page, needRead, (*UI).nodesPage},
	{Route{http.MethodPost, "/nodes/join-token"}, action, needOperator, (*UI).mintJoinToken},
	{Route{http.MethodGet, "/backups"}, page, needRead, (*UI).backupsPage},
	{Route{http.MethodPost, "/backups/run"}, action, needDeploy, (*UI).backupsRun},
	{Route{http.MethodPost, "/backups/check"}, action, needDeploy, (*UI).backupsCheck},
	{Route{http.MethodGet, "/dns"}, page, needRead, (*UI).dnsPage},
	{Route{http.MethodPost, "/dns/delete"}, action, needWrite, (*UI).dnsDelete},
	{Route{http.MethodGet, "/secrets"}, page, needRead, (*UI).secretsPage},
	{Route{http.MethodPost, "/secrets/{app}"}, action, needSecrets, (*UI).setSecretPage},
	{Route{http.MethodGet, "/settings"}, page, needRead, (*UI).settingsFirst},
	{Route{http.MethodGet, "/settings/updates"}, page, needRead, (*UI).updatesPage},
	{Route{http.MethodGet, "/settings/updates/status"}, page, needRead, (*UI).updatesStatus},
	{Route{http.MethodPost, "/settings/updates"}, action, needOperator, (*UI).updatesUpgrade},
	{Route{http.MethodGet, "/settings/{group}"}, page, needRead, (*UI).settingsGroup},
	{Route{http.MethodPost, "/settings/{group}/preview"}, action, needSettings, (*UI).settingsPreview},
	{Route{http.MethodPost, "/settings/{group}"}, action, needSettings, (*UI).settingsSave},
}

// New builds the UI over o.
func New(o Options) *UI {
	u := &UI{svc: o.Service, sessions: o.Sessions, assets: o.Assets, version: o.Version, listen: o.Listen, mux: http.NewServeMux(),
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
	for _, rt := range routes {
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
