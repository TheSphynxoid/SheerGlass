package ui

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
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
	now              func() time.Time // what a relative time counts from
	shutdown         <-chan struct{}  // nil: never
	spark            sparkCache
	// series fetches the Overview's sparkline series; nil is the
	// service's MetricsSeries (a test records what is asked).
	series seriesFunc
	// afterOrgLeft runs (tests) once leaving or deleting an organisation
	// succeeded, before the next organisation's session is made.
	afterOrgLeft func()
	verify       verifyCache
	// zonesTimeout bounds the zone picker's Cloudflare calls.
	zonesTimeout time.Duration
	// actorOf is who a session acts as: its account, with its role's perms
	// in the session's organisation (sessionActor). An error that
	// api.IsUnauthenticated reports ends the session; tests swap actorOf
	// before serving.
	actorOf func(context.Context, session.Session) (api.Actor, error)
	// unserved are the literal paths of the routes a public surface does
	// not register (the private ones), with their methods; servedPaths are
	// the literal paths it does register. A request for an unserved path
	// answers 404 before the mux (so a served route with a wildcard,
	// /settings/{group}, never takes /settings/updates): on any method
	// when no served route has that path, else only on the unserved
	// route's own methods, so a public route on another method of the same
	// path is never hidden.
	unserved    map[string]map[string]bool
	servedPaths map[string]bool
	// pages are the mux patterns ("GET /apps/{app}") of the signed-in pages
	// this surface serves: where localPage may send a browser.
	pages map[string]bool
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
	// stream routes are page routes for event streams, and for what a page
	// asks by itself: a session, checked without touching it, so a page left
	// open (its stream, the reconnects, its questions) never keeps an idle
	// session alive.
	stream
	// action routes change state: a session, the CSRF token and the
	// Origin.
	action
	// platform routes are the operator's: a session whose account is an
	// operator (the CSRF token and Origin too, for a POST). Anyone else
	// gets 404, not 403: the section's existence is not advertised.
	platform
)

// need is what a route needs of the session's actor: a kind of check
// (api.CheckKind) and, for the scoped kinds, the permissions it asks for.
// A route covers the check of every *api.Service method its handler
// reaches (api.MethodPerms; TestRoutePermCoversReachedMethods).
type need struct {
	kind  api.CheckKind
	perms authz.Set
}

// needsOrg asks for every one of ps at organisation scope.
func needsOrg(ps ...authz.Permission) need {
	return need{kind: api.CheckOrg, perms: authz.SetOf(ps...)}
}

// needsApp asks for every one of ps on the app the path names ({app}).
func needsApp(ps ...authz.Permission) need {
	return need{kind: api.CheckApp, perms: authz.SetOf(ps...)}
}

// needsAny asks for every one of ps somewhere in the organisation, at
// organisation scope or on an app: the lists, whose methods show only what
// the actor may see.
func needsAny(ps ...authz.Permission) need {
	return need{kind: api.CheckFilter, perms: authz.SetOf(ps...)}
}

// needsMember asks for membership and every one of ps at organisation
// scope: a member's own route whose page reads the organisation.
func needsMember(ps ...authz.Permission) need {
	return need{kind: api.CheckMember, perms: authz.SetOf(ps...)}
}

// needsOperator asks for the operator flag, membership and every one of ps
// at organisation scope.
func needsOperator(ps ...authz.Permission) need {
	return need{kind: api.CheckOperator, perms: authz.SetOf(ps...)}
}

var (
	needNone = need{} // public and sameOrigin routes: no session
	// needSession is any signed-in session, an operator's of no
	// organisation included: signing out.
	needSession = need{kind: api.CheckNone}
	// needMember is a member of the session's organisation: what a person
	// does to their own account, credentials and agents.
	needMember = need{kind: api.CheckMember}
	// needOperator is a member holding the operator flag: the operator's
	// actions inside an organisation.
	needOperator = need{kind: api.CheckOperator}
	// needPlatform is what a platform route needs: the operator flag. An
	// operator of no organisation has nothing else.
	needPlatform = need{kind: api.CheckOperator}
)

// checks are n's checks: one per permission at n's scope; for a member's
// or the operator's route, that check first and then each permission at
// organisation scope (what the pages it renders read).
func (n need) checks() []api.Check {
	var out []api.Check
	scope := n.kind
	if n.kind == api.CheckMember || n.kind == api.CheckOperator || n.perms == 0 {
		out, scope = append(out, api.Check{Kind: n.kind}), api.CheckOrg
	}
	for _, p := range authz.All() {
		if n.perms.Has(p) {
			out = append(out, api.Check{Perm: p, Kind: scope})
		}
	}
	return out
}

// isWrite reports whether a refusal of n is audited: it asks for more than
// reading.
func (n need) isWrite() bool {
	for _, c := range n.checks() {
		if c.IsWrite() {
			return true
		}
	}
	return false
}

// routes is the UI's one route table: New registers it and Routes lists
// it, so they cannot drift.
var routes = []struct {
	Route
	guard guard
	need  need
	h     func(*UI, http.ResponseWriter, *http.Request, *request)
}{
	{Route{http.MethodGet, "/sign-in", api.ClassPublic}, public, needNone, (*UI).signInPage},
	{Route{http.MethodPost, "/sign-in", api.ClassPublic}, sameOrigin, needNone, (*UI).signIn},
	{Route{http.MethodGet, "/invite", api.ClassPublic}, public, needNone, (*UI).invitePage},
	{Route{http.MethodGet, "/invite/{code}", api.ClassPublic}, public, needNone, (*UI).invitePage},
	{Route{http.MethodPost, "/invite", api.ClassPublic}, sameOrigin, needNone, (*UI).acceptInvite},
	// A signed-in account joins the invite's organisation (an operator of
	// no organisation too): the service checks the session's own account.
	{Route{http.MethodPost, "/invite/join", api.ClassPublic}, action, needSession, (*UI).joinOrg},
	{Route{http.MethodGet, "/enrol", api.ClassPublic}, public, needNone, (*UI).enrolPage},
	{Route{http.MethodPost, "/enrol", api.ClassPublic}, sameOrigin, needNone, (*UI).enrol},
	{Route{http.MethodPost, "/org/switch", api.ClassPublic}, action, needSession, (*UI).switchOrg},
	{Route{http.MethodPost, "/org/leave", api.ClassPublic}, action, needMember, (*UI).leaveOrg},
	// A new organisation, of which the session's account becomes owner;
	// the session moves to it.
	{Route{http.MethodPost, "/orgs", api.ClassPublic}, action, needsMember(authz.OrgWrite, authz.OrgRead), (*UI).createOrg},
	// The session's organisation: renamed by whoever holds org.write,
	// deleted by whoever holds org.delete. A refusal answers with the
	// Account page.
	{Route{http.MethodPost, "/org/rename", api.ClassPublic}, action, needsMember(authz.OrgWrite, authz.OrgRead), (*UI).renameOrg},
	{Route{http.MethodPost, "/org/delete", api.ClassPublic}, action, needsMember(authz.OrgDelete, authz.OrgRead), (*UI).deleteOrg},
	{Route{http.MethodGet, "/account", api.ClassPublic}, page, needMember, (*UI).accountPage},
	{Route{http.MethodPost, "/account/totp/rotate", api.ClassPublic}, action, needMember, (*UI).rotateTOTP},
	{Route{http.MethodPost, "/account/totp/rotate/confirm", api.ClassPublic}, action, needMember, (*UI).confirmRotateTOTP},
	// The account's own password: the service checks the current one and a
	// code, as the API route's handler does.
	{Route{http.MethodPost, "/account/password", api.ClassPublic}, action, needMember, (*UI).changePassword},
	// The account's own email address (any session, an operator's of no
	// organisation too): set and verified with the service's own checks;
	// the link's page only shows a button that posts its token; the
	// Overview's card is put off for good.
	{Route{http.MethodPost, "/account/email", api.ClassPublic}, action, needSession, (*UI).setAccountEmail},
	{Route{http.MethodPost, "/account/email/verify", api.ClassPublic}, action, needSession, (*UI).verifyAccountEmail},
	{Route{http.MethodGet, "/account/email/verify", api.ClassPublic}, page, needSession, (*UI).emailVerifyPage},
	{Route{http.MethodPost, "/account/email/prompt/dismiss", api.ClassPublic}, action, needSession, (*UI).dismissEmailPrompt},
	// Members: an organisation page (an app-scoped member sees only their
	// own roles, on the Account page). A role is given on the organisation or
	// on apps; one role, or the whole membership, is removed.
	{Route{http.MethodGet, "/members", api.ClassPublic}, page, needsOrg(authz.OrgRead, authz.AppRead), (*UI).membersPage},
	{Route{http.MethodPost, "/members/invite", api.ClassPublic}, action, needsOrg(authz.MembersInvite, authz.OrgRead, authz.AppRead), (*UI).makeInvite},
	{Route{http.MethodGet, "/members/invites", api.ClassPublic}, page, needsOrg(authz.MembersInvite, authz.OrgRead, authz.AppRead), (*UI).memberInvitesPage},
	{Route{http.MethodPost, "/members/invites/{id}/revoke", api.ClassPublic}, action, needsOrg(authz.MembersInvite, authz.OrgRead, authz.AppRead), (*UI).revokeMemberInvite},
	{Route{http.MethodPost, "/members/{account}/access", api.ClassPublic}, action, needsOrg(authz.MembersManage, authz.OrgRead, authz.AppRead), (*UI).setMemberAccess},
	{Route{http.MethodPost, "/members/{account}/access/remove", api.ClassPublic}, action, needsOrg(authz.MembersManage, authz.OrgRead, authz.AppRead), (*UI).removeMemberAccess},
	{Route{http.MethodPost, "/members/{account}/remove", api.ClassPublic}, action, needsOrg(authz.MembersManage, authz.OrgRead, authz.AppRead), (*UI).removeMember},
	{Route{http.MethodGet, "/tokens", api.ClassPublic}, page, needMember, (*UI).tokensPage},
	{Route{http.MethodPost, "/tokens", api.ClassPublic}, action, needMember, (*UI).createToken},
	{Route{http.MethodPost, "/tokens/{id}/revoke", api.ClassPublic}, action, needMember, (*UI).revokeToken},
	{Route{http.MethodPost, "/grants/{id}/revoke", api.ClassPublic}, action, needMember, (*UI).revokeGrant},
	// The consent pages for agent access: public entry only (publicOnly).
	{Route{http.MethodGet, "/device", api.ClassPublic}, page, needMember, (*UI).devicePage},
	{Route{http.MethodPost, "/device", api.ClassPublic}, action, needMember, (*UI).deviceConsent},
	{Route{http.MethodGet, "/oauth/authorize", api.ClassPublic}, page, needMember, (*UI).authorizePage},
	{Route{http.MethodPost, "/oauth/authorize", api.ClassPublic}, action, needMember, (*UI).authorizeConsent},
	// Approvals: a person decides their agents' held requests, after
	// proving their authenticator. Served on both listeners: a hold's
	// approval_url names the public hostname.
	{Route{http.MethodGet, "/approvals", api.ClassPublic}, page, needMember, (*UI).approvalsPage},
	{Route{http.MethodGet, "/approvals/{id}", api.ClassPublic}, page, needMember, (*UI).approvalPage},
	{Route{http.MethodPost, "/approvals/reauth", api.ClassPublic}, action, needMember, (*UI).approvalReauth},
	{Route{http.MethodPost, "/approvals/{id}/approve", api.ClassPublic}, action, needMember, (*UI).approveHold},
	{Route{http.MethodPost, "/approvals/{id}/deny", api.ClassPublic}, action, needMember, (*UI).denyHold},
	{Route{http.MethodPost, "/approvals/{id}/fill", api.ClassPublic}, action, needsOrg(authz.SecretsWrite, authz.AppRead, authz.OrgRead), (*UI).fillHold},
	// The person's inbox, across their organisations (an operator's of no
	// organisation: the box's), and their mutes in the session's
	// organisation (a member's: the service checks it).
	{Route{http.MethodGet, "/notifications", api.ClassPublic}, page, needSession, (*UI).inboxPage},
	// Their unread count, which every page asks again now and then: a
	// stream route, so that a page left open keeps no session alive.
	{Route{http.MethodGet, "/notifications/unread", api.ClassPublic}, stream, needSession, (*UI).unreadNow},
	{Route{http.MethodPost, "/notifications/read", api.ClassPublic}, action, needSession, (*UI).markRead},
	{Route{http.MethodPost, "/notifications/mutes", api.ClassPublic}, action, needMember, (*UI).setMute},
	{Route{http.MethodPost, "/notifications/mutes/{id}/delete", api.ClassPublic}, action, needMember, (*UI).deleteMute},
	{Route{http.MethodPost, "/sign-out", api.ClassPublic}, action, needSession, (*UI).signOut},
	{Route{http.MethodPost, "/sign-out-everywhere", api.ClassPublic}, action, needSession, (*UI).signOutEverywhere},
	// This browser's theme, a cookie: any session's.
	{Route{http.MethodPost, "/theme", api.ClassPublic}, action, needSession, (*UI).setTheme},
	{Route{http.MethodGet, "/platform", api.ClassPrivate}, platform, needPlatform, (*UI).platformOverview},
	{Route{http.MethodGet, "/platform/orgs", api.ClassPrivate}, platform, needPlatform, (*UI).platformOrgsPage},
	{Route{http.MethodGet, "/platform/orgs/{slug}", api.ClassPrivate}, platform, needPlatform, (*UI).platformOrgPage},
	{Route{http.MethodGet, "/platform/accounts", api.ClassPrivate}, platform, needPlatform, (*UI).platformAccountsPage},
	{Route{http.MethodGet, "/platform/audit", api.ClassPrivate}, platform, needPlatform, (*UI).platformAuditPage},
	{Route{http.MethodPost, "/platform/audit/accept", api.ClassPrivate}, platform, needPlatform, (*UI).platformAcceptAudit},
	{Route{http.MethodGet, "/platform/nodes", api.ClassPrivate}, platform, needPlatform, (*UI).platformNodesPage},
	{Route{http.MethodGet, "/platform/nodes/{node}", api.ClassPrivate}, platform, needPlatform, (*UI).platformNodePage},
	{Route{http.MethodPost, "/platform/nodes/{node}/grant", api.ClassPrivate}, platform, needPlatform, (*UI).platformGrantNode},
	{Route{http.MethodPost, "/platform/nodes/{node}/revoke", api.ClassPrivate}, platform, needPlatform, (*UI).platformRevokeNode},
	{Route{http.MethodPost, "/platform/nodes/{node}/verifier-key", api.ClassPrivate}, platform, needPlatform, (*UI).platformReplaceVerifierKey},
	{Route{http.MethodGet, "/platform/hosts", api.ClassPrivate}, platform, needPlatform, (*UI).platformHostsPage},
	{Route{http.MethodPost, "/platform/hosts", api.ClassPrivate}, platform, needPlatform, (*UI).platformAssignHost},
	{Route{http.MethodPost, "/platform/hosts/{host}/unassign", api.ClassPrivate}, platform, needPlatform, (*UI).platformUnassignHost},
	{Route{http.MethodGet, "/platform/notify", api.ClassPrivate}, platform, needPlatform, (*UI).platformNotifyPage},
	{Route{http.MethodPost, "/platform/notify/channels", api.ClassPrivate}, platform, needPlatform, (*UI).platformCreateChannel},
	{Route{http.MethodPost, "/platform/notify/channels/{name}", api.ClassPrivate}, platform, needPlatform, (*UI).platformUpdateChannel},
	{Route{http.MethodPost, "/platform/notify/channels/{name}/delete", api.ClassPrivate}, platform, needPlatform, (*UI).platformDeleteChannel},
	{Route{http.MethodPost, "/platform/notify/channels/{name}/test", api.ClassPrivate}, platform, needPlatform, (*UI).platformTestChannel},
	{Route{http.MethodPost, "/platform/notify/channels/{name}/secret", api.ClassPrivate}, platform, needPlatform, (*UI).platformRotateWebhookSecret},
	{Route{http.MethodGet, "/platform/cleanup", api.ClassPrivate}, platform, needPlatform, (*UI).platformCleanupPage},
	{Route{http.MethodPost, "/platform/cleanup/{node}", api.ClassPrivate}, platform, needPlatform, (*UI).platformRequestCleanup},
	{Route{http.MethodGet, "/platform/encryption", api.ClassPrivate}, platform, needPlatform, (*UI).platformEncryptionPage},
	{Route{http.MethodPost, "/platform/secrets", api.ClassPrivate}, platform, needPlatform, (*UI).platformSetSecret},
	{Route{http.MethodPost, "/platform/invites", api.ClassPrivate}, platform, needPlatform, (*UI).platformInvite},
	{Route{http.MethodPost, "/platform/invites/{id}/revoke", api.ClassPrivate}, platform, needPlatform, (*UI).platformRevokeInvite},
	{Route{http.MethodPost, "/platform/accounts/{account}/operator", api.ClassPrivate}, platform, needPlatform, (*UI).platformOperator},
	{Route{http.MethodPost, "/platform/accounts/{account}/unlock", api.ClassPrivate}, platform, needPlatform, (*UI).platformUnlock},
	{Route{http.MethodPost, "/platform/accounts/{account}/reset-totp", api.ClassPrivate}, platform, needPlatform, (*UI).platformResetTOTP},
	{Route{http.MethodGet, "/{$}", api.ClassPublic}, page, needsAny(authz.AppRead), (*UI).overview},
	{Route{http.MethodGet, "/events/overview", api.ClassPublic}, stream, needsAny(authz.AppRead), (*UI).overviewEvents},
	{Route{http.MethodGet, "/apps", api.ClassPublic}, page, needsAny(authz.AppRead), (*UI).appsPage},
	{Route{http.MethodGet, "/apps/{app}", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appPage},
	{Route{http.MethodGet, "/apps/{app}/deployments", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appDeploymentsPage},
	{Route{http.MethodGet, "/apps/{app}/domains", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appDomainsPage},
	{Route{http.MethodGet, "/apps/{app}/env", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appEnvPage},
	{Route{http.MethodGet, "/apps/{app}/resources", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appResourcesPage},
	{Route{http.MethodGet, "/apps/{app}/backups", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appBackupsPage},
	{Route{http.MethodGet, "/apps/{app}/logs", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appLogsPage},
	{Route{http.MethodGet, "/apps/{app}/settings", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appSettingsPage},
	{Route{http.MethodGet, "/apps/{app}/audit", api.ClassPublic}, page, needsApp(authz.AppRead, authz.AuditRead, authz.EnvRead), (*UI).appAuditPage},
	{Route{http.MethodGet, "/apps/{app}/runs", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).appRunsPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}", api.ClassPublic}, page, needsApp(authz.AppRead, authz.EnvRead, authz.LogsRead, authz.AuditRead), (*UI).appRunPage},
	{Route{http.MethodGet, "/apps/{app}/runs/{id}/output", api.ClassPublic}, stream, needsApp(authz.LogsRead, authz.AppRead), (*UI).runOutput},
	{Route{http.MethodGet, "/apps/{app}/events", api.ClassPublic}, stream, needsApp(authz.AppRead), (*UI).appEvents},
	{Route{http.MethodGet, "/apps/{app}/logs/stream", api.ClassPublic}, stream, needsApp(authz.LogsRead, authz.AppRead), (*UI).logStream},
	{Route{http.MethodGet, "/apps/{app}/metrics.json", api.ClassPublic}, page, needsApp(authz.AppRead), (*UI).appMetrics},
	{Route{http.MethodGet, "/audit", api.ClassPublic}, page, needsAny(authz.AuditRead, authz.AppRead), (*UI).auditPage},
	{Route{http.MethodGet, "/audit/head", api.ClassPublic}, page, needsMember(authz.AuditRead), (*UI).auditHead},
	{Route{http.MethodGet, "/logs", api.ClassPublic}, page, needsAny(authz.LogsRead, authz.AppRead, authz.EnvRead), (*UI).logsPage},
	{Route{http.MethodGet, "/logs/stream", api.ClassPublic}, stream, needsAny(authz.LogsRead, authz.AppRead), (*UI).logsStream},
	{Route{http.MethodGet, "/logs/metrics.json", api.ClassPublic}, page, needsAny(authz.AppRead), (*UI).logsMetrics},
	{Route{http.MethodPost, "/apps/{app}/env", api.ClassPublic}, action, needsApp(authz.EnvWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).setEnv},
	{Route{http.MethodPost, "/apps/{app}/env/reset", api.ClassPublic}, action, needsApp(authz.EnvWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).resetEnv},
	{Route{http.MethodPost, "/apps/{app}/env/confirm", api.ClassPublic}, action, needsApp(authz.EnvWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).confirmEnv},
	{Route{http.MethodPost, "/apps/{app}/secrets", api.ClassPublic}, action, needsApp(authz.SecretsWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).setSecret},
	// A secret's value, all of them as a .env file, and the code that lets
	// this session read them (secrets.read; the service wants a recent proof).
	{Route{http.MethodPost, "/apps/{app}/secrets/{name}/show", api.ClassPublic}, action, needsApp(authz.SecretsRead, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).showSecret},
	{Route{http.MethodPost, "/apps/{app}/secrets/export", api.ClassPublic}, action, needsApp(authz.SecretsRead, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).exportSecrets},
	{Route{http.MethodPost, "/apps/{app}/secrets/prove", api.ClassPublic}, action, needsApp(authz.SecretsRead, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).proveSecrets},
	{Route{http.MethodGet, "/apps/{app}/secrets/{name}/delete", api.ClassPublic}, page, needsApp(authz.SecretsWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).deleteSecretPage},
	{Route{http.MethodPost, "/apps/{app}/secrets/{name}/delete", api.ClassPublic}, action, needsApp(authz.SecretsWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).deleteSecret},
	{Route{http.MethodPost, "/apps/{app}/backups/run", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).backupRun},
	{Route{http.MethodPost, "/apps/{app}/backups/check", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).backupCheck},
	{Route{http.MethodPost, "/apps/{app}/redeploy/preview", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).redeployPreview},
	{Route{http.MethodPost, "/apps/{app}/redeploy", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).redeploy},
	// A new spec: previewed, then deployed once its preview is confirmed.
	// From the Apps page the spec names the app (an organisation act: the
	// app may be new).
	{Route{http.MethodPost, "/apps/{app}/deploy", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).deployApp},
	{Route{http.MethodPost, "/deploy", api.ClassPublic}, action, needsOrg(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).deployNew},
	// A one-off command in a service; an import into a resource; files
	// copied out of a volume (secrets.read: a volume may hold keys).
	{Route{http.MethodPost, "/apps/{app}/runs", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).startRun},
	{Route{http.MethodPost, "/apps/{app}/resources/{resource}/query", api.ClassPublic}, action, needsApp(authz.SecretsRead, authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).queryDatabase},
	{Route{http.MethodPost, "/apps/{app}/resources/{resource}/import", api.ClassPublic}, action, needsApp(authz.DataImport, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).importResource},
	{Route{http.MethodPost, "/apps/{app}/volumes/{volume}/copy", api.ClassPublic}, action, needsApp(authz.SecretsRead, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).copyOut},
	{Route{http.MethodPost, "/apps/{app}/domains/preview", api.ClassPublic}, action, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).domainPreview},
	{Route{http.MethodPost, "/apps/{app}/domains", api.ClassPublic}, action, needsApp(authz.DomainWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).setDomain},
	{Route{http.MethodPost, "/apps/{app}/domains/reset", api.ClassPublic}, action, needsApp(authz.DomainWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).resetDomain},
	// Who may reach a service: previewed (a read), then changed or put back
	// on the spec file's list, each redeploying the app.
	{Route{http.MethodPost, "/apps/{app}/access/preview", api.ClassPublic}, action, needsApp(authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).accessPreview},
	{Route{http.MethodPost, "/apps/{app}/access", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).setAccess},
	{Route{http.MethodPost, "/apps/{app}/access/clear", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).clearAccess},
	{Route{http.MethodPost, "/apps/{app}/jobs/{job}/run", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).runJob},
	{Route{http.MethodPost, "/apps/{app}/runs/{id}/stop", api.ClassPublic}, action, needsApp(authz.Deploy, authz.AppRead, authz.EnvRead, authz.LogsRead, authz.AuditRead), (*UI).stopRun},
	// Renaming and moving an app: organisation acts (a rename frees and
	// takes a name in the whole organisation; a move needs app.move here,
	// and the service checks the operator flag and the target). A refusal
	// without scripts answers with the app page.
	{Route{http.MethodPost, "/apps/{app}/rename", api.ClassPublic}, action, needsOrg(authz.AppManage, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).renameApp},
	{Route{http.MethodGet, "/apps/{app}/remove", api.ClassPublic}, page, needsOrg(authz.AppManage, authz.SecretsWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).removeAppPage},
	{Route{http.MethodPost, "/apps/{app}/remove", api.ClassPublic}, action, needsOrg(authz.AppManage, authz.SecretsWrite, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).removeApp},
	{Route{http.MethodGet, "/apps/{app}/move", api.ClassPublic}, page, needsOrg(authz.AppMove, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).movePage},
	{Route{http.MethodPost, "/apps/{app}/move", api.ClassPublic}, action, needsOrg(authz.AppMove, authz.AppRead, authz.EnvRead, authz.AuditRead), (*UI).moveApp},
	{Route{http.MethodPost, "/checklist/{item}/dismiss", api.ClassPrivate}, action, needsOrg(authz.SettingsWrite, authz.AppRead, authz.OrgRead), (*UI).dismissChecklist},
	{Route{http.MethodPost, "/checklist/{item}/restore", api.ClassPrivate}, action, needsOrg(authz.SettingsWrite, authz.AppRead, authz.OrgRead), (*UI).restoreChecklist},
	{Route{http.MethodPost, "/recovery-key/confirm", api.ClassPrivate}, action, needsOrg(authz.OrgWrite, authz.AppRead, authz.OrgRead), (*UI).confirmRecoveryKey},
	{Route{http.MethodGet, "/nodes", api.ClassPrivate}, page, needsOrg(authz.OrgRead, authz.AppRead), (*UI).nodesPage},
	{Route{http.MethodPost, "/nodes/join-token", api.ClassPrivate}, action, needsOperator(authz.AppRead, authz.OrgRead), (*UI).mintJoinToken},
	// An owner's approval of the key a node re-registered with.
	{Route{http.MethodPost, "/nodes/{node}/approve-key", api.ClassPrivate}, action, needsOrg(authz.MembersManage, authz.OrgRead, authz.AppRead), (*UI).approveNodeKey},
	{Route{http.MethodGet, "/backups", api.ClassPublic}, page, needsAny(authz.AppRead), (*UI).backupsPage},
	{Route{http.MethodPost, "/backups/run", api.ClassPublic}, action, needsAny(authz.Deploy, authz.AppRead), (*UI).backupsRun},
	{Route{http.MethodPost, "/backups/check", api.ClassPublic}, action, needsAny(authz.Deploy, authz.AppRead), (*UI).backupsCheck},
	// A backup target's password: the organisation's own secret.
	{Route{http.MethodPost, "/backups/secrets", api.ClassPublic}, action, needsOrg(authz.SecretsWrite, authz.AppRead), (*UI).backupsSetSecret},
	{Route{http.MethodGet, "/dns", api.ClassPrivate}, page, needsOrg(authz.OrgRead, authz.AppRead), (*UI).dnsPage},
	{Route{http.MethodPost, "/dns/delete", api.ClassPrivate}, action, needsOrg(authz.DNSWrite, authz.AppRead, authz.OrgRead), (*UI).dnsDelete},
	{Route{http.MethodGet, "/secrets", api.ClassPublic}, page, needsOrg(authz.OrgRead, authz.AppRead), (*UI).secretsPage},
	{Route{http.MethodPost, "/secrets/{app}", api.ClassPublic}, action, needsApp(authz.SecretsWrite, authz.AppRead), (*UI).setSecretPage},
	{Route{http.MethodGet, "/secrets/{name}/delete", api.ClassPublic}, page, needsOrg(authz.SecretsWrite, authz.AppRead, authz.OrgRead), (*UI).deleteOwnSecretPage},
	{Route{http.MethodPost, "/secrets/{name}/delete", api.ClassPublic}, action, needsOrg(authz.SecretsWrite, authz.AppRead, authz.OrgRead), (*UI).deleteOwnSecret},
	{Route{http.MethodGet, "/secrets/box/{name}/delete", api.ClassPrivate}, page, needsOperator(authz.AppRead, authz.OrgRead), (*UI).deleteBoxSecretPage},
	{Route{http.MethodPost, "/secrets/box/{name}/delete", api.ClassPrivate}, action, needsOperator(authz.AppRead, authz.OrgRead), (*UI).deleteBoxSecret},
	// Notifications: the organisation's channels (changed with
	// notify.manage on the organisation) and rules (with notify.manage
	// anywhere: an admin on some apps sets rules limited to them). Every
	// answer is the page, which lists the channels, the rules and the
	// apps a rule may name.
	{Route{http.MethodGet, "/notify", api.ClassPublic}, page, needsAny(authz.NotifyRead, authz.AppRead), (*UI).notifyPage},
	{Route{http.MethodPost, "/notify/channels", api.ClassPublic}, action, needsOrg(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).createChannel},
	{Route{http.MethodPost, "/notify/channels/{name}", api.ClassPublic}, action, needsOrg(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).updateChannel},
	{Route{http.MethodPost, "/notify/channels/{name}/delete", api.ClassPublic}, action, needsOrg(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).deleteChannel},
	{Route{http.MethodPost, "/notify/channels/{name}/test", api.ClassPublic}, action, needsOrg(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).testChannel},
	{Route{http.MethodPost, "/notify/channels/{name}/secret", api.ClassPublic}, action, needsOrg(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).rotateWebhookSecret},
	{Route{http.MethodPost, "/notify/rules", api.ClassPublic}, action, needsAny(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).createRule},
	{Route{http.MethodPost, "/notify/rules/{name}", api.ClassPublic}, action, needsAny(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).saveRule},
	{Route{http.MethodPost, "/notify/rules/{name}/delete", api.ClassPublic}, action, needsAny(authz.NotifyManage, authz.NotifyRead, authz.AppRead), (*UI).deleteRule},
	{Route{http.MethodGet, "/settings", api.ClassPublic}, page, needsOrg(authz.SettingsRead, authz.AppRead, authz.OrgRead), (*UI).settingsFirst},
	{Route{http.MethodGet, "/settings/updates", api.ClassPrivate}, page, needsOrg(authz.SettingsRead, authz.OrgRead), (*UI).updatesPage},
	{Route{http.MethodGet, "/settings/updates/status", api.ClassPrivate}, page, needsOrg(authz.SettingsRead, authz.OrgRead), (*UI).updatesStatus},
	{Route{http.MethodPost, "/settings/updates", api.ClassPrivate}, action, needsOperator(authz.OrgRead), (*UI).updatesUpgrade},
	{Route{http.MethodGet, "/settings/updates/check", api.ClassPrivate}, page, needsOrg(authz.SettingsRead, authz.OrgRead), (*UI).updatesCheck},
	{Route{http.MethodPost, "/settings/updates/check", api.ClassPrivate}, action, needsOperator(authz.OrgRead), (*UI).updatesAskCheck},
	{Route{http.MethodGet, "/settings/{group}", api.ClassPublic}, page, needsOrg(authz.SettingsRead, authz.AppRead, authz.OrgRead), (*UI).settingsGroup},
	{Route{http.MethodPost, "/settings/{group}/preview", api.ClassPublic}, action, needsOrg(authz.SettingsWrite, authz.AppRead, authz.OrgRead, authz.SettingsRead), (*UI).settingsPreview},
	{Route{http.MethodPost, "/settings/{group}", api.ClassPublic}, action, needsOrg(authz.SettingsWrite, authz.AppRead, authz.OrgRead, authz.SettingsRead), (*UI).settingsSave},
}

// New builds the UI over o.
func New(o Options) *UI {
	u := &UI{svc: o.Service, sessions: o.Sessions, assets: o.Assets, version: o.Version, listen: o.Listen, mux: http.NewServeMux(), pages: map[string]bool{}, surface: o.Surface, publicHost: o.PublicHost,
		every: o.StreamEvery, heartbeat: o.Heartbeat, zonesTimeout: o.ZonesTimeout, now: time.Now, actorOf: nil}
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
		literal := o.Surface.IsPublic() && !strings.Contains(rt.Pattern, "{")
		if !u.serves(rt.Route) {
			if literal {
				if u.unserved == nil {
					u.unserved = map[string]map[string]bool{}
				}
				if u.unserved[rt.Pattern] == nil {
					u.unserved[rt.Pattern] = map[string]bool{}
				}
				u.unserved[rt.Pattern][rt.Method] = true
			}
			continue
		}
		if literal {
			if u.servedPaths == nil {
				u.servedPaths = map[string]bool{}
			}
			u.servedPaths[rt.Pattern] = true
		}
		if rt.Method == http.MethodGet && (rt.guard == page || rt.guard == platform) {
			u.pages[rt.Method+" "+rt.Pattern] = true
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
		if u.hidden(r) {
			http.NotFound(w, r)
			return
		}
		u.mux.ServeHTTP(w, r)
	})
}

// hidden reports whether r is for a route this surface does not serve,
// answered 404 before the mux (UI.unserved). HEAD is GET's.
func (u *UI) hidden(r *http.Request) bool {
	ms := u.unserved[r.URL.Path]
	if ms == nil {
		return false
	}
	if !u.servedPaths[r.URL.Path] {
		return true
	}
	m := r.Method
	if m == http.MethodHead {
		m = http.MethodGet
	}
	return ms[m]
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
