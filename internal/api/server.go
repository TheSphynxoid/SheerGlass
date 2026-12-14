package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

// DefaultPollTimeout is how long an assignment long-poll waits for a change.
const DefaultPollTimeout = 30 * time.Second

// maxBody caps request bodies (specs are small).
const maxBody = 4 << 20

// route is one API route: its "METHOD /pattern", who may call it and its
// handler.
type route struct {
	pattern string
	access  access
	class   Class
	h       func(*Server, http.ResponseWriter, *http.Request, principal)
}

// access is who a route admits: an API token of an organisation passing
// check for perms (byPerm), an operator's token, of an organisation or of
// none (byOperator: the platform routes), the token of the node named in
// the path (nodeOnly) or anyone (no token: the handler authenticates
// itself). It is comparable: the guard tests compare routes' access.
type access struct {
	kind  accessKind
	check CheckKind
	perms authz.Set
}

type accessKind int

const (
	byPerm accessKind = iota + 1
	byOperator
	byNode
	byNobody
	byAccount
)

// A route covers the check of every *Service method its handler reaches
// (MethodPerms; TestRoutePermCoversReachedMethods): it holds the method's
// permission, at a scope that fits the method's kind.

// needsOrg admits a token holding every one of ps at organisation scope.
func needsOrg(ps ...authz.Permission) access {
	return access{kind: byPerm, check: CheckOrg, perms: authz.SetOf(ps...)}
}

// needsApp admits a token holding every one of ps on the app its path
// names ({app}).
func needsApp(ps ...authz.Permission) access {
	return access{kind: byPerm, check: CheckApp, perms: authz.SetOf(ps...)}
}

// needsAny admits a token holding every one of ps somewhere in its
// organisation, at organisation scope or on an app: the lists and the id
// routes, whose methods return or load only what the token may see.
func needsAny(ps ...authz.Permission) access {
	return access{kind: byPerm, check: CheckFilter, perms: authz.SetOf(ps...)}
}

var (
	// member admits a member of the organisation (isMember): what a person
	// does to their own tokens, grants and membership.
	member = access{kind: byPerm, check: CheckMember}
	// orgOperator admits a member holding the operator flag: the operator
	// routes that act in an organisation (R2 moves them).
	orgOperator = access{kind: byPerm, check: CheckOperator}
	// operatorOnly admits a token holding the operator flag, a platform
	// token (of no organisation) included: the /v1/platform/ routes.
	operatorOnly = access{kind: byOperator, check: CheckOperator}
	nodeOnly     = access{kind: byNode}
	// signedIn admits an account's own sign-in token, of an organisation or
	// of none: the account routes, which act on the account, not an
	// organisation. The service method is the real gate (it needs the
	// account's own credential).
	signedIn = access{kind: byAccount}
	anyone   = access{kind: byNobody}
)

// operator reports whether a needs the operator flag.
func (a access) operator() bool { return a.check == CheckOperator }

// permNames are a's permissions, in authz's order.
func (a access) permNames() []string { return a.perms.Names() }

// isWrite reports whether a route of access a changes something: a refusal
// of it is audited.
func (a access) isWrite() bool { return isWrite(a.check, a.perms) }

// routeTable is every API route. NewServer registers it and Routes lists it,
// so the two cannot drift apart.
var routeTable = []route{
	{"GET /v1/info", needsAny(authz.AppRead), ClassPublic, (*Server).handleInfo},
	{"POST /v1/apps/{app}/deploy", needsApp(authz.Deploy), ClassPublic, (*Server).handleDeploy},
	{"POST /v1/apps/{app}/redeploy", needsApp(authz.Deploy), ClassPublic, (*Server).handleRedeploy},
	{"GET /v1/deployments/{id}", needsAny(authz.AppRead), ClassPublic, (*Server).handleDeployment},
	{"GET /v1/apps", needsAny(authz.AppRead), ClassPublic, (*Server).handleApps},
	{"GET /v1/ps", needsAny(authz.AppRead), ClassPublic, (*Server).handlePS},
	{"GET /v1/apps/{app}", needsApp(authz.AppRead), ClassPublic, (*Server).handleApp},
	{"GET /v1/apps/{app}/deployments", needsApp(authz.AppRead), ClassPublic, (*Server).handleDeployments},
	{"GET /v1/apps/{app}/secrets", needsApp(authz.AppRead), ClassPublic, (*Server).handleSecrets},
	{"GET /v1/apps/{app}/env", needsApp(authz.EnvRead), ClassPublic, (*Server).handleEnv},
	{"PUT /v1/apps/{app}/env/{name}", needsApp(authz.EnvWrite), ClassPublic, (*Server).handleSetEnv},
	{"DELETE /v1/apps/{app}/env/{name}", needsApp(authz.EnvWrite), ClassPublic, (*Server).handleResetEnv},
	{"PUT /v1/apps/{app}/domains/{service}", needsApp(authz.DomainWrite, authz.AppRead), ClassPublic, (*Server).handleDomain},
	{"DELETE /v1/apps/{app}/domains/{service}", needsApp(authz.DomainWrite, authz.AppRead), ClassPublic, (*Server).handleDomain},
	{"PUT /v1/apps/{app}/secrets/{name}", needsApp(authz.SecretsWrite), ClassPublic, (*Server).handleSetSecret},
	{"POST /v1/apps/{app}/secrets/{name}/reveal", needsApp(authz.SecretsRead), ClassPublic, (*Server).handleReveal},
	{"POST /v1/apps/{app}/secrets/{name}/fill", needsApp(authz.SecretsWrite), ClassPublic, (*Server).handleSecretFill},
	{"GET /v1/apps/{app}/logs", needsApp(authz.LogsRead), ClassPublic, (*Server).handleLogs},
	{"GET /v1/apps/{app}/metrics", needsApp(authz.AppRead), ClassPublic, (*Server).handleMetrics},
	{"GET /v1/status", needsAny(authz.AppRead), ClassPublic, (*Server).handleStatus},
	{"GET /v1/audit", needsAny(authz.AuditRead), ClassPublic, (*Server).handleAudit},
	{"GET /v1/audit/verify", needsOrg(authz.AuditRead), ClassPublic, (*Server).handleAuditVerify},
	{"POST /v1/recovery-key/confirm", needsOrg(authz.OrgWrite), ClassPrivate, (*Server).handleConfirmRecoveryKey},
	{"POST /v1/upgrades", orgOperator, ClassPrivate, (*Server).handleRecordUpgrade},
	{"GET /v1/update", needsOrg(authz.OrgRead), ClassPrivate, (*Server).handleUpdateInfo},
	{"POST /v1/update", orgOperator, ClassPrivate, (*Server).handleRequestUpdate},
	{"POST /v1/join-tokens", orgOperator, ClassPrivate, (*Server).handleJoinToken},
	{"POST /v1/nodes/register", anyone, ClassPrivate, (*Server).handleRegister},
	{"GET /v1/nodes/{id}/assignment", nodeOnly, ClassNode, (*Server).handleAssignment},
	{"GET /v1/nodes/{id}/registry-login", nodeOnly, ClassNode, (*Server).handleRegistryLogin},
	{"POST /v1/nodes/{id}/report", nodeOnly, ClassNode, (*Server).handleReport},
	{"GET /v1/backups", needsAny(authz.AppRead), ClassPublic, (*Server).handleBackups},
	{"POST /v1/backups/run", needsAny(authz.Deploy), ClassPublic, (*Server).handleBackupRun},
	{"POST /v1/backups/check", needsAny(authz.Deploy), ClassPublic, (*Server).handleBackupCheck},
	{"GET /v1/nodes/{id}/backup-requests", nodeOnly, ClassNode, (*Server).handleBackupRequests},
	{"POST /v1/nodes/{id}/backups", nodeOnly, ClassNode, (*Server).handleBackupResult},
	{"POST /v1/apps/{app}/resources/{resource}/import", needsApp(authz.DataImport), ClassPublic, (*Server).handleImport},
	{"GET /v1/imports/{id}", needsAny(authz.AppRead), ClassPublic, (*Server).handleImportStatus},
	{"POST /v1/nodes/{id}/imports", nodeOnly, ClassNode, (*Server).handleImportResult},
	{"POST /v1/apps/{app}/runs", needsApp(authz.Deploy), ClassPublic, (*Server).handleStartRun},
	{"POST /v1/apps/{app}/jobs/{job}/run", needsApp(authz.Deploy), ClassPublic, (*Server).handleRunJob},
	{"GET /v1/apps/{app}/runs", needsApp(authz.AppRead), ClassPublic, (*Server).handleRuns},
	{"GET /v1/runs/{id}", needsAny(authz.AppRead), ClassPublic, (*Server).handleRunInfo},
	{"GET /v1/runs/{id}/output", needsAny(authz.LogsRead), ClassPublic, (*Server).handleRunOutput},
	{"POST /v1/runs/{id}/stop", needsAny(authz.Deploy), ClassPublic, (*Server).handleStopRun},
	{"GET /v1/nodes/{id}/runs", nodeOnly, ClassNode, (*Server).handleNodeRuns},
	{"POST /v1/nodes/{id}/runs/{run}/started", nodeOnly, ClassNode, (*Server).handleRunStarted},
	{"POST /v1/nodes/{id}/runs/{run}/output", nodeOnly, ClassNode, (*Server).handleRunOutputChunk},
	{"POST /v1/nodes/{id}/runs/{run}/finish", nodeOnly, ClassNode, (*Server).handleRunFinish},
	{"GET /v1/apps/{app}/volumes/{volume}/files", needsApp(authz.SecretsRead), ClassPublic, (*Server).handleCopyOut},
	{"POST /v1/nodes/{id}/copies/{copy}", nodeOnly, ClassNode, (*Server).handleCopyAnswer},
	{"POST /v1/nodes/{id}/logs/{req}", nodeOnly, ClassNode, (*Server).handleLogsAnswer},
	{"GET /v1/settings", needsOrg(authz.SettingsRead), ClassPrivate, (*Server).handleSettings},
	{"GET /v1/settings/{key}", needsOrg(authz.SettingsRead), ClassPrivate, (*Server).handleSetting},
	{"PUT /v1/settings", needsOrg(authz.SettingsWrite), ClassPrivate, (*Server).handlePutSettings},
	{"GET /v1/zones", needsOrg(authz.OrgRead), ClassPrivate, (*Server).handleZones},
	{"GET /v1/dns", needsOrg(authz.OrgRead), ClassPrivate, (*Server).handleDNS},
	{"DELETE /v1/dns/{zone}/{id}", needsOrg(authz.DNSWrite), ClassPrivate, (*Server).handleDeleteDNS},
	{"POST /v1/orgs", needsOrg(authz.OrgWrite), ClassPublic, (*Server).handleCreateOrg},
	{"PATCH /v1/org", needsOrg(authz.OrgWrite), ClassPublic, (*Server).handleRenameOrg},
	{"DELETE /v1/org", needsOrg(authz.OrgDelete), ClassPublic, (*Server).handleDeleteOrg},
	{"GET /v1/org/members", member, ClassPublic, (*Server).handleMembers},
	{"PUT /v1/org/members/{account}", needsOrg(authz.MembersManage), ClassPublic, (*Server).handleSetMember},
	{"DELETE /v1/org/members/{account}", needsOrg(authz.MembersManage), ClassPublic, (*Server).handleRemoveMember},
	{"DELETE /v1/org/members/{account}/access", needsOrg(authz.MembersManage), ClassPublic, (*Server).handleRemoveAccess},
	{"GET /v1/roles", member, ClassPublic, (*Server).handleRoles},
	{"POST /v1/org/leave", member, ClassPublic, (*Server).handleLeave},
	{"POST /v1/org/invites", needsOrg(authz.MembersInvite), ClassPublic, (*Server).handleInvite},
	{"POST /v1/platform/invites", operatorOnly, ClassPrivate, (*Server).handlePlatformInvite},
	{"GET /v1/platform/orgs", operatorOnly, ClassPrivate, (*Server).handlePlatformOrgs},
	{"GET /v1/platform/accounts", operatorOnly, ClassPrivate, (*Server).handlePlatformAccounts},
	{"PUT /v1/platform/accounts/{account}/operator", operatorOnly, ClassPrivate, (*Server).handleSetOperator},
	{"POST /v1/platform/accounts/{account}/unlock", operatorOnly, ClassPrivate, (*Server).handleUnlockAccount},
	{"POST /v1/platform/accounts/{account}/reset-totp", operatorOnly, ClassPrivate, (*Server).handleResetTOTP},
	{"GET /v1/platform/audit", operatorOnly, ClassPrivate, (*Server).handlePlatformAudit},
	{"PUT /v1/platform/secrets/{name}", operatorOnly, ClassPrivate, (*Server).handleSetPlatformSecret},
	{"GET /v1/platform/nodes", operatorOnly, ClassPrivate, (*Server).handlePlatformNodes},
	{"PUT /v1/platform/nodes/{node}/grants/{org}", operatorOnly, ClassPrivate, (*Server).handleGrantNode},
	{"DELETE /v1/platform/nodes/{node}/grants/{org}", operatorOnly, ClassPrivate, (*Server).handleRevokeNodeGrant},
	{"GET /v1/platform/hosts", operatorOnly, ClassPrivate, (*Server).handlePlatformHosts},
	{"GET /v1/platform/ps", operatorOnly, ClassPrivate, (*Server).handlePlatformPS},
	{"PUT /v1/platform/hosts/{host}", operatorOnly, ClassPrivate, (*Server).handleAssignHost},
	{"DELETE /v1/platform/hosts/{host}", operatorOnly, ClassPrivate, (*Server).handleUnassignHost},
	{"PUT /v1/backups/secrets/{name}", needsOrg(authz.SecretsWrite), ClassPublic, (*Server).handleSetBackupSecret},
	{"GET /v1/tokens", member, ClassPublic, (*Server).handleTokens},
	{"POST /v1/tokens", member, ClassPublic, (*Server).handleCreateToken},
	{"DELETE /v1/tokens/{id}", member, ClassPublic, (*Server).handleRevokeToken},
	{"GET /v1/approvals/{id}", member, ClassPublic, (*Server).handleApprovalState},
	{"GET /v1/grants", member, ClassPublic, (*Server).handleGrants},
	{"DELETE /v1/grants/{id}", member, ClassPublic, (*Server).handleRevokeGrant},
	{"POST /v1/signin", anyone, ClassPublic, (*Server).handleSignIn},
	{"POST /v1/invites/accept", anyone, ClassPublic, (*Server).handleAcceptInvite},
	{"POST /v1/account/totp", anyone, ClassPublic, (*Server).handleConfirmTOTP},
	{"POST /v1/account/totp/rotate", signedIn, ClassPublic, (*Server).handleRotateTOTP},
	{"POST /v1/account/join", signedIn, ClassPublic, (*Server).handleJoinOrg},
	{"POST /v1/account/totp/rotate/confirm", signedIn, ClassPublic, (*Server).handleConfirmRotateTOTP},
}

// routeMethod is, for each perm route, the *Service method its risk rule is
// read from (RiskRules). The handler reaches it (TestRouteMethodMatchesReach);
// a route that names a method with no risk reaches only such methods. PUT and
// DELETE on a domain name SetDomain and ResetDomain.
var routeMethod = map[string]string{
	"GET /v1/info":                                    "Info",
	"POST /v1/apps/{app}/deploy":                      "Deploy",
	"POST /v1/apps/{app}/redeploy":                    "Redeploy",
	"GET /v1/deployments/{id}":                        "Deployment",
	"GET /v1/apps":                                    "Apps",
	"GET /v1/ps":                                      "PS",
	"GET /v1/apps/{app}":                              "App",
	"GET /v1/apps/{app}/deployments":                  "Deployments",
	"GET /v1/apps/{app}/secrets":                      "ListSecrets",
	"GET /v1/apps/{app}/env":                          "Env",
	"PUT /v1/apps/{app}/env/{name}":                   "SetEnv",
	"DELETE /v1/apps/{app}/env/{name}":                "ResetEnv",
	"PUT /v1/apps/{app}/domains/{service}":            "SetDomain",
	"DELETE /v1/apps/{app}/domains/{service}":         "ResetDomain",
	"PUT /v1/apps/{app}/secrets/{name}":               "SetSecret",
	"POST /v1/apps/{app}/secrets/{name}/reveal":       "RevealSecret",
	"POST /v1/apps/{app}/secrets/{name}/fill":         "RequestSecretFill",
	"GET /v1/apps/{app}/logs":                         "Logs",
	"GET /v1/apps/{app}/metrics":                      "Metrics",
	"GET /v1/status":                                  "Status",
	"GET /v1/audit":                                   "Audit",
	"GET /v1/audit/verify":                            "VerifyAudit",
	"POST /v1/recovery-key/confirm":                   "ConfirmRecoveryKey",
	"POST /v1/upgrades":                               "RecordUpgrade",
	"GET /v1/update":                                  "UpdateInfo",
	"POST /v1/update":                                 "RequestUpdate",
	"POST /v1/join-tokens":                            "MintJoinToken",
	"GET /v1/backups":                                 "Backups",
	"POST /v1/backups/run":                            "RunBackup",
	"POST /v1/backups/check":                          "CheckBackup",
	"POST /v1/apps/{app}/resources/{resource}/import": "Import",
	"GET /v1/imports/{id}":                            "ImportStatus",
	"POST /v1/apps/{app}/runs":                        "StartRun",
	"POST /v1/apps/{app}/jobs/{job}/run":              "RunJob",
	"GET /v1/apps/{app}/runs":                         "Runs",
	"GET /v1/runs/{id}":                               "RunInfo",
	"GET /v1/runs/{id}/output":                        "RunOutput",
	"POST /v1/runs/{id}/stop":                         "StopRun",
	"GET /v1/apps/{app}/volumes/{volume}/files":       "CopyOut",
	"GET /v1/settings":                                "Settings",
	"GET /v1/settings/{key}":                          "Setting",
	"PUT /v1/settings":                                "SaveSettings",
	"GET /v1/zones":                                   "Zones",
	"GET /v1/dns":                                     "DNS",
	"DELETE /v1/dns/{zone}/{id}":                      "DeleteDNS",
	"POST /v1/orgs":                                   "CreateOrg",
	"PATCH /v1/org":                                   "RenameOrg",
	"DELETE /v1/org":                                  "DeleteOrg",
	"GET /v1/org/members":                             "Members",
	"PUT /v1/org/members/{account}":                   "SetMemberAccess",
	"DELETE /v1/org/members/{account}":                "RemoveMember",
	"DELETE /v1/org/members/{account}/access":         "RemoveMemberAccess",
	"GET /v1/roles":                                   "Roles",
	"POST /v1/org/leave":                              "LeaveOrg",
	"POST /v1/org/invites":                            "CreateInvite",
	"PUT /v1/backups/secrets/{name}":                  "SetBackupSecret",
	"GET /v1/tokens":                                  "Tokens",
	"POST /v1/tokens":                                 "CreateToken",
	"DELETE /v1/tokens/{id}":                          "RevokeToken",
	"GET /v1/grants":                                  "Grants",
	"GET /v1/approvals/{id}":                          "ApprovalState",
	"DELETE /v1/grants/{id}":                          "RevokeGrant",
}

// Routes lists every API route as "METHOD /pattern".
func Routes() []string {
	out := make([]string, len(routeTable))
	for i, rt := range routeTable {
		out[i] = rt.pattern
	}
	return out
}

// service names Service for embedding: Server's own Service method returns it.
type service = Service

// Server serves the control plane API: thin JSON handlers over a Service,
// whose fields and helpers it reaches through embedding.
type Server struct {
	*service
	mux     *http.ServeMux
	public  bool // a public surface: refuses a request without a client address
	surface Surface
	// served is the routes registered on mux, in routeTable's order.
	served []servedRoute
}

// servedRoute is one route a Server registered; node marks a node route,
// which a public surface answers only while its nodes are on.
type servedRoute struct {
	pattern string
	node    bool
}

// New returns a Server over a new Service over opts.
func New(opts Options) *Server { return NewServer(NewService(opts)) }

// NewServer returns the JSON API over svc.
//
// With a Surface it builds that listener's handler: a public one registers
// the public routes, and the node routes behind the surface's nodes func; the others
// are absent from its mux (404). Without one it serves every route.
func NewServer(svc *Service, surf ...Surface) *Server {
	surface := PrivateSurface()
	switch {
	case len(surf) > 1:
		panic("api: NewServer takes at most one Surface")
	case len(surf) == 1:
		surface = surf[0]
	}
	if !surface.Valid() {
		panic("api: NewServer: the zero Surface; use PrivateSurface or PublicSurface")
	}
	s := &Server{service: svc, public: surface.IsPublic(), surface: surface}
	m := http.NewServeMux()
	for _, rt := range routeTable {
		checkClass(rt.pattern, rt.class)
		if !surface.Admits(rt.class) {
			continue
		}
		h := s.guard(rt.pattern, rt.access, func(w http.ResponseWriter, r *http.Request, p principal) { rt.h(s, w, r, p) })
		if rt.class == ClassNode {
			h = guardNodes(surface, h)
		}
		m.HandleFunc(rt.pattern, h)
		s.served = append(s.served, servedRoute{rt.pattern, rt.class == ClassNode})
	}
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { unknownRoute(w) })
	s.mux = m
	return s
}

// guard wraps h, the handler of route pattern, in the authentication its
// access asks for. An unknown kind, or a perm route that needs no perm,
// panics: a route must never be served unauthenticated by mistake.
func (s *Server) guard(pattern string, a access, h handler) http.HandlerFunc {
	switch {
	case a.kind == byPerm && (a.check == CheckOrg || a.check == CheckApp || a.check == CheckFilter) && a.perms != 0,
		a.kind == byPerm && (a.check == CheckMember || a.check == CheckOperator) && a.perms == 0:
		return s.perm(pattern, a, false, h)
	case a.kind == byOperator && a.check == CheckOperator && a.perms == 0:
		return s.perm(pattern, a, true, h)
	case a.kind == byNode:
		return s.node(h)
	case a.kind == byAccount:
		return s.account(h)
	case a.kind == byNobody:
		return func(w http.ResponseWriter, r *http.Request) { h(w, r, principal{}) }
	default:
		panic(fmt.Sprintf("api: route %s: bad access %+v", pattern, a))
	}
}

// Service returns the service the server's handlers call.
func (s *Server) Service() *Service { return s.service }

// Handler returns the API's HTTP handler. Every answer carries
// X-Content-Type-Options: nosniff: the API shares its origin with the UI,
// so no API body (a text/plain error, a log stream) may be read as a
// script or a page.
func (s *Server) Handler() http.Handler {
	h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		s.mux.ServeHTTP(w, r)
	}))
	if s.public {
		h = RequireClientAddr(h)
	}
	return h
}

// CheckListen refuses wildcard and empty hosts: the API must listen on one
// specific address, a private address you choose, such as your Tailscale IP.
func CheckListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("listen %q: a specific address is required (a private address you choose, such as your Tailscale IP), not all interfaces", addr)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("listen %q: %s means all interfaces; use a private address you choose, such as your Tailscale IP", addr, host)
	}
	return nil
}

// edgeGatewayCommand prints sg-edge's real gateway address on the box.
const edgeGatewayCommand = "docker network inspect sg-edge -f '{{(index .IPAM.Config 0).Gateway}}'"

// edgeGateways are the addresses Docker may have given sg-edge's gateway:
// the first host address of edgeSubnet (a network SheerGlass creates now
// names it), and the first address of the edge's dynamic range
// (ingress.EdgeAddresses), which Docker picks for a network created with
// that range and no gateway, as SheerGlass did before 0.11.1. That network
// is never recreated for its gateway, so both stay valid.
func edgeGateways(p netip.Prefix) []netip.Addr {
	out := []netip.Addr{p.Addr().Next()}
	if _, dynamic, err := ingress.EdgeAddresses(p.String()); err == nil {
		out = append(out, dynamic.Addr())
	}
	return out
}

// CheckPublicListen refuses a public_listen that is not the edge network's
// gateway address (edgeGateways of edgeSubnet, ingress.edge_subnet), with a
// port. Never a wildcard, a host name, or an address outside that network,
// so it never binds all interfaces. The network does not limit who can
// reach the gateway (any container or local process can); the peer pin in
// PublicEntry (403 for anyone but an ingress proxy) is the gate.
func CheckPublicListen(addr, edgeSubnet string) error {
	gws := "the first host address of ingress.edge_subnet " + edgeSubnet
	if p, err := netip.ParsePrefix(edgeSubnet); err == nil && p.Addr().Is4() {
		var ss []string
		for _, a := range edgeGateways(p.Masked()) {
			ss = append(ss, a.String())
		}
		gws = strings.Join(ss, " on a new box, or ") + " on an sg-edge network created before 0.11.1; `" + edgeGatewayCommand + "` prints it"
	}
	bad := func(why string) error {
		return fmt.Errorf("public_listen %q: %s; it must be the edge network's gateway address (%s) and a port, never all interfaces", addr, why, gws)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return bad("not host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return bad("the port is not a number from 1 to 65535")
	}
	ap, err := netip.ParseAddr(host)
	if err != nil || !ap.Is4() {
		return bad("the host is not an IPv4 address")
	}
	if ap.IsUnspecified() {
		return bad("that means all interfaces")
	}
	p, err := netip.ParsePrefix(edgeSubnet)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf("public_listen %q: ingress.edge_subnet %q is not an IPv4 subnet", addr, edgeSubnet)
	}
	p = p.Masked()
	if !p.Contains(ap) {
		return bad("that address is not inside the edge network")
	}
	if !slices.Contains(edgeGateways(p), ap) {
		return bad("that is not an address Docker gives the edge network's gateway")
	}
	return nil
}

// Serve serves h on addr until ctx ends, on the private socket
// (sheerglassd.socket when socket-activated). Wildcard and empty hosts are
// refused (CheckListen). Each wrap is applied to the listener before it
// serves (TLSWrap).
func Serve(ctx context.Context, addr string, h http.Handler, wrap ...func(net.Listener) net.Listener) error {
	if err := CheckListen(addr); err != nil {
		return err
	}
	return ServeNamed(ctx, PrivateSocketName, addr, h, wrap...)
}

// ServeNamed serves h on the socket called name (PrivateSocketName or
// PublicSocketName) until ctx ends: the one systemd passes under that name,
// else a new one bound to addr. A wildcard or empty host is refused here
// too, so no listener is ever on all interfaces; a caller that needs more
// (CheckPublicListen) checks it first. Each wrap is applied to the
// listener before it serves.
func ServeNamed(ctx context.Context, name, addr string, h http.Handler, wrap ...func(net.Listener) net.Listener) error {
	if err := CheckListen(addr); err != nil {
		return err
	}
	l, err := listener(name, addr)
	if err != nil {
		return err
	}
	for _, w := range wrap {
		l = w(l)
	}
	hs := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(l) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		return nil
	}
}

// ListenAndServe serves the API on addr until ctx ends (Serve).
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	return Serve(ctx, addr, s.Handler())
}

// handleInfo serves the registry, domain, version and capabilities
// (Service.Info), and the routes this listener serves.
func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request, p principal) {
	info, err := s.Info(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	info.Routes = s.routes()
	writeJSON(w, http.StatusOK, info)
}

// routes lists the routes s serves now, as "METHOD /pattern": its
// surface's, the node routes on a public one only while they are on.
func (s *Server) routes() []string {
	var out []string
	for _, rt := range s.served {
		if rt.node && !s.surface.NodesOn() {
			continue
		}
		out = append(out, rt.pattern)
	}
	return out
}

// Info returns a's organisation's registry, read from its current
// settings, and the server's version: what a deploy that builds needs, so
// anyone who may read an app has it. The base domain is organisation state:
// it is returned only to a that holds org.read at organisation scope, and
// is blank otherwise.
func (s *Service) Info(ctx context.Context, a Actor) (Info, error) {
	if err := s.canAny(ctx, a, authz.AppRead); err != nil {
		return Info{}, err
	}
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return Info{}, err
	}
	info := Info{Registry: snap.Registry, Version: s.version, API: APIVersion, Capabilities: capabilities()}
	if a.Holds(authz.OrgRead) {
		info.Domain = snap.Domain
	}
	return info, nil
}

type handler func(w http.ResponseWriter, r *http.Request, p principal)

// perm admits an API token passing a's check; a node token passes none. A
// token of no organisation (a platform token) is admitted only with
// platform. Any other is refused, with 403 (or, for an app it does not
// reach, the 404 of an unknown app) before h runs. A refused write (a
// route needing more than reading) is audited as auth.refuse, naming the
// route, the actor, the permission and the app, in the token's org (the
// platform log for a platform token); a refused read is not.
func (s *Server) perm(pattern string, a access, platform bool, h handler) http.HandlerFunc {
	first := "operator"
	if names := a.permNames(); len(names) > 0 {
		first = names[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.auth(w, r)
		if !ok {
			return
		}
		ctx := audit.WithSource(r.Context(), audit.SourceCLI)
		if p.kind == kindAgent {
			ctx = audit.WithAgent(audit.WithSource(r.Context(), audit.SourceOAuth), p.clientID, p.clientName, p.grantID)
		}
		app := ""
		if a.check == CheckApp {
			app = r.PathValue("app")
		}
		refuse := func(permission string, code int, msg string) {
			if a.isWrite() {
				org := p.org
				if org == "" {
					org = platformOrg
				}
				if err := s.auditRefusal(ctx, org, p.actor(), pattern, permission, app); err != nil {
					internalError(w, err)
					return
				}
			}
			writeError(w, code, msg)
		}
		if p.kind == kindBox && !slices.Contains(boxRoutes, pattern) {
			// The box token reaches the upgrade path's routes only.
			if err := s.auditRefusal(ctx, p.org, p.actor(), pattern, first, app); err != nil {
				internalError(w, err)
				return
			}
			writeError(w, http.StatusForbidden, "forbidden: the box token reaches only the upgrade path's routes")
			return
		}
		if p.org == "" && !platform {
			refuse(first, http.StatusForbidden, errNoOrg.Message)
			return
		}
		check := func() (string, error) { return s.admits(ctx, p.as(ctx), a, app) }
		if platform {
			// The /v1/platform/ routes: the operator flag alone, a platform
			// token's (of no organisation) included.
			check = func() (string, error) { return "operator", needOperator(p.as(ctx)) }
		}
		if permission, err := check(); err != nil {
			if code, _ := ErrorStatus(err); code == http.StatusInternalServerError {
				internalError(w, err)
				return
			}
			code, msg := refusal(err, permission)
			refuse(permission, code, msg)
			return
		}
		r = r.WithContext(ctx)
		if p.kind == kindAgent {
			// An agent's risky request waits for a person (holds.go).
			var ok bool
			if r, ok = s.holdGate(w, r, pattern, p); !ok {
				return
			}
		}
		h(w, r, p)
	}
}

// admits checks actor against a route's access a, on app for an app
// route: every permission at the route's scope, membership, or the
// operator flag. It returns the permission refused ("operator" for the
// flag) with the refusal.
func (s *Service) admits(ctx context.Context, actor Actor, a access, app string) (string, error) {
	switch a.check {
	case CheckMember:
		return "org.read", needMember(actor)
	case CheckOperator:
		if err := needMember(actor); err != nil {
			return "org.read", err
		}
		return "operator", needOperator(actor)
	}
	for _, perm := range authz.All() {
		if !a.perms.Has(perm) {
			continue
		}
		var err error
		switch a.check {
		case CheckOrg:
			err = s.can(ctx, actor, perm, "")
		case CheckApp:
			err = s.can(ctx, actor, perm, app)
		case CheckFilter:
			err = s.canAny(ctx, actor, perm)
		default:
			err = serviceErr(KindForbidden, "forbidden: this route has no check")
		}
		if err != nil {
			return string(perm), err
		}
	}
	return "", nil
}

// account admits a token that is an account's own sign-in (a personal
// token): not an integration, box, node or old owner token.
func (s *Server) account(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.auth(w, r)
		if !ok {
			return
		}
		if p.accountID == "" || p.tokenHash == "" {
			writeError(w, http.StatusForbidden, "forbidden: this needs your own sign-in token (sheerglass login)")
			return
		}
		h(w, r.WithContext(audit.WithSource(r.Context(), audit.SourceCLI)), p)
	}
}

// node admits only the token of the node named in the path.
func (s *Server) node(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.auth(w, r)
		if !ok {
			return
		}
		if p.kind != kindNode || p.nodeID != r.PathValue("id") {
			writeError(w, http.StatusForbidden, "this node's token required")
			return
		}
		h(w, r.WithContext(audit.WithSource(r.Context(), audit.SourceAgent)), p)
	}
}

func (s *Server) auth(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p, err := s.authenticate(r.Context(), bearer(r))
	switch {
	case errors.Is(err, errNoToken):
		writeError(w, http.StatusUnauthorized, errNoToken.Error())
		return principal{}, false
	case err != nil:
		internalError(w, err)
		return principal{}, false
	}
	return p, true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError sends {"error": msg, "code": ...} with status's general code.
// Callers never put secret values in msg.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeErrorCode(w, status, statusCode(status), msg)
}

// writeErrorCode is writeError with a specific code (Code*).
func writeErrorCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, ErrorBody{Error: msg, Code: code})
}

// serviceError answers a service method's error (ErrorStatus).
func serviceError(w http.ResponseWriter, err error) {
	status, body := errorAnswer(err)
	writeJSON(w, status, body)
}

// internalError hides store and other internal details from the client.
func internalError(w http.ResponseWriter, err error) {
	log.Printf("sheerglassd: api: %v", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// unknownRoute answers a path this listener serves no route for.
func unknownRoute(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusNotFound, CodeUnknownRoute, "not found")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return false
	}
	return true
}

// dryRunParam reads ?dry_run=; it writes a 400 and returns false if the
// value is not a boolean.
func dryRunParam(w http.ResponseWriter, r *http.Request) (dryRun, ok bool) {
	return boolParam(w, r, "dry_run")
}

// boolParam reads the boolean query parameter name (false when absent); a
// value that is not a boolean answers 400 and ok is false.
func boolParam(w http.ResponseWriter, r *http.Request, name string) (v, ok bool) {
	q := r.URL.Query().Get(name)
	if q == "" {
		return false, true
	}
	b, err := strconv.ParseBool(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, name+" must be true or false")
		return false, false
	}
	return b, true
}
