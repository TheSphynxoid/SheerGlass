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
	"slices"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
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
	h       func(*Server, http.ResponseWriter, *http.Request, principal)
}

// access is who a route admits: an API token of an organisation holding
// the perm need (byPerm), an operator's token, of an organisation or of
// none (byOperator: the platform routes), the token of the node named in
// the path (nodeOnly) or anyone (no token: the handler authenticates
// itself).
type access struct {
	kind accessKind
	need Perm
}

type accessKind int

const (
	byPerm accessKind = iota + 1
	byOperator
	byNode
	byNobody
	byAccount
)

// needs admits an API token whose perms include need and PermRead: every
// route acts in an org it reads. A route needs at least the perms of every
// *Service method its handler reaches (MethodPerms;
// TestRoutePermCoversReachedMethods).
func needs(need Perm) access { return access{kind: byPerm, need: PermRead | need} }

var (
	// operatorOnly admits a token holding PermOperator, a platform token
	// (of no organisation) included: the /v1/platform/ routes.
	operatorOnly = access{kind: byOperator, need: PermOperator}
	nodeOnly     = access{kind: byNode}
	// signedIn admits an account's own sign-in token, of an organisation or
	// of none: the account routes, which act on the account, not an
	// organisation. The service method is the real gate (it needs the
	// account's own credential).
	signedIn = access{kind: byAccount}
	anyone   = access{kind: byNobody}
)

// routeTable is every API route. NewServer registers it and Routes lists it,
// so the two cannot drift apart.
var routeTable = []route{
	{"GET /v1/info", needs(PermRead), (*Server).handleInfo},
	{"POST /v1/apps/{app}/deploy", needs(PermDeploy), (*Server).handleDeploy},
	{"POST /v1/apps/{app}/redeploy", needs(PermDeploy), (*Server).handleRedeploy},
	{"GET /v1/deployments/{id}", needs(PermRead), (*Server).handleDeployment},
	{"GET /v1/apps", needs(PermRead), (*Server).handleApps},
	{"GET /v1/apps/{app}", needs(PermRead), (*Server).handleApp},
	{"GET /v1/apps/{app}/deployments", needs(PermRead), (*Server).handleDeployments},
	{"GET /v1/apps/{app}/secrets", needs(PermRead), (*Server).handleSecrets},
	{"GET /v1/apps/{app}/env", needs(PermRead), (*Server).handleEnv},
	{"PUT /v1/apps/{app}/env/{name}", needs(PermDeploy), (*Server).handleSetEnv},
	{"DELETE /v1/apps/{app}/env/{name}", needs(PermDeploy), (*Server).handleResetEnv},
	{"PUT /v1/apps/{app}/domains/{service}", needs(PermDeploy), (*Server).handleDomain},
	{"DELETE /v1/apps/{app}/domains/{service}", needs(PermDeploy), (*Server).handleDomain},
	{"PUT /v1/apps/{app}/secrets/{name}", needs(PermSecrets), (*Server).handleSetSecret},
	{"POST /v1/apps/{app}/secrets/{name}/reveal", needs(PermSecrets), (*Server).handleReveal},
	{"GET /v1/apps/{app}/logs", needs(PermRead), (*Server).handleLogs},
	{"GET /v1/apps/{app}/metrics", needs(PermRead), (*Server).handleMetrics},
	{"GET /v1/status", needs(PermRead), (*Server).handleStatus},
	{"GET /v1/audit", needs(PermRead), (*Server).handleAudit},
	{"GET /v1/audit/verify", needs(PermRead), (*Server).handleAuditVerify},
	{"POST /v1/recovery-key/confirm", needs(PermWrite), (*Server).handleConfirmRecoveryKey},
	{"POST /v1/upgrades", needs(PermOperator), (*Server).handleRecordUpgrade},
	{"GET /v1/update", needs(PermRead), (*Server).handleUpdateInfo},
	{"POST /v1/update", needs(PermOperator), (*Server).handleRequestUpdate},
	{"POST /v1/join-tokens", needs(PermOperator), (*Server).handleJoinToken},
	{"POST /v1/nodes/register", anyone, (*Server).handleRegister},
	{"GET /v1/nodes/{id}/assignment", nodeOnly, (*Server).handleAssignment},
	{"GET /v1/nodes/{id}/registry-login", nodeOnly, (*Server).handleRegistryLogin},
	{"POST /v1/nodes/{id}/report", nodeOnly, (*Server).handleReport},
	{"GET /v1/backups", needs(PermRead), (*Server).handleBackups},
	{"POST /v1/backups/run", needs(PermDeploy), (*Server).handleBackupRun},
	{"POST /v1/backups/check", needs(PermDeploy), (*Server).handleBackupCheck},
	{"GET /v1/nodes/{id}/backup-requests", nodeOnly, (*Server).handleBackupRequests},
	{"POST /v1/nodes/{id}/backups", nodeOnly, (*Server).handleBackupResult},
	{"POST /v1/apps/{app}/resources/{resource}/import", needs(PermWrite), (*Server).handleImport},
	{"GET /v1/imports/{id}", needs(PermRead), (*Server).handleImportStatus},
	{"POST /v1/nodes/{id}/imports", nodeOnly, (*Server).handleImportResult},
	{"POST /v1/apps/{app}/runs", needs(PermDeploy), (*Server).handleStartRun},
	{"POST /v1/apps/{app}/jobs/{job}/run", needs(PermDeploy), (*Server).handleRunJob},
	{"GET /v1/apps/{app}/runs", needs(PermRead), (*Server).handleRuns},
	{"GET /v1/runs/{id}", needs(PermRead), (*Server).handleRunInfo},
	{"GET /v1/runs/{id}/output", needs(PermRead), (*Server).handleRunOutput},
	{"POST /v1/runs/{id}/stop", needs(PermDeploy), (*Server).handleStopRun},
	{"GET /v1/nodes/{id}/runs", nodeOnly, (*Server).handleNodeRuns},
	{"POST /v1/nodes/{id}/runs/{run}/started", nodeOnly, (*Server).handleRunStarted},
	{"POST /v1/nodes/{id}/runs/{run}/output", nodeOnly, (*Server).handleRunOutputChunk},
	{"POST /v1/nodes/{id}/runs/{run}/finish", nodeOnly, (*Server).handleRunFinish},
	{"GET /v1/apps/{app}/volumes/{volume}/files", needs(PermSecrets), (*Server).handleCopyOut},
	{"POST /v1/nodes/{id}/copies/{copy}", nodeOnly, (*Server).handleCopyAnswer},
	{"POST /v1/nodes/{id}/logs/{req}", nodeOnly, (*Server).handleLogsAnswer},
	{"GET /v1/settings", needs(PermRead), (*Server).handleSettings},
	{"GET /v1/settings/{key}", needs(PermRead), (*Server).handleSetting},
	{"PUT /v1/settings", needs(PermWrite | PermSecrets), (*Server).handlePutSettings},
	{"GET /v1/zones", needs(PermRead), (*Server).handleZones},
	{"GET /v1/dns", needs(PermRead), (*Server).handleDNS},
	{"DELETE /v1/dns/{zone}/{id}", needs(PermWrite), (*Server).handleDeleteDNS},
	{"POST /v1/orgs", needs(PermWrite), (*Server).handleCreateOrg},
	{"PATCH /v1/org", needs(PermWrite), (*Server).handleRenameOrg},
	{"DELETE /v1/org", needs(PermDeleteOrg), (*Server).handleDeleteOrg},
	{"GET /v1/org/members", needs(PermRead), (*Server).handleMembers},
	{"PUT /v1/org/members/{account}", needs(PermMembers), (*Server).handleSetMember},
	{"DELETE /v1/org/members/{account}", needs(PermMembers), (*Server).handleRemoveMember},
	{"POST /v1/org/leave", needs(PermRead), (*Server).handleLeave},
	{"POST /v1/org/invites", needs(PermWrite), (*Server).handleInvite},
	{"POST /v1/platform/invites", operatorOnly, (*Server).handlePlatformInvite},
	{"GET /v1/platform/orgs", operatorOnly, (*Server).handlePlatformOrgs},
	{"GET /v1/platform/accounts", operatorOnly, (*Server).handlePlatformAccounts},
	{"PUT /v1/platform/accounts/{account}/operator", operatorOnly, (*Server).handleSetOperator},
	{"POST /v1/platform/accounts/{account}/unlock", operatorOnly, (*Server).handleUnlockAccount},
	{"POST /v1/platform/accounts/{account}/reset-totp", operatorOnly, (*Server).handleResetTOTP},
	{"GET /v1/platform/audit", operatorOnly, (*Server).handlePlatformAudit},
	{"GET /v1/tokens", needs(PermRead), (*Server).handleTokens},
	{"POST /v1/tokens", needs(PermRead), (*Server).handleCreateToken},
	{"DELETE /v1/tokens/{id}", needs(PermRead), (*Server).handleRevokeToken},
	{"POST /v1/signin", anyone, (*Server).handleSignIn},
	{"POST /v1/invites/accept", anyone, (*Server).handleAcceptInvite},
	{"POST /v1/account/totp", anyone, (*Server).handleConfirmTOTP},
	{"POST /v1/account/totp/rotate", signedIn, (*Server).handleRotateTOTP},
	{"POST /v1/account/totp/rotate/confirm", signedIn, (*Server).handleConfirmRotateTOTP},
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
	mux *http.ServeMux
}

// New returns a Server over a new Service over opts.
func New(opts Options) *Server { return NewServer(NewService(opts)) }

// NewServer returns the JSON API over svc.
func NewServer(svc *Service) *Server {
	s := &Server{service: svc}
	m := http.NewServeMux()
	for _, rt := range routeTable {
		m.HandleFunc(rt.pattern, s.guard(rt.pattern, rt.access, func(w http.ResponseWriter, r *http.Request, p principal) { rt.h(s, w, r, p) }))
	}
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	s.mux = m
	return s
}

// guard wraps h, the handler of route pattern, in the authentication its
// access asks for. An unknown kind, or a perm route that needs no perm,
// panics: a route must never be served unauthenticated by mistake.
func (s *Server) guard(pattern string, a access, h handler) http.HandlerFunc {
	switch {
	case a.kind == byPerm && a.need != 0:
		return s.perm(pattern, a.need, false, h)
	case a.kind == byOperator && a.need == PermOperator:
		return s.perm(pattern, a.need, true, h)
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		s.mux.ServeHTTP(w, r)
	})
}

// CheckListen refuses wildcard and empty hosts: the API must listen on one
// specific address (on the box, its Tailscale IP).
func CheckListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("listen %q: a specific address is required (the Tailscale IP), not all interfaces", addr)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("listen %q: %s means all interfaces; use the Tailscale IP", addr, host)
	}
	return nil
}

// Serve serves h on addr until ctx ends. Wildcard and empty hosts are
// refused (CheckListen). Under sheerglassd.socket it serves on the socket
// systemd passes (listener). Each wrap is applied to the listener before
// it serves (TLSWrap).
func Serve(ctx context.Context, addr string, h http.Handler, wrap ...func(net.Listener) net.Listener) error {
	if err := CheckListen(addr); err != nil {
		return err
	}
	l, err := listener(addr)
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

// handleInfo serves the registry, domain and version (Service.Info).
func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request, p principal) {
	info, err := s.Info(r.Context(), p.org)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// Info returns org's registry and domain, read from its current settings,
// and the server's version.
func (s *Service) Info(ctx context.Context, org string) (Info, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return Info{}, err
	}
	return Info{Registry: snap.Registry, Domain: snap.Domain, Version: s.version}, nil
}

type handler func(w http.ResponseWriter, r *http.Request, p principal)

// perm admits an API token whose perms include need; a node token holds
// none. A token of no organisation (a platform token) is admitted only
// with platform. Any other is refused with 403 before h runs. A refused
// write (a route needing more than PermRead) is audited as auth.refuse,
// naming the route and the actor, in the token's org (the platform log for
// a platform token); a refused read is not.
func (s *Server) perm(pattern string, need Perm, platform bool, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.auth(w, r)
		if !ok {
			return
		}
		ctx := audit.WithSource(r.Context(), audit.SourceCLI)
		if p.kind == kindBox && !slices.Contains(boxRoutes, pattern) {
			// The box token reaches the upgrade path's routes only.
			if err := s.auditRefusal(ctx, p.org, p.actor(), pattern, need); err != nil {
				internalError(w, err)
				return
			}
			writeError(w, http.StatusForbidden, "forbidden: the box token reaches only the upgrade path's routes")
			return
		}
		if p.org == "" && !platform {
			if need != PermRead {
				if err := s.auditRefusal(ctx, platformOrg, p.actor(), pattern, need); err != nil {
					internalError(w, err)
					return
				}
			}
			writeError(w, http.StatusForbidden, errNoOrg.Message)
			return
		}
		if !p.perms.Has(need) {
			if need != PermRead {
				org := p.org
				if org == "" {
					org = platformOrg
				}
				if err := s.auditRefusal(ctx, org, p.actor(), pattern, need); err != nil {
					internalError(w, err)
					return
				}
			}
			writeError(w, http.StatusForbidden, refusal(need))
			return
		}
		h(w, r.WithContext(ctx), p)
	}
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

// writeError sends {"error": msg}. Callers never put secret values in msg.
func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, ErrorBody{Error: msg})
}

// serviceError answers a service method's error (ErrorStatus).
func serviceError(w http.ResponseWriter, err error) {
	code, msg := ErrorStatus(err)
	writeError(w, code, msg)
}

// internalError hides store and other internal details from the client.
func internalError(w http.ResponseWriter, err error) {
	log.Printf("sheerglassd: api: %v", err)
	writeError(w, http.StatusInternalServerError, "internal error")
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
