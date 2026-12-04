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

// access is who a route admits.
type access int

const (
	ownerOnly access = iota // owner tokens
	nodeOnly                // the token of the node named in the path
	anyone                  // no token (the handler authenticates itself)
)

// routeTable is every API route. NewServer registers it and Routes lists it,
// so the two cannot drift apart.
var routeTable = []route{
	{"GET /v1/info", ownerOnly, (*Server).handleInfo},
	{"POST /v1/apps/{app}/deploy", ownerOnly, (*Server).handleDeploy},
	{"POST /v1/apps/{app}/redeploy", ownerOnly, (*Server).handleRedeploy},
	{"GET /v1/deployments/{id}", ownerOnly, (*Server).handleDeployment},
	{"GET /v1/apps", ownerOnly, (*Server).handleApps},
	{"GET /v1/apps/{app}", ownerOnly, (*Server).handleApp},
	{"GET /v1/apps/{app}/deployments", ownerOnly, (*Server).handleDeployments},
	{"GET /v1/apps/{app}/secrets", ownerOnly, (*Server).handleSecrets},
	{"GET /v1/apps/{app}/env", ownerOnly, (*Server).handleEnv},
	{"PUT /v1/apps/{app}/env/{name}", ownerOnly, (*Server).handleSetEnv},
	{"DELETE /v1/apps/{app}/env/{name}", ownerOnly, (*Server).handleResetEnv},
	{"PUT /v1/apps/{app}/domains/{service}", ownerOnly, (*Server).handleDomain},
	{"DELETE /v1/apps/{app}/domains/{service}", ownerOnly, (*Server).handleDomain},
	{"PUT /v1/apps/{app}/secrets/{name}", ownerOnly, (*Server).handleSetSecret},
	{"POST /v1/apps/{app}/secrets/{name}/reveal", ownerOnly, (*Server).handleReveal},
	{"GET /v1/apps/{app}/logs", ownerOnly, (*Server).handleLogs},
	{"GET /v1/apps/{app}/metrics", ownerOnly, (*Server).handleMetrics},
	{"GET /v1/status", ownerOnly, (*Server).handleStatus},
	{"GET /v1/audit", ownerOnly, (*Server).handleAudit},
	{"GET /v1/audit/verify", ownerOnly, (*Server).handleAuditVerify},
	{"POST /v1/recovery-key/confirm", ownerOnly, (*Server).handleConfirmRecoveryKey},
	{"POST /v1/upgrades", ownerOnly, (*Server).handleRecordUpgrade},
	{"GET /v1/update", ownerOnly, (*Server).handleUpdateInfo},
	{"POST /v1/update", ownerOnly, (*Server).handleRequestUpdate},
	{"POST /v1/join-tokens", ownerOnly, (*Server).handleJoinToken},
	{"POST /v1/nodes/register", anyone, func(s *Server, w http.ResponseWriter, r *http.Request, _ principal) {
		s.handleRegister(w, r)
	}},
	{"GET /v1/nodes/{id}/assignment", nodeOnly, (*Server).handleAssignment},
	{"GET /v1/nodes/{id}/registry-login", nodeOnly, (*Server).handleRegistryLogin},
	{"POST /v1/nodes/{id}/report", nodeOnly, (*Server).handleReport},
	{"GET /v1/backups", ownerOnly, (*Server).handleBackups},
	{"POST /v1/backups/run", ownerOnly, (*Server).handleBackupRun},
	{"POST /v1/backups/check", ownerOnly, (*Server).handleBackupCheck},
	{"GET /v1/nodes/{id}/backup-requests", nodeOnly, (*Server).handleBackupRequests},
	{"POST /v1/nodes/{id}/backups", nodeOnly, (*Server).handleBackupResult},
	{"POST /v1/apps/{app}/resources/{resource}/import", ownerOnly, (*Server).handleImport},
	{"GET /v1/imports/{id}", ownerOnly, (*Server).handleImportStatus},
	{"POST /v1/nodes/{id}/imports", nodeOnly, (*Server).handleImportResult},
	{"POST /v1/apps/{app}/runs", ownerOnly, (*Server).handleStartRun},
	{"POST /v1/apps/{app}/jobs/{job}/run", ownerOnly, (*Server).handleRunJob},
	{"GET /v1/apps/{app}/runs", ownerOnly, (*Server).handleRuns},
	{"GET /v1/runs/{id}", ownerOnly, (*Server).handleRunInfo},
	{"GET /v1/runs/{id}/output", ownerOnly, (*Server).handleRunOutput},
	{"POST /v1/runs/{id}/stop", ownerOnly, (*Server).handleStopRun},
	{"GET /v1/nodes/{id}/runs", nodeOnly, (*Server).handleNodeRuns},
	{"POST /v1/nodes/{id}/runs/{run}/started", nodeOnly, (*Server).handleRunStarted},
	{"POST /v1/nodes/{id}/runs/{run}/output", nodeOnly, (*Server).handleRunOutputChunk},
	{"POST /v1/nodes/{id}/runs/{run}/finish", nodeOnly, (*Server).handleRunFinish},
	{"GET /v1/apps/{app}/volumes/{volume}/files", ownerOnly, (*Server).handleCopyOut},
	{"POST /v1/nodes/{id}/copies/{copy}", nodeOnly, (*Server).handleCopyAnswer},
	{"GET /v1/settings", ownerOnly, (*Server).handleSettings},
	{"GET /v1/settings/{key}", ownerOnly, (*Server).handleSetting},
	{"PUT /v1/settings", ownerOnly, (*Server).handlePutSettings},
	{"GET /v1/zones", ownerOnly, (*Server).handleZones},
	{"GET /v1/dns", ownerOnly, (*Server).handleDNS},
	{"DELETE /v1/dns/{zone}/{id}", ownerOnly, (*Server).handleDeleteDNS},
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
		m.HandleFunc(rt.pattern, s.guard(rt.access, func(w http.ResponseWriter, r *http.Request, p principal) { rt.h(s, w, r, p) }))
	}
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	s.mux = m
	return s
}

// guard wraps h in the authentication its access level asks for. An
// unknown level panics: a route must never be served unauthenticated by
// mistake.
func (s *Server) guard(a access, h handler) http.HandlerFunc {
	switch a {
	case ownerOnly:
		return s.owner(h)
	case nodeOnly:
		return s.node(h)
	case anyone:
		return func(w http.ResponseWriter, r *http.Request) { h(w, r, principal{}) }
	default:
		panic(fmt.Sprintf("api: unknown route access %d", a))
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
// systemd passes (listener).
func Serve(ctx context.Context, addr string, h http.Handler) error {
	if err := CheckListen(addr); err != nil {
		return err
	}
	l, err := listener(addr)
	if err != nil {
		return err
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

// owner admits only a principal with every owner perm: the owner role or
// the legacy owner token. (Task 5 replaces it with per-route perms.)
func (s *Server) owner(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.auth(w, r)
		if !ok {
			return
		}
		if p.kind == kindNode || !p.perms.Has(ownerPerms) {
			writeError(w, http.StatusForbidden, "owner token required")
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
