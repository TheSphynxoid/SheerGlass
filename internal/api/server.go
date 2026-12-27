package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/TheSphynxoid/sheerglass/internal/jsonin"
	"github.com/TheSphynxoid/sheerglass/internal/textcap"
)

// DefaultPollTimeout is how long an assignment long-poll waits for a change.
const DefaultPollTimeout = 30 * time.Second

// MaxBody caps request bodies (specs are small).
const MaxBody = 4 << 20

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
		h := s.guard(rt, func(w http.ResponseWriter, r *http.Request, p principal) { rt.h(s, w, r, p) })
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
func (s *Server) guard(rt route, h handler) http.HandlerFunc {
	pattern, a := rt.pattern, rt.access
	switch {
	case a.kind == byPerm && (a.check == CheckOrg || a.check == CheckApp || a.check == CheckFilter) && a.perms != 0,
		a.kind == byPerm && (a.check == CheckMember || a.check == CheckOperator) && a.perms == 0:
		return s.perm(rt, false, h)
	case a.kind == byOperator && a.check == CheckOperator && a.perms == 0:
		return s.perm(rt, true, h)
	case a.kind == byNode:
		return s.node(h)
	case a.kind == byAccount:
		return s.account(h)
	case a.kind == byNobody && rt.class == ClassPublic:
		// Anyone may call it: what it reads of a body is bounded before
		// anything is known of the caller.
		return func(w http.ResponseWriter, r *http.Request) {
			if hasBody(r) {
				r.Body = http.MaxBytesReader(w, r.Body, maxStrangerBody)
			}
			h(w, r, principal{})
		}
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
//
// A public server marks every request public itself (WithPublic), whatever
// wraps it, as the public UI does: what the service filters or refuses on
// the public listener (operator powers, server settings) never depends on
// the wrapper alone.
func (s *Server) Handler() http.Handler {
	h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// The answers are one caller's and of one moment.
		w.Header().Set("Cache-Control", "no-store")
		if s.public {
			r = r.WithContext(WithPublic(r.Context()))
		}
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
// edgeGatewaysOf is edgeGateways of edgeSubnet (ingress.edge_subnet), none
// when it is no IPv4 subnet.
func edgeGatewaysOf(edgeSubnet string) []netip.Addr {
	p, err := netip.ParsePrefix(edgeSubnet)
	if err != nil || !p.Addr().Is4() {
		return nil
	}
	return edgeGateways(p.Masked())
}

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
	hs := &http.Server{Addr: addr, Handler: BoundBodies(h), ReadHeaderTimeout: 10 * time.Second}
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

// ServerVersionHeader carries the server's version, which the CLI compares
// with its own. Only a caller with a valid token gets it, on either listener,
// and only with an answer that is no refusal.
const ServerVersionHeader = "Sheerglass-Server-Version"

type handler func(w http.ResponseWriter, r *http.Request, p principal)

// perm admits an API token passing a's check; a node token passes none. A
// token of no organisation (a platform token) is admitted only with
// platform. Any other is refused, with 403 (or, for an app it does not
// reach, the 404 of an unknown app) before h runs. A refused write (a
// route needing more than reading) is audited as auth.refuse, naming the
// route, the actor, the permission and the app, in the token's org (the
// platform log for a platform token); a refused read is not.
func (s *Server) perm(rt route, platform bool, h handler) http.HandlerFunc {
	pattern, a := rt.pattern, rt.access
	first := "operator"
	if names := a.permNames(); len(names) > 0 {
		first = names[0]
	}
	// admit authenticates r and checks it, answering a refusal itself; ok is
	// false when it did.
	admit := func(w http.ResponseWriter, r *http.Request) (_ *http.Request, _ principal, ok bool) {
		p, ok := s.auth(w, r)
		if !ok {
			return nil, principal{}, false
		}
		ctx := audit.WithSource(r.Context(), audit.SourceCLI)
		if p.kind == kindAgent {
			ctx = audit.WithAgent(audit.WithSource(r.Context(), audit.SourceOAuth), p.clientID, p.clientName, p.grantID)
		}
		app := ""
		if a.check == CheckApp {
			app = r.PathValue("app")
		}
		refuse := func(permission string, code int, body ErrorBody) {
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
			writeJSON(w, code, body)
		}
		if p.kind == kindBox && !slices.Contains(boxRoutes, pattern) {
			// The box token reaches the upgrade path's routes only.
			if err := s.auditRefusal(ctx, p.org, p.actor(), pattern, first, app); err != nil {
				internalError(w, err)
				return nil, principal{}, false
			}
			writeError(w, http.StatusForbidden, "forbidden: the box token reaches only the upgrade path's routes")
			return nil, principal{}, false
		}
		if p.org == "" && !platform {
			refuse(first, http.StatusForbidden, ErrorBody{Error: textcap.Cut(errNoOrg.Message), Code: CodeForbidden})
			return nil, principal{}, false
		}
		check := func() (string, error) { return s.admits(ctx, p.as(ctx), a, app) }
		if platform {
			// The /v1/platform/ routes: the operator flag alone, a platform
			// token's (of no organisation) included.
			check = func() (string, error) { return "operator", needOperator(p.as(ctx)) }
		}
		if permission, err := check(); err != nil {
			err = s.orOldName(ctx, p.as(ctx), app, err)
			if code, _ := ErrorStatus(err); code == http.StatusInternalServerError {
				internalError(w, err)
				return nil, principal{}, false
			}
			code, msg := refusal(err, permission)
			body := ErrorBody{Error: textcap.Cut(msg), Code: statusCode(code)}
			if IsOldName(err) {
				_, body = errorAnswer(err)
			}
			refuse(permission, code, body)
			return nil, principal{}, false
		}
		if name := r.PathValue("app"); name != "" && !checksOldName[rt.method] {
			if err := s.oldName(ctx, s.st, p.as(ctx), name); err != nil {
				serviceError(w, err)
				return nil, principal{}, false
			}
		}
		return r.WithContext(ctx), p, true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		r0 := r
		r, p, ok := admit(w, r)
		if !ok {
			return
		}
		if hasBody(r0) {
			// The body is read whole, then the token and its access are
			// checked again: what was true at the headers may not be by the
			// time the body is in (a token revoked, a member removed).
			if !bufferBody(w, r0) {
				return
			}
			if r, p, ok = admit(w, r0); !ok {
				return
			}
		}
		if p.kind == kindAgent {
			// An agent's risky request waits for a person (holds.go).
			if r, ok = s.holdGate(w, r, rt, p); !ok {
				return
			}
		}
		s.tellVersion(w)
		h(w, r, p)
	}
}

// bufferBody reads r's body whole (at most MaxBody and one byte: a handler
// refuses more) and puts it back, so that it can be read again. A body that
// can't be read is a 400.
func bufferBody(w http.ResponseWriter, r *http.Request) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: it could not be read")
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	return true
}

// tellVersion puts the server's version on the answer to a caller whose
// token and rights were checked. If the handler refuses the request after
// all, writeJSON takes it off again.
func (s *Server) tellVersion(w http.ResponseWriter) {
	if s.version != "" {
		w.Header().Set(ServerVersionHeader, s.version)
	}
}

// SignedIn reports whether r carries a valid token, other than a node's: who
// may know the server's version on the public listener. Whatever goes wrong
// is a no.
func (s *Server) SignedIn(r *http.Request) bool {
	p, err := s.authenticate(r.Context(), bearer(r))
	return err == nil && p.kind != kindNode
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
	admit := func(w http.ResponseWriter, r *http.Request) (principal, bool) {
		p, ok := s.auth(w, r)
		if !ok {
			return principal{}, false
		}
		if p.accountID == "" || p.tokenHash == "" {
			writeError(w, http.StatusForbidden, "forbidden: this needs your own sign-in token (sheerglass login)")
			return principal{}, false
		}
		return p, true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := admit(w, r)
		if !ok {
			return
		}
		if hasBody(r) {
			// As perm: the token is checked again once the body is in.
			if !bufferBody(w, r) {
				return
			}
			if p, ok = admit(w, r); !ok {
				return
			}
		}
		s.tellVersion(w)
		h(w, r.WithContext(audit.WithSource(r.Context(), audit.SourceCLI)), p)
	}
}

// node admits only the token of the node named in the path.
func (s *Server) node(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.auth(w, r)
		if !ok {
			// A node whose token the server doesn't know (its database
			// went back to before it) runs and polls: status says so.
			if bearer(r) != "" && len(r.PathValue("id")) <= 64 {
				s.service.nodeTokenRefused(r.PathValue("id"), s.service.now())
			}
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
	if code >= http.StatusBadRequest {
		w.Header().Del(ServerVersionHeader)
	}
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
	writeJSON(w, status, ErrorBody{Error: textcap.Cut(msg), Code: code})
}

// serviceError answers a service method's error (ErrorStatus).
func serviceError(w http.ResponseWriter, err error) {
	status, body := errorAnswer(err)
	writeJSON(w, status, body)
}

// internalError hides store and other internal details from the client.
func internalError(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "internal error", Code: CodeInternal, ErrorID: LogInternal("api", err)})
}

// unknownRoute answers a path this listener serves no route for.
func unknownRoute(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusNotFound, CodeUnknownRoute, "not found")
}

// readJSON decodes r's body into v, the one value the handler and the
// service then read: the handlers decode a body no other way
// (TestBodiesDecodedOnlyByReadJSON). Like an agent's, a person's body that
// gives a key twice in one object, in any case, or a field's name in
// another case, is refused (jsonin.Decode): encoding/json would read it
// otherwise than a map does.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("bad request body: larger than %d bytes", tooLarge.Limit))
		return false
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: it could not be read")
		return false
	}
	if len(body) > MaxBody {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("bad request body: larger than %d bytes", MaxBody))
		return false
	}
	if err := jsonin.Decode(body, v); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: "+strings.TrimPrefix(err.Error(), "json: "))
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
