package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// The MCP endpoint (Ruling 20): one POST /mcp on the public listener,
// JSON-RPC 2.0 over Streamable HTTP with JSON answers only (no SSE stream),
// protocol revision mcpProtocol. Only an agent access token reaches it,
// every call authenticates its bearer again (a revoked access fails on its
// next call), and every tool runs through agentGate(doorMCP) and then
// dispatchAs, as the HTTP API would run it. There is no CORS: a browser
// page of another origin gets no answer it can read.

const (
	// mcpProtocol is the protocol revision the server speaks.
	mcpProtocol = "2025-11-25"
	// mcpPath is the endpoint's path on the public entry.
	mcpPath = "/mcp"
	// mcpSessionHeader carries the session id (Streamable HTTP).
	mcpSessionHeader = "Mcp-Session-Id"
	// wellKnownResource is the protected-resource metadata path (RFC 9728).
	wellKnownResource = "/.well-known/oauth-protected-resource"
	// maxMCPSessions caps the sessions kept; the oldest goes first.
	maxMCPSessions = 4096
	// mcpPublicOnlyHint answers /mcp on the private listener.
	mcpPublicOnlyHint = "the MCP endpoint is served on the public entry only: use https://<public hostname>/mcp"
)

// mcpProtocols are the revisions an initialize may ask for and get back
// as asked; any other gets mcpProtocol. They do not differ in what this
// server uses.
var mcpProtocols = map[string]bool{mcpProtocol: true, "2025-06-18": true}

// JSON-RPC error codes.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternalError  = -32603
)

// mcpServer serves /mcp over a public Server.
type mcpServer struct {
	s *Server

	mu       sync.Mutex
	sessions map[string]string // session id → agent access id
	order    []string          // session ids, oldest first
}

func newMCPServer(s *Server) *mcpServer {
	return &mcpServer{s: s, sessions: map[string]string{}}
}

// mcpIssuer is the box's issuer, https://<public.hostname> ("" when there
// is none).
func (s *Service) mcpIssuer(ctx context.Context) string {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil || snap.Public.Hostname == "" {
		return ""
	}
	return "https://" + snap.Public.Hostname
}

// mcpUnauthorized answers 401 with the protected resource's metadata URL
// (RFC 9728 §5.1), from which a client finds the authorization server.
func (m *mcpServer) mcpUnauthorized(w http.ResponseWriter, r *http.Request, msg string) {
	if iss := m.s.service.mcpIssuer(r.Context()); iss != "" {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+iss+wellKnownResource+mcpPath+`"`)
	}
	writeError(w, http.StatusUnauthorized, msg)
}

// mcpAuth admits only a bearer of kind agent (from an agent access);
// anything else (no token, a person's, an integration's, a node's) gets
// 401 with WWW-Authenticate naming the resource metadata.
func (m *mcpServer) mcpAuth(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p, err := m.s.service.authenticate(r.Context(), bearer(r))
	switch {
	case errors.Is(err, errNoToken):
		m.mcpUnauthorized(w, r, errNoToken.Error())
		return principal{}, false
	case err != nil:
		internalError(w, err)
		return principal{}, false
	case p.kind != kindAgent:
		m.mcpUnauthorized(w, r, "only an agent access token reaches /mcp: sign the agent in with OAuth (sheerglass login --agent, or your MCP client)")
		return principal{}, false
	}
	return p, true
}

// rpcRequest is one JSON-RPC message from the client. A request has an
// id; a notification has none.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func rpcFail(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
}

func rpcResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

// ServeHTTP answers /mcp. POST carries one JSON-RPC message; every other
// method is 405 (no SSE stream, no session delete: a session ends with its
// access).
func (m *mcpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "only POST: this server sends no event stream")
		return
	}
	p, ok := m.mcpAuth(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "reading the request: "+err.Error())
		return
	}
	if len(body) > maxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	if t := bytes.TrimSpace(body); len(t) > 0 && t[0] == '[' {
		rpcFail(w, nil, rpcInvalidRequest, "batches are not supported: send one message per request")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		rpcFail(w, nil, rpcParseError, "the body is not a JSON-RPC message")
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		rpcFail(w, req.ID, rpcInvalidRequest, `a message has "jsonrpc": "2.0" and a method`)
		return
	}
	if req.Method == "initialize" {
		m.initialize(w, r, p, req)
		return
	}
	sid := r.Header.Get(mcpSessionHeader)
	if sid == "" {
		writeError(w, http.StatusBadRequest, "missing "+mcpSessionHeader+": initialize first")
		return
	}
	if !m.sessionOf(sid, p.grantID) {
		writeError(w, http.StatusNotFound, "no such session for this access: initialize again")
		return
	}
	if len(req.ID) == 0 { // a notification: nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "ping":
		rpcResult(w, req.ID, struct{}{})
	case "tools/list":
		rpcResult(w, req.ID, map[string]any{"tools": mcpTools()})
	case "tools/call":
		m.toolsCall(w, r, p, req)
	default:
		rpcFail(w, req.ID, rpcMethodNotFound, "method not found: "+req.Method)
	}
}

// initialize opens a session bound to p's access.
func (m *mcpServer) initialize(w http.ResponseWriter, r *http.Request, p principal, req rpcRequest) {
	if len(req.ID) == 0 {
		rpcFail(w, nil, rpcInvalidRequest, "initialize is a request: give it an id")
		return
	}
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			rpcFail(w, req.ID, rpcInvalidParams, "initialize: bad params")
			return
		}
	}
	version := mcpProtocol
	if mcpProtocols[params.ProtocolVersion] {
		version = params.ProtocolVersion
	}
	sid, err := m.newSession(p.grantID)
	if err != nil {
		internalError(w, err)
		return
	}
	w.Header().Set(mcpSessionHeader, sid)
	rpcResult(w, req.ID, map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]string{"name": "SheerGlass", "version": m.s.service.version},
		"instructions":    "SheerGlass runs the person's apps. You act as the person, within the access they gave you; a change may wait for their approval.",
	})
}

// newSession makes a random session id bound to access id grant.
func (m *mcpServer) newSession(grant string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("api: mcp session: %w", err)
	}
	sid := base64.RawURLEncoding.EncodeToString(b)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sid] = grant
	m.order = append(m.order, sid)
	for len(m.order) > maxMCPSessions {
		delete(m.sessions, m.order[0])
		m.order = m.order[1:]
	}
	return sid, nil
}

// sessionOf reports whether session sid exists and is bound to grant.
func (m *mcpServer) sessionOf(sid, grant string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.sessions[sid]
	return ok && g == grant && grant != ""
}

// mcpTool is a tool as tools/list shows it.
type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	// pattern is the route the tool runs.
	pattern string
}

// mcpTools are the tools served (Task 25 adds the route tools).
func mcpTools() []mcpTool {
	return []mcpTool{{
		Name: "whoami", Title: "Who am I",
		Description: "Your own access: its label, organisation, mode (careful or auto), scopes, apps and when it ends.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		pattern:     "GET /v1/agent",
	}}
}

// toolsCall runs one tool.
func (m *mcpServer) toolsCall(w http.ResponseWriter, r *http.Request, p principal, req rpcRequest) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		rpcFail(w, req.ID, rpcInvalidParams, "tools/call takes a name and arguments")
		return
	}
	var tool *mcpTool
	for _, t := range mcpTools() {
		if t.Name == params.Name {
			tool = &t
			break
		}
	}
	if tool == nil {
		rpcFail(w, req.ID, rpcInvalidParams, "unknown tool: "+params.Name)
		return
	}
	var rt *route
	for i := range routeTable {
		if routeTable[i].pattern == tool.pattern {
			rt = &routeTable[i]
			break
		}
	}
	if rt == nil {
		rpcFail(w, req.ID, rpcInternalError, "internal error")
		return
	}
	method, _, _ := strings.Cut(rt.pattern, " ")
	held := HeldRequest{Method: method, Pattern: rt.pattern, Path: map[string]string{}, Query: url.Values{}}
	status, out, err := m.callTool(r.Context(), p, *rt, held)
	if err != nil {
		rpcFail(w, req.ID, rpcInternalError, "internal error (error "+LogInternal("mcp", err)+" in the server's log)")
		return
	}
	rpcResult(w, req.ID, toolResult(status, out))
}

// callTool judges req on rt with agentGate on the MCP door, then runs it
// with dispatchAs. A request the gate does not let run answers its
// reason as a 403 body.
func (m *mcpServer) callTool(ctx context.Context, p principal, rt route, req HeldRequest) (int, []byte, error) {
	ctx = audit.WithSource(ctx, audit.SourceOAuth)
	dec, err := m.s.service.agentGate(ctx, p.as(ctx), rt, req, doorMCP)
	if err != nil {
		return 0, nil, err
	}
	if dec.Verdict == gateRefuse {
		app := ""
		if rt.access.check == CheckApp {
			app = req.Path["app"]
		}
		if err := m.s.service.auditRefusal(ctx, p.org, p.actor(), rt.pattern, "never for agents", app); err != nil {
			return 0, nil, err
		}
	}
	if dec.Verdict != gateRun {
		b, _ := json.Marshal(ErrorBody{Error: dec.Reason, Code: CodeAgentRefused})
		return http.StatusForbidden, b, nil
	}
	status, out := m.s.dispatchAs(ctx, p, rt, req)
	return status, out, nil
}

// toolResult is a route's answer as an MCP tool result: its JSON as the
// text and, for an object, the structured content; an error status sets
// isError.
func toolResult(status int, out []byte) map[string]any {
	res := map[string]any{
		"content": []map[string]string{{"type": "text", "text": string(bytes.TrimSpace(out))}},
		"isError": status >= 300,
	}
	var obj map[string]any
	if status < 300 && json.Unmarshal(out, &obj) == nil {
		res["structuredContent"] = json.RawMessage(bytes.TrimSpace(out))
	}
	return res
}

// mcpPrivate answers /mcp on the private listener: 404 naming the public
// entry.
func mcpPrivate(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusNotFound, CodeUnknownRoute, mcpPublicOnlyHint)
}
