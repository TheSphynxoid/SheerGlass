package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// mcpFixture is a hold fixture with its public listener's handler served.
type mcpFixture struct {
	*holdFixture
	pub *httptest.Server
}

func newMCPFixture(t *testing.T) *mcpFixture {
	t.Helper()
	h := newHoldFixture(t, "read", "deploy")
	pub := httptest.NewServer(withClient(NewServer(h.srv.Service(), PublicSurface(nil)).Handler()))
	t.Cleanup(pub.Close)
	return &mcpFixture{holdFixture: h, pub: pub}
}

// mcpPost sends one JSON-RPC message to base+/mcp with token and session
// (each "" for none).
func mcpPost(t *testing.T, base, token, session, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest("POST", base+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

const mcpInit = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`

// mcpOpen initializes a session as token and returns its id.
func mcpOpen(t *testing.T, base, token string) string {
	t.Helper()
	code, hdr, out := mcpPost(t, base, token, "", mcpInit)
	if code != http.StatusOK {
		t.Fatalf("initialize = %d %s", code, out)
	}
	sid := hdr.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("initialize gave no Mcp-Session-Id")
	}
	if code, _, out := mcpPost(t, base, token, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != http.StatusAccepted {
		t.Fatalf("notifications/initialized = %d %s, want 202", code, out)
	}
	return sid
}

type rpcAnswer struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeRPC(t *testing.T, out string) rpcAnswer {
	t.Helper()
	var a rpcAnswer
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatalf("answer %q: %v", out, err)
	}
	return a
}

func TestMCPRefusesNonAgentTokens(t *testing.T) {
	f := newMCPFixture(t)
	op := putMember(t, f.st, org, "opal", RoleOwner, true)
	platform := putToken(t, f.st, "", op.ID, kindPersonal, "platform", []string{"admin"}, time.Time{})
	integration := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"read", "deploy"}, time.Time{})
	want := `Bearer resource_metadata="https://sg.example.com/.well-known/oauth-protected-resource/mcp"`
	for name, tok := range map[string]string{"personal": f.own, "platform sign-in": platform, "integration": integration, "none": "", "garbage": "sgp_nope"} {
		code, hdr, out := mcpPost(t, f.pub.URL, tok, "", mcpInit)
		if code != http.StatusUnauthorized {
			t.Errorf("%s token: initialize = %d %s, want 401", name, code, out)
		}
		if got := hdr.Get("WWW-Authenticate"); got != want {
			t.Errorf("%s token: WWW-Authenticate = %q, want %q", name, got, want)
		}
		if hdr.Get("Mcp-Session-Id") != "" {
			t.Errorf("%s token: a session was issued", name)
		}
	}
	// The agent's token is admitted.
	if code, _, out := mcpPost(t, f.pub.URL, f.agent.Token, "", mcpInit); code != http.StatusOK {
		t.Errorf("agent token: initialize = %d %s, want 200", code, out)
	}
}

func TestMCPInitializeAndWhoami(t *testing.T) {
	f := newMCPFixture(t)
	code, hdr, out := mcpPost(t, f.pub.URL, f.agent.Token, "", mcpInit)
	if code != http.StatusOK {
		t.Fatalf("initialize = %d %s", code, out)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	if hdr.Get("Access-Control-Allow-Origin") != "" {
		t.Error("initialize answered with CORS")
	}
	a := decodeRPC(t, out)
	if a.Error != nil || string(a.ID) != "1" {
		t.Fatalf("initialize answer = %s", out)
	}
	var init struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(a.Result, &init); err != nil {
		t.Fatal(err)
	}
	if init.ProtocolVersion != "2025-11-25" || init.ServerInfo.Name != "SheerGlass" || init.Capabilities["tools"] == nil {
		t.Errorf("initialize result = %s", a.Result)
	}
	sid := hdr.Get("Mcp-Session-Id")
	if len(sid) < 32 {
		t.Fatalf("session id %q is too short to be random", sid)
	}
	if code, _, _ := mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != http.StatusAccepted {
		t.Errorf("notifications/initialized = %d, want 202", code)
	}

	// ping
	_, _, out = mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","id":"p","method":"ping"}`)
	if a := decodeRPC(t, out); a.Error != nil || string(a.Result) != "{}" {
		t.Errorf("ping = %s", out)
	}
	// tools/list names whoami.
	_, _, out = mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var list struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if a := decodeRPC(t, out); a.Error != nil {
		t.Fatalf("tools/list = %s", out)
	} else if err := json.Unmarshal(a.Result, &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tl := range list.Tools {
		if tl.Name == "whoami" {
			found = tl.Description != "" && len(tl.InputSchema) > 0
		}
	}
	if !found {
		t.Errorf("tools/list has no whoami with a description and schema: %s", out)
	}
	// whoami answers the agent's own access.
	_, _, out = mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami","arguments":{}}}`)
	var call struct {
		IsError           bool          `json:"isError"`
		StructuredContent AgentSelfView `json:"structuredContent"`
		Content           []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if a := decodeRPC(t, out); a.Error != nil {
		t.Fatalf("whoami = %s", out)
	} else if err := json.Unmarshal(a.Result, &call); err != nil {
		t.Fatal(err)
	}
	sv := call.StructuredContent
	if call.IsError || sv.GrantID != f.agent.GrantID || sv.Mode != "careful" || len(sv.Scopes) != 2 {
		t.Errorf("whoami = %s", out)
	}
	if len(call.Content) != 1 || call.Content[0].Type != "text" || !strings.Contains(call.Content[0].Text, f.agent.GrantID) {
		t.Errorf("whoami content = %+v", call.Content)
	}
	if strings.Contains(out, f.agent.Token) {
		t.Error("whoami answer carries the token")
	}
	// An unknown method is -32601; an unknown tool is -32602.
	_, _, out = mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`)
	if a := decodeRPC(t, out); a.Error == nil || a.Error.Code != -32601 {
		t.Errorf("resources/list = %s, want -32601", out)
	}
	_, _, out = mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`)
	if a := decodeRPC(t, out); a.Error == nil || a.Error.Code != -32602 {
		t.Errorf("unknown tool = %s, want -32602", out)
	}
	// A request without its session id is refused; an unknown one is 404.
	if code, _, _ := mcpPost(t, f.pub.URL, f.agent.Token, "", `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`); code != http.StatusBadRequest {
		t.Errorf("tools/list without a session = %d, want 400", code)
	}
	if code, _, _ := mcpPost(t, f.pub.URL, f.agent.Token, "nope", `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`); code != http.StatusNotFound {
		t.Errorf("tools/list with an unknown session = %d, want 404", code)
	}
	// Another access's token cannot use this session.
	other := putAgent(t, f.st, org, f.person.ID, []string{"read"}, time.Time{})
	if code, _, _ := mcpPost(t, f.pub.URL, other.Token, sid, `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`); code != http.StatusNotFound {
		t.Errorf("another access on this session = %d, want 404", code)
	}
	// GET and DELETE are 405, and no method answers CORS.
	for _, m := range []string{"GET", "DELETE", "OPTIONS"} {
		req, _ := http.NewRequest(m, f.pub.URL+"/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+f.agent.Token)
		req.Header.Set("Origin", "https://evil.example.net")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s /mcp = %d, want 405", m, res.StatusCode)
		}
		if res.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s /mcp answered with CORS", m)
		}
	}
	// A batch is refused (2025-06-18 and later have none).
	_, _, out = mcpPost(t, f.pub.URL, f.agent.Token, sid, `[{"jsonrpc":"2.0","id":9,"method":"ping"}]`)
	if a := decodeRPC(t, out); a.Error == nil || a.Error.Code != -32600 {
		t.Errorf("batch = %s, want -32600", out)
	}
}

func TestMCPSessionEndsOnRevoke(t *testing.T) {
	f := newMCPFixture(t)
	sid := mcpOpen(t, f.pub.URL, f.agent.Token)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}`
	if code, _, out := mcpPost(t, f.pub.URL, f.agent.Token, sid, call); code != http.StatusOK || decodeRPC(t, out).Error != nil {
		t.Fatalf("whoami before revoke = %d %s", code, out)
	}
	ctx := context.Background()
	dana, err := f.srv.Service().Authenticate(ctx, f.own)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Service().RevokeGrant(ctx, dana, f.agent.GrantID); err != nil {
		t.Fatal(err)
	}
	code, hdr, out := mcpPost(t, f.pub.URL, f.agent.Token, sid, call)
	if code != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("whoami after revoke = %d %s, want 401 with WWW-Authenticate", code, out)
	}
}

func TestMCPPublicOnly(t *testing.T) {
	f := newMCPFixture(t)
	// The private listener's server has no /mcp.
	priv := httptest.NewServer(NewServer(f.srv.Service(), PrivateSurface()).Handler())
	defer priv.Close()
	code, _, out := mcpPost(t, priv.URL, f.agent.Token, "", mcpInit)
	if code != http.StatusNotFound || !strings.Contains(out, "public") {
		t.Errorf("POST /mcp on the private listener = %d %s, want 404 naming the public entry", code, out)
	}
	if code, _, _ := mcpPost(t, f.http.URL, f.agent.Token, "", mcpInit); code != http.StatusNotFound {
		t.Errorf("POST /mcp on the fixture's (private) server = %d, want 404", code)
	}
	// The public server answers it.
	if code, _, out := mcpPost(t, f.pub.URL, f.agent.Token, "", mcpInit); code != http.StatusOK {
		t.Errorf("POST /mcp on the public listener = %d %s", code, out)
	}
	// The protected-resource metadata of /mcp names it as its resource.
	res, err := http.Get(serveOAuth(t, f.srv.Service(), "https://sg.example.com") + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var md struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || json.Unmarshal(b, &md) != nil || md.Resource != "https://sg.example.com/mcp" ||
		len(md.AuthorizationServers) != 1 || md.AuthorizationServers[0] != "https://sg.example.com" {
		t.Errorf("/mcp resource metadata = %d %s", res.StatusCode, b)
	}
}

// The MCP endpoint's resource is a resource a token may be asked for.
func TestMCPResourceAccepted(t *testing.T) {
	iss, apps, bad := parseResources("https://sg.example.com", []string{"https://sg.example.com/mcp"})
	if bad != "" || iss != "https://sg.example.com" || apps != nil {
		t.Errorf("parseResources(/mcp) = %q %v %q", iss, apps, bad)
	}
	if _, _, bad := parseResources("https://sg.example.com", []string{"https://sg.example.com/mcp/x"}); bad == "" {
		t.Error("parseResources accepted a path under /mcp")
	}
}
