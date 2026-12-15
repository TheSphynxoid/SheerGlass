package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// mcpToolsFixture is a decide fixture (galerie with its nightly job, dana
// and her agent) with its public listener served and an MCP session open.
type mcpToolsFixture struct {
	*decideFixture
	pub *httptest.Server
	sid string
}

func newMCPToolsFixture(t *testing.T) *mcpToolsFixture {
	t.Helper()
	d := newDecideFixture(t)
	pub := httptest.NewServer(withClient(NewServer(d.f.srv.Service(), PublicSurface(nil)).Handler()))
	t.Cleanup(pub.Close)
	return &mcpToolsFixture{decideFixture: d, pub: pub, sid: mcpOpen(t, pub.URL, d.agent.Token)}
}

// toolCall is a tools/call answer.
type toolCall struct {
	IsError           bool            `json:"isError"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	Content           []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

func (c toolCall) text() string {
	if len(c.Content) == 0 {
		return ""
	}
	return c.Content[0].Text
}

// tool calls tool name with args (a JSON object) as token on session sid,
// and returns the result and the raw answer.
func callMCPTool(t *testing.T, base, token, sid, name, args string) (toolCall, string) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + jsonString(name) + `,"arguments":` + args + `}}`
	code, _, out := mcpPost(t, base, token, sid, body)
	if code != http.StatusOK {
		t.Fatalf("tools/call %s = %d %s", name, code, out)
	}
	a := decodeRPC(t, out)
	if a.Error != nil {
		t.Fatalf("tools/call %s: error %d %s", name, a.Error.Code, a.Error.Message)
	}
	var c toolCall
	if err := json.Unmarshal(a.Result, &c); err != nil {
		t.Fatal(err)
	}
	return c, out
}

func (f *mcpToolsFixture) tool(t *testing.T, name, args string) (toolCall, string) {
	t.Helper()
	return callMCPTool(t, f.pub.URL, f.agent.Token, f.sid, name, args)
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// agentReachableRoutes are the routes the plan says get a tool.
func agentReachableRoutes() []route {
	var out []route
	for _, rt := range routeTable {
		_, path, _ := strings.Cut(rt.pattern, " ")
		if rt.access.kind != byPerm || rt.class != ClassPublic || rt.access.operator() || strings.HasPrefix(path, "/v1/platform/") {
			continue
		}
		if neverForAgents[rt.method] {
			continue
		}
		out = append(out, rt)
	}
	return out
}

func TestMCPToolsMatchRouteTable(t *testing.T) {
	tools := mcpTools()
	byPattern := map[string][]string{}
	names := map[string]bool{}
	for _, tl := range tools {
		if names[tl.Name] {
			t.Errorf("two tools named %s", tl.Name)
		}
		names[tl.Name] = true
		byPattern[tl.rt.pattern] = append(byPattern[tl.rt.pattern], tl.Name)
		if !regexp.MustCompile(`^[a-z][a-z0-9_]*$`).MatchString(tl.Name) {
			t.Errorf("tool name %q is not snake_case", tl.Name)
		}
		if tl.Description == "" {
			t.Errorf("%s has no description", tl.Name)
		}
		var schema struct {
			Type       string                     `json:"type"`
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
			Defs       map[string]json.RawMessage `json:"$defs"`
		}
		if err := json.Unmarshal(tl.InputSchema, &schema); err != nil || schema.Type != "object" {
			t.Errorf("%s: input schema %s: %v", tl.Name, tl.InputSchema, err)
			continue
		}
		for _, m := range pathValueRe.FindAllStringSubmatch(tl.rt.pattern, -1) {
			if schema.Properties[m[1]] == nil || !strings.Contains(strings.Join(schema.Required, " "), m[1]) {
				t.Errorf("%s: path value %s is not a required property", tl.Name, m[1])
			}
		}
		if tl.rt.doc.In != nil && schema.Properties["body"] == nil {
			t.Errorf("%s: the route reads a body but the schema has none", tl.Name)
		}
		if strings.Contains(string(tl.InputSchema), "#/components/") {
			t.Errorf("%s: a reference outside the schema: %s", tl.Name, tl.InputSchema)
		}
		for _, ref := range regexp.MustCompile(`"#/\$defs/([^"]+)"`).FindAllStringSubmatch(string(tl.InputSchema), -1) {
			if schema.Defs[ref[1]] == nil {
				t.Errorf("%s: $ref %s has no definition", tl.Name, ref[1])
			}
		}
		if (schema.Properties["approval_id"] != nil) == MethodReads[tl.rt.method] {
			t.Errorf("%s: approval_id offered = %v, want it on writes only", tl.Name, schema.Properties["approval_id"] != nil)
		}
		if tl.rt.method == "Logs" && schema.Properties["follow"] != nil {
			t.Error("the logs tool offers follow")
		}
	}
	for _, rt := range agentReachableRoutes() {
		if n := len(byPattern[rt.pattern]); n != 1 {
			t.Errorf("%s has %d tools (%v), want one", rt.pattern, n, byPattern[rt.pattern])
		}
		delete(byPattern, rt.pattern)
	}
	for p, ns := range byPattern {
		t.Errorf("tools %v are on %s, which an agent may not reach", ns, p)
	}
	for _, tl := range tools {
		_, path, _ := strings.Cut(tl.rt.pattern, " ")
		if strings.HasPrefix(path, "/v1/platform/") || neverForAgents[tl.rt.method] {
			t.Errorf("tool %s reaches %s", tl.Name, tl.rt.pattern)
		}
		switch tl.rt.method {
		case "RevealSecret", "CopyOut", "CreateToken", "DecideProposal", "ResumeAuto":
			t.Errorf("tool %s reaches %s", tl.Name, tl.rt.method)
		}
	}
	for _, want := range []string{"whoami", "diagnose", "propose", "get_app", "run_job", "logs", "set_env"} {
		if !names[want] {
			t.Errorf("no tool %s", want)
		}
	}
	// tools/list shows the same tools.
	f := newMCPFixture(t)
	sid := mcpOpen(t, f.pub.URL, f.agent.Token)
	_, _, out := mcpPost(t, f.pub.URL, f.agent.Token, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var list struct {
		Tools []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(decodeRPC(t, out).Result, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != len(tools) {
		t.Errorf("tools/list has %d tools, want %d", len(list.Tools), len(tools))
	}
}

var approvalIDRe = regexp.MustCompile(`approval_id (\S+)\.$`)

func TestMCPCarefulHolds(t *testing.T) {
	f := newMCPToolsFixture(t)
	ctx := context.Background()
	runs := func() int {
		n := 0
		for _, e := range auditEntriesAll(t, f.f, org) {
			if e.Action == "run.started" {
				n++
			}
		}
		return n
	}
	args := `{"app":"galerie","job":"nightly"}`
	c, _ := f.tool(t, "run_job", args)
	text := c.text()
	if !c.IsError || !strings.HasPrefix(text, "approval required: run job nightly on galerie (careful mode: every write waits for the person). Ask the person to approve it at ") {
		t.Fatalf("run_job in careful mode = %+v", c)
	}
	m := approvalIDRe.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no approval id in %q", text)
	}
	id := m[1]
	if !strings.Contains(text, "/approvals/"+id) {
		t.Errorf("the text names no approval URL: %q", text)
	}
	if runs() != 0 {
		t.Fatal("a held run ran")
	}
	// A wrong id is refused and runs nothing.
	if c, _ := f.tool(t, "run_job", `{"app":"galerie","job":"nightly","approval_id":"nope"}`); !c.IsError {
		t.Errorf("run_job with an unknown approval_id = %+v", c)
	}
	if err := allApps(f.f.st, org).DecideHold(ctx, id, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c, _ = f.tool(t, "run_job", `{"app":"galerie","job":"nightly","approval_id":`+jsonString(id)+`}`)
	if c.IsError || len(c.StructuredContent) == 0 {
		t.Fatalf("run_job with its approval = %+v", c)
	}
	if n := runs(); n != 1 {
		t.Fatalf("runs = %d, want 1", n)
	}
	// The ticket is single use.
	if c, _ := f.tool(t, "run_job", `{"app":"galerie","job":"nightly","approval_id":`+jsonString(id)+`}`); !c.IsError {
		t.Errorf("run_job with a spent approval = %+v", c)
	}
	if n := runs(); n != 1 {
		t.Errorf("runs = %d after a spent approval, want 1", n)
	}
	// Bad arguments are the protocol's error, not the tool's.
	for _, bad := range []string{`{"app":"galerie"}`, `{"app":"galerie","job":"nightly","extra":1}`, `{"app":7,"job":"nightly"}`} {
		body := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_job","arguments":` + bad + `}}`
		_, _, out := mcpPost(t, f.pub.URL, f.agent.Token, f.sid, body)
		if a := decodeRPC(t, out); a.Error == nil || a.Error.Code != rpcInvalidParams {
			t.Errorf("run_job %s = %s, want -32602", bad, out)
		}
	}
}

// withoutKeys is v (JSON) as a value, with the named top-level keys gone.
func withoutKeys(t *testing.T, b []byte, keys ...string) any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	for _, k := range keys {
		delete(v, k)
	}
	return v
}

func TestMCPSameAnswerAsHTTP(t *testing.T) {
	f := newMCPToolsFixture(t)
	c, _ := f.tool(t, "get_app", `{"app":"galerie"}`)
	code, _, out := f.f.call(t, f.agent.Token, "GET", "/v1/apps/galerie", "", nil)
	if code != 200 || c.IsError {
		t.Fatalf("get_app = %+v; HTTP = %d %s", c, code, out)
	}
	if got, want := withoutKeys(t, c.StructuredContent), withoutKeys(t, []byte(out)); !reflect.DeepEqual(got, want) {
		t.Errorf("get_app:\n mcp %v\nhttp %v", got, want)
	}
	if strings.TrimSpace(c.text()) != strings.TrimSpace(out) {
		t.Errorf("get_app text differs from the HTTP body")
	}
	// diagnose: the node is asked for logs on each read.
	line := lineAt(time.Now().Add(-time.Minute), "hello") + "\n"
	read := func(do func() []byte) []byte {
		done := make(chan []byte, 1)
		go func() { done <- do() }()
		r := nextLogs(t, f.f.node, f.f.nodeID)
		if err := <-answerAsync(f.f.node, f.f.nodeID, r.ID, strings.NewReader(line)); err != nil {
			t.Fatal(err)
		}
		return <-done
	}
	viaMCP := read(func() []byte {
		c, _ := callMCPTool(t, f.pub.URL, f.agent.Token, f.sid, "diagnose", `{"app":"galerie"}`)
		if c.IsError {
			t.Errorf("diagnose = %+v", c)
		}
		return c.StructuredContent
	})
	viaHTTP := read(func() []byte {
		code, _, out := f.f.call(t, f.agent.Token, "GET", "/v1/apps/galerie/diagnose", "", nil)
		if code != 200 {
			t.Errorf("GET diagnose = %d %s", code, out)
		}
		return []byte(out)
	})
	if got, want := withoutKeys(t, viaMCP, "at"), withoutKeys(t, viaHTTP, "at"); !reflect.DeepEqual(got, want) {
		t.Errorf("diagnose:\n mcp %v\nhttp %v", got, want)
	}
}

func TestMCPOutOfScopeUnknown(t *testing.T) {
	f := newMCPToolsFixture(t)
	ctx := context.Background()
	// An agent of dana's limited to an app that is not galerie.
	gid, _ := newToken()
	if err := allApps(f.f.st, org).PutGrant(ctx, store.AgentGrant{ID: gid, OrgID: org, AccountID: f.decideFixture.dana.Account, ClientID: "client-1",
		Scopes: []string{"read", "deploy"}, Apps: []string{"app-elsewhere"}, ExpiresAt: time.Now().Add(time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	tok, _ := newToken()
	tok = "sga_" + tok
	if _, err := allApps(f.f.st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: f.decideFixture.dana.Account,
		Kind: kindAgent, Name: "agent", Scopes: []string{"read", "deploy"}, GrantID: gid, ExpiresAt: time.Now().Add(time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	sid := mcpOpen(t, f.pub.URL, tok)
	for _, tc := range []struct{ tool, args string }{
		{"get_app", `{"app":%q}`},
		{"run_job", `{"app":%q,"job":"nightly"}`},
		{"deployments", `{"app":%q}`},
	} {
		answer := func(app string) toolCall {
			c, _ := callMCPTool(t, f.pub.URL, tok, sid, tc.tool, strings.Replace(tc.args, "%q", jsonString(app), 1))
			return c
		}
		out, missing := answer("galerie"), answer("nosuchapp")
		if !out.IsError {
			t.Errorf("%s on an app outside the access = %+v", tc.tool, out)
		}
		if strings.ReplaceAll(out.text(), "galerie", "X") != strings.ReplaceAll(missing.text(), "nosuchapp", "X") {
			t.Errorf("%s: outside the access %q, unknown %q", tc.tool, out.text(), missing.text())
		}
	}
	if hs, _ := allApps(f.f.st, org).Holds(ctx, ""); len(hs) != 0 {
		t.Errorf("holds = %d, want none", len(hs))
	}
}

func TestMCPRedacted(t *testing.T) {
	f := newMCPToolsFixture(t)
	line := lineAt(time.Now().Add(-time.Minute), "token "+runExtraSecret) + "\n"
	done := make(chan toolCall, 1)
	go func() {
		c, _ := callMCPTool(t, f.pub.URL, f.agent.Token, f.sid, "logs", `{"app":"galerie","since":"1h"}`)
		done <- c
	}()
	r := nextLogs(t, f.f.node, f.f.nodeID)
	if err := <-answerAsync(f.f.node, f.f.nodeID, r.ID, strings.NewReader(line)); err != nil {
		t.Fatal(err)
	}
	c := <-done
	if c.IsError || !strings.Contains(c.text(), "token "+redact.Marker) || strings.Contains(c.text(), runExtraSecret) {
		t.Errorf("logs = %+v, want the value redacted", c)
	}
	if len(c.StructuredContent) != 0 {
		t.Errorf("a text answer carries structured content: %s", c.StructuredContent)
	}
}

// TestOAuthPathsNeverLogSecrets for MCP: an agent's session, a held write
// carrying a secret value, its approval and run, and a log read with a
// vault value: neither the server log, nor any audit entry, nor any answer
// carries the value, the agent's token or its hash.
func TestMCPPathsNeverLogSecrets(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := newMCPToolsFixture(t)
	ctx := context.Background()
	const typed = "typed-mcp-s3cr3t-value"
	var answers strings.Builder
	keep := func(_ toolCall, raw string) { answers.WriteString(raw) }

	keep(f.tool(t, "whoami", `{}`))
	c, raw := f.tool(t, "set_secret", `{"app":"galerie","name":"TYPED","body":{"value":`+jsonString(typed)+`}}`)
	keep(c, raw)
	m := approvalIDRe.FindStringSubmatch(c.text())
	if !c.IsError || m == nil {
		t.Fatalf("set_secret = %+v, want held", c)
	}
	if err := allApps(f.f.st, org).DecideHold(ctx, m[1], "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c, raw = f.tool(t, "set_secret", `{"app":"galerie","name":"TYPED","body":{"value":`+jsonString(typed)+`},"approval_id":`+jsonString(m[1])+`}`)
	keep(c, raw)
	if c.IsError {
		t.Fatalf("set_secret with its approval = %+v", c)
	}
	keep(f.tool(t, "list_secrets", `{"app":"galerie"}`))
	line := lineAt(time.Now().Add(-time.Minute), "token "+runExtraSecret+" "+typed) + "\n"
	done := make(chan string, 1)
	go func() {
		_, raw := callMCPTool(t, f.pub.URL, f.agent.Token, f.sid, "logs", `{"app":"galerie"}`)
		done <- raw
	}()
	r := nextLogs(t, f.f.node, f.f.nodeID)
	if err := <-answerAsync(f.f.node, f.f.nodeID, r.ID, strings.NewReader(line)); err != nil {
		t.Fatal(err)
	}
	answers.WriteString(<-done)

	var trail strings.Builder
	rows, err := store.Unscoped(f.f.st, "test").QueryContext(ctx, `SELECT org_id||' '||actor||' '||action||' '||target||' '||data FROM audit`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		trail.WriteString(s + "\n")
	}
	rows.Close()
	for _, want := range []string{"approval.held", "approval.used", "secret.set"} {
		if !strings.Contains(trail.String(), want) {
			t.Errorf("the scenario did not reach %s", want)
		}
	}
	for _, s := range []string{typed, runExtraSecret, f.agent.Token} {
		for _, v := range []string{s, hashToken(s)} {
			if strings.Contains(logs.String(), v) {
				t.Errorf("server log carries a secret (%d chars)", len(s))
			}
			if strings.Contains(trail.String(), v) {
				t.Errorf("audit log carries a secret (%d chars)", len(s))
			}
			if strings.Contains(answers.String(), v) {
				t.Errorf("an answer carries a secret (%d chars)", len(s))
			}
		}
	}
}
