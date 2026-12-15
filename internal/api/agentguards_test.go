package api

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Guards for agent access that cut across the handlers: what an agent can
// never reach, that every route an agent may use has a risk rule, and that
// no secret of the OAuth, hold, ticket and pipe paths is written down.

// concretePath fills a route pattern's {placeholders} in.
func concretePath(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	for {
		i := strings.IndexByte(path, '{')
		if i < 0 {
			return method, path
		}
		j := strings.IndexByte(path[i:], '}')
		path = path[:i] + "x" + path[i+j+1:]
	}
}

// An agent token, even one whose person is an operator and which holds
// every scope, is refused on every /v1/platform/ route and every operator
// route, and the refusal is not a hold.
func TestAgentNeverReachesPlatform(t *testing.T) {
	h := newHoldFixture(t, "read", "deploy", "write", "secrets", "admin")
	op := putMember(t, h.st, org, "opal", RoleOwner, true)
	agent := putAgent(t, h.st, org, op.ID, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	n := 0
	checked := map[string]bool{}
	for _, rt := range routeTable {
		_, path, _ := strings.Cut(rt.pattern, " ")
		if rt.access.kind != byOperator && !rt.access.operator() && !strings.HasPrefix(path, "/v1/platform/") {
			continue
		}
		n++
		checked[rt.pattern] = true
		method, p := concretePath(rt.pattern)
		body := ""
		if method != "GET" && method != "DELETE" {
			body = `{"value":"x","reason":"x","operator":true}`
		}
		for _, tok := range []string{agent.Token, h.agent.Token} {
			code, hdr, out := h.call(t, tok, method, p, body, nil)
			if code != http.StatusForbidden && code != http.StatusUnauthorized {
				t.Errorf("%s as an agent = %d %s, want refused", rt.pattern, code, out)
			}
			if strings.Contains(out, "approval_required") {
				t.Errorf("%s as an agent was held, not refused: %s", rt.pattern, out)
			}
			_ = hdr
		}
	}
	for _, p := range []string{"POST /v1/upgrades", "POST /v1/update", "POST /v1/join-tokens"} {
		if !checked[p] {
			t.Errorf("%s is not among the routes checked", p)
		}
	}
	if n < 8 {
		t.Errorf("only %d platform or operator routes checked", n)
	}
	if es, _ := allApps(h.st, org).Holds(context.Background(), ""); len(es) != 0 {
		t.Errorf("%d holds were made by platform routes", len(es))
	}
}

// Every route an agent can use by permission names a method, and that
// method has a risk rule: a new route cannot slip past the choke point.
func TestAgentRoutesAllRuled(t *testing.T) {
	n := 0
	for _, rt := range routeTable {
		if rt.access.kind != byPerm {
			continue
		}
		n++
		m := rt.method
		if m == "" {
			t.Errorf("%s: a perm route that names no method", rt.pattern)
			continue
		}
		if RiskRules[m] == nil {
			t.Errorf("%s: method %s has no risk rule", rt.pattern, m)
		}
	}
	if n == 0 {
		t.Error("no perm routes found")
	}
}

// One scenario through register, device, consent, token, refresh, hold,
// approve, ticket and pipe: no token, code, refresh token, verifier or
// secret value reaches the server log or any audit entry.
func TestOAuthPathsNeverLogSecrets(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ctx := context.Background()
	clk := &testClock{t: time.Now()}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Now = clk.Now
		c.Settings["public.hostname"] = "sg.example.com"
	})
	e := &oauthEnv{f: f, clk: clk, svc: f.srv.Service(), url: serveOAuth(t, f.srv.Service(), "https://sg.example.com")}
	h := &holdFixture{fixture: f}
	h.person = putMember(t, f.st, org, "dana", RoleAdmin, false)
	svc := e.svc
	var secrets []string
	keep := func(s ...string) {
		for _, v := range s {
			if v == "" {
				t.Fatal("a step returned no secret: the scenario did not run it")
			}
			secrets = append(secrets, v)
		}
	}
	const (
		pipeSrc  = "pipe-source-value-Qw8e2Zr5"
		typedVal = "typed-platform-value-Lk4m9Xc"
		redirect = "http://127.0.0.1:4312/cb"
	)
	keep(sessionSecret, pipeSrc, typedVal)
	if err := f.vault.Set(ctx, allApps(f.st, org), "api", "KEY", pipeSrc, "owner"); err != nil {
		t.Fatal(err)
	}
	person := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, h.person.ID, RoleOwner)}

	// Register, then the device flow with the person's consent.
	client := e.register(t, "Claude Code", redirect)
	dc, uc := e.startDevice(t, client, "deploy secrets write")
	keep(dc, uc, strings.ReplaceAll(uc, "-", ""))
	if err := svc.ConsentDevice(WithClientAddr(WithPublic(ctx), netip.MustParseAddr("203.0.113.9")), person, uc, Consent{Org: org, Scopes: []Scope{ScopeDeploy, ScopeSecrets, ScopeWrite},
		Lifetime: 8 * time.Hour, Approve: true}); err != nil {
		t.Fatal(err)
	}
	clk.Add(pollInterval)
	tok := e.pollDevice(t, client, dc)
	if tok.status != http.StatusOK {
		t.Fatalf("device token: %d", tok.status)
	}
	keep(tok.str("access_token"), tok.str("refresh_token"))
	// Refresh (the reuse of the old refresh token comes last: it ends the grant).
	// then a new device grant for the rest.
	r := e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.str("refresh_token")}, "client_id": {client}})
	keep(r.str("access_token"), r.str("refresh_token"))
	// The code flow, refused with a wrong verifier then accepted.
	codeClient := e.register(t, "Other Agent", redirect)
	bad := e.putCode(t, codeClient, redirect, s256(testVerifier), "https://sg.example.com", h.person.ID)
	keep(bad, testVerifier)
	e.redeem(t, codeClient, bad, "wrong-"+testVerifier, redirect, "https://sg.example.com")
	code := e.putCode(t, codeClient, redirect, s256(testVerifier), "https://sg.example.com", h.person.ID)
	keep(code)
	ok := e.redeem(t, codeClient, code, testVerifier, redirect, "https://sg.example.com")
	if ok.status != http.StatusOK {
		t.Fatalf("code token: %d %s", ok.status, ok.raw)
	}
	keep(ok.str("access_token"), ok.str("refresh_token"))
	agent := r.str("access_token")

	// Holds, approval and tickets: a reveal, a pipe and a typed value.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, h.person.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	reqs := []struct{ method, path, body string }{
		{"POST", revealPath, ""},
		{"PUT", "/v1/apps/web/secrets/KEY", `{"from":"api/KEY"}`},
		{"PUT", "/v1/backups/secrets/TARGET_PASSWORD", `{"value":"` + typedVal + `"}`},
	}
	for _, rq := range reqs {
		code, _, out := f.call(t, agent, rq.method, rq.path, rq.body, nil)
		var hb heldBody
		if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
			t.Fatalf("%s %s = %d %s, want a hold", rq.method, rq.path, code, out)
		}
		if err := svc.ApproveHold(ctx, person, "sh", hb.ApprovalID); err != nil {
			t.Fatal(err)
		}
		// The approved re-send must succeed, or the secret-bearing success
		// path is never exercised.
		if code, _, out := f.call(t, agent, rq.method, rq.path, rq.body, map[string]string{"Approval": hb.ApprovalID}); code < 200 || code > 299 {
			t.Fatalf("approved %s %s = %d %s, want 2xx", rq.method, rq.path, code, out)
		}
	}

	e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.str("refresh_token")}, "client_id": {client}})
	var trail strings.Builder
	rows, err := store.Unscoped(f.st, "test").QueryContext(ctx, `SELECT org_id||' '||actor||' '||action||' '||target||' '||data FROM audit`)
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
	for _, want := range []string{"approval.used", "oauth.refresh_reuse"} {
		if !strings.Contains(trail.String(), want) {
			t.Errorf("the scenario did not reach %s:\n%s", want, trail.String())
		}
	}
	for _, s := range secrets {
		for _, v := range []string{s, hashToken(s)} {
			if strings.Contains(logs.String(), v) {
				t.Errorf("server log carries a secret (%d chars)", len(s))
			}
			if strings.Contains(trail.String(), v) {
				t.Errorf("audit log carries a secret (%d chars)", len(s))
			}
		}
	}
	holds, err := allApps(f.st, org).Holds(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, hd := range holds {
		for _, s := range []string{sessionSecret, pipeSrc, typedVal} {
			if strings.Contains(string(hd.MaskedRequest), s) || strings.Contains(hd.Summary, s) {
				t.Errorf("hold %s carries a secret value", hd.ID)
			}
		}
	}
}

// Every route whose method no agent may call (neverForAgents) refuses an
// agent's token at once, at the route gate: 403 with the agents text,
// nothing held (a hold would keep the request's body, and no approval
// could let it through), and a write audited auth.refuse with permission
// "agent". The agent's person is an owner and the token holds every scope,
// so nothing but the agent rule refuses it.
func TestNeverForAgentsRefusedAtTheGate(t *testing.T) {
	h := newHoldFixture(t, "read", "deploy", "write", "secrets", "admin")
	ctx := context.Background()
	owner := putMember(t, h.st, org, "olga", RoleOwner, false)
	agent := putAgent(t, h.st, org, owner.ID, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	checked := map[string]bool{}
	for _, rt := range routeTable {
		if !neverForAgents[rt.method] {
			continue
		}
		checked[rt.method] = true
		method, p := concretePath(rt.pattern)
		body := ""
		if method != http.MethodGet {
			body = `{"code":"123456","name":"x","to":"acme"}`
		}
		before := len(auditEntries(t, h.fixture, org, "auth.refuse"))
		code, _, out := h.call(t, agent.Token, method, p, body, nil)
		want := "agents cannot " + neverForAgentsWhat[rt.method] + "; ask the person to do it"
		if code != http.StatusForbidden || !strings.Contains(out, want) || strings.Contains(out, "approval_required") {
			t.Errorf("%s as an agent = %d %s, want 403 %q", rt.pattern, code, out, want)
		}
		if hs, err := allApps(h.st, org).Holds(ctx, ""); err != nil || len(hs) != 0 {
			t.Errorf("%s as an agent: holds = %+v, %v; want none", rt.pattern, hs, err)
		}
		es := auditEntries(t, h.fixture, org, "auth.refuse")
		if !rt.access.isWrite() {
			if len(es) != before {
				t.Errorf("%s (a read) as an agent: auth.refuse written", rt.pattern)
			}
			continue
		}
		found := false
		for _, e := range es {
			if e.Target == rt.pattern && e.Data["permission"] == "agent" {
				found = true
			}
		}
		if len(es) != before+1 || !found {
			t.Errorf("%s as an agent: auth.refuse entries %+v, want one more with permission agent", rt.pattern, es)
		}
	}
	for _, m := range []string{"CreateToken", "CreateInvite", "RevokeGrant", "PlanMove", "MoveApp", "CreateCIRule", "UpdateCIRule", "DeleteCIRule"} {
		if !checked[m] {
			t.Errorf("no route of %s was checked", m)
		}
	}
}
