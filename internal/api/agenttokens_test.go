package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// pasteToken makes a pasted agent token over HTTP with credential tok.
func pasteToken(t *testing.T, f *fixture, tok string, req AgentTokenRequest) (int, string) {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	code, _, body := f.call(t, tok, "POST", "/v1/agent-tokens", string(b), nil)
	return code, body
}

// A pasted agent token is an agent: careful, held on a write, refused a
// reveal, and its access names the label the person gave.
func TestPastedAgentTokenIsAnAgent(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	ctx := context.Background()
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	own := putToken(t, f.st, org, dana.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	code, body := pasteToken(t, f, own, AgentTokenRequest{Label: "ci runner", Scopes: []Scope{ScopeRead, ScopeDeploy, ScopeSecrets},
		Lifetime: "24h"})
	if code != 200 {
		t.Fatalf("POST /v1/agent-tokens = %d %s", code, body)
	}
	var got AgentTokenCreated
	if err := json.Unmarshal([]byte(body), &got); err != nil || !strings.HasPrefix(got.Token, agentTokenPrefix) || got.GrantID == "" {
		t.Fatalf("answer = %s, %v", body, err)
	}
	if d := time.Until(got.ExpiresAt); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("expires in %v, want 24h", d)
	}
	p, err := f.srv.Service().authenticate(ctx, got.Token)
	a := p.as(ctx)
	if err != nil || !a.IsAgent() || a.AgentMode != store.ModeCareful || a.AgentLabel != "ci runner" || a.Name != "dana" {
		t.Fatalf("principal = %+v, %v", a, err)
	}
	g, err := f.st.Grant(ctx, got.GrantID)
	if err != nil || g.ClientID != "sheerglass-token" {
		t.Fatalf("grant = %+v, %v", g, err)
	}
	var refresh int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, got.GrantID).Scan(&refresh); err != nil || refresh != 0 {
		t.Errorf("refresh tokens = %d, %v, want none", refresh, err)
	}
	code, _, body = f.call(t, got.Token, "POST", "/v1/apps/galerie/jobs/nightly/run", "", nil)
	wantHeld(t, "run job", code, body)
	code, _, body = f.call(t, got.Token, "POST", "/v1/apps/galerie/secrets/EXTRA/reveal", "", nil)
	if code != 403 || !strings.Contains(body, CodeAgentRefused) || strings.Contains(body, runExtraSecret) {
		t.Errorf("reveal = %d %s, want refused", code, body)
	}
	code, _, body = f.call(t, got.Token, "GET", "/v1/agent", "", nil)
	if code != 200 || !strings.Contains(body, `"label":"ci runner"`) || !strings.Contains(body, `"client":"Pasted agent token"`) {
		t.Errorf("GET /v1/agent = %d %s", code, body)
	}
	es := auditEntries(t, f, org, "oauth.grant.issue")
	if len(es) != 1 || es[0].Data["kind"] != "token" || es[0].Target != got.GrantID {
		t.Errorf("issue entries = %+v", es)
	}
	if strings.Contains(fmtJSON(es), got.Token) || strings.Contains(fmtJSON(es), hashToken(got.Token)) {
		t.Error("the audit entry carries the token")
	}
	// A second token with the same label replaces the first; another label
	// stays beside it.
	code, body = pasteToken(t, f, own, AgentTokenRequest{Label: "ci runner", Scopes: []Scope{ScopeRead}, Lifetime: "8h"})
	if code != 200 {
		t.Fatalf("second token = %d %s", code, body)
	}
	if _, err := f.srv.Service().authenticate(ctx, got.Token); err == nil {
		t.Error("the replaced token still works")
	}
	if code, body = pasteToken(t, f, own, AgentTokenRequest{Label: "laptop", Scopes: []Scope{ScopeRead}, Lifetime: "8h"}); code != 200 {
		t.Fatalf("other label = %d %s", code, body)
	}
	if gs, _ := allApps(f.st, org).Grants(ctx, dana.ID); len(gs) != 2 {
		t.Errorf("grants = %d, want 2 (two labels)", len(gs))
	}
	if es := auditEntries(t, f, org, "oauth.grant_replaced"); len(es) != 1 {
		t.Errorf("replaced entries = %d, want 1", len(es))
	}
}

// Only a person with their own credential makes one: never an
// integration token, an agent, or an actor with no sign-in.
func TestPastedAgentTokenNeedsPerson(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	req := AgentTokenRequest{Label: "x", Scopes: []Scope{ScopeRead}, Lifetime: "8h"}
	const want = "forbidden: an agent token is made by a person with their own sign-in"
	integ := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"read", "admin"}, time.Time{})
	if code, body := pasteToken(t, f, integ, req); code != 403 || !strings.Contains(body, want) {
		t.Errorf("an integration token: %d %s", code, body)
	}
	agent := putAgent(t, f.st, org, dana.ID, []string{"read", "admin"}, time.Time{})
	if code, body := pasteToken(t, f, agent.Token, req); code != 403 || !strings.Contains(body, CodeAgentRefused) {
		t.Errorf("an agent: %d %s", code, body)
	}
	bare := Actor{Org: org, Name: "dana", Account: dana.ID, Source: audit.SourceCLI, Access: testAccess(org, dana.ID, RoleAdmin)}
	if _, err := svc.ConsentToken(ctx, bare, req); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("an actor with no sign-in: %v", err)
	}
	if gs, _ := allApps(f.st, org).Grants(ctx, ""); len(gs) != 1 {
		t.Errorf("grants = %d, want only the agent's", len(gs))
	}
}

// The lifetime is one the consent page offers, never past the
// organisation's maximum; a scope beyond the person's role is refused.
func TestPastedAgentTokenLifetime(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := svc.SaveSettings(ctx, OwnerActor(org, SourceCLI), settingsRequest(t, map[string]any{"agents.max_grant_days": 7}), false); err != nil {
		t.Fatal(err)
	}
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	own := putToken(t, f.st, org, dana.ID, kindPersonal, "laptop", []string{"read", "admin"}, time.Time{})
	for _, lt := range []string{"720h", "soon", ""} {
		code, body := pasteToken(t, f, own, AgentTokenRequest{Label: "x", Scopes: []Scope{ScopeRead}, Lifetime: lt})
		if code != 400 || !strings.Contains(body, "Access lasts 8 hours, 24 hours, 7 days or this organisation's maximum of 7 days, never more.") {
			t.Errorf("lifetime %q: %d %s", lt, code, body)
		}
	}
	if code, body := pasteToken(t, f, own, AgentTokenRequest{Label: "x", Scopes: []Scope{ScopeRead}, Lifetime: "168h"}); code != 200 {
		t.Errorf("7 days: %d %s", code, body)
	}
	viewer := putMember(t, f.st, org, "vic", RoleViewer, false)
	vt := putToken(t, f.st, org, viewer.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	if code, body := pasteToken(t, f, vt, AgentTokenRequest{Label: "x", Scopes: []Scope{ScopeDeploy}, Lifetime: "8h"}); code != 400 ||
		!strings.Contains(body, "Your access does not allow the deploy scope.") {
		t.Errorf("a scope past the role: %d %s", code, body)
	}
	if code, body := pasteToken(t, f, own, AgentTokenRequest{Label: "", Scopes: []Scope{ScopeRead}, Lifetime: "8h"}); code != 400 ||
		!strings.Contains(body, "A label is 1 to 64 characters") {
		t.Errorf("no label: %d %s", code, body)
	}
	if code, body := pasteToken(t, f, own, AgentTokenRequest{Label: "x", Scopes: []Scope{ScopeRead}, Lifetime: "8h", Mode: "auto"}); code != 400 {
		t.Errorf("auto: %d %s", code, body)
	}
}

// A pasted agent token is bounded by the credential that makes it: its
// scopes, its apps and its lifetime. A narrow or short-lived personal
// token never mints a wider or longer-lived agent.
func TestPastedAgentTokenBoundByCaller(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	ctx := context.Background()
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)

	readOnly := putToken(t, f.st, org, dana.ID, kindPersonal, "ro", []string{"read"}, time.Time{})
	if code, body := pasteToken(t, f, readOnly, AgentTokenRequest{Label: "wide", Scopes: []Scope{ScopeRead, ScopeDeploy}, Lifetime: "8h"}); code != 403 ||
		!strings.Contains(body, "asks for more than your access or this token allows") {
		t.Errorf("a read-only token minting deploy: %d %s", code, body)
	}

	tok, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	galerie := appIDOf(t, f.st, org, "galerie")
	if _, err := allApps(f.st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: dana.ID, Kind: kindPersonal,
		Name: "galerie only", Scopes: []string{"read", "deploy"}, Apps: []string{galerie}}); err != nil {
		t.Fatal(err)
	}
	if code, body := pasteToken(t, f, tok, AgentTokenRequest{Label: "every app", Scopes: []Scope{ScopeRead}, Lifetime: "8h"}); code != 403 {
		t.Errorf("an app-limited token minting every app: %d %s", code, body)
	}
	if code, body := pasteToken(t, f, tok, AgentTokenRequest{Label: "galerie", Scopes: []Scope{ScopeRead}, Apps: []string{"galerie"}, Lifetime: "8h"}); code != 200 {
		t.Errorf("an app-limited token minting its own app: %d %s", code, body)
	}

	short := putToken(t, f.st, org, dana.ID, kindPersonal, "short", []string{"read", "deploy"}, time.Now().Add(time.Hour))
	if code, body := pasteToken(t, f, short, AgentTokenRequest{Label: "long", Scopes: []Scope{ScopeRead}, Lifetime: "168h"}); code != 400 ||
		!strings.Contains(body, "outlive") {
		t.Errorf("a 1h token minting 7 days: %d %s", code, body)
	}
}

// The pasted-token client is no OAuth client: the device, authorize, token
// and revoke endpoints answer it as an unknown client, so no access of it
// ever has a refresh token or comes from a browser consent.
func TestPastedTokenClientNotOAuth(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := f.st.OAuthClient(ctx, pastedTokenClient); err != nil {
		t.Fatalf("the migration's client row: %v", err)
	}
	if _, err := svc.oauthClient(ctx, pastedTokenClient); err != errUnknownClient {
		t.Errorf("oauthClient(%s) = %v, want unknown client", pastedTokenClient, err)
	}
	if _, err := svc.StartDevice(ctx, "192.0.2.1", pastedTokenClient, "read", "", "", ""); err != errUnknownClient {
		t.Errorf("StartDevice(%s) = %v, want unknown client", pastedTokenClient, err)
	}
}
