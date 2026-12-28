package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

const testIssuer = "https://sheerglass.example.net"

// oauthEnv is a fixture with a settable clock and the OAuth handler served
// as the public entry serves it: each request carries a vouched client
// address (X-Test-Addr, else 203.0.113.9).
type oauthEnv struct {
	f   *fixture
	clk *testClock
	svc *Service
	url string
}

func newOAuthEnv(t *testing.T) *oauthEnv {
	t.Helper()
	clk := &testClock{t: time.Now()}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Now = clk.Now })
	return &oauthEnv{f: f, clk: clk, svc: f.srv.Service(), url: serveOAuth(t, f.srv.Service(), testIssuer)}
}

func serveOAuth(t *testing.T, svc *Service, issuer string) string {
	t.Helper()
	h := OAuthHandler(svc, func() string { return issuer })
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := r.Header.Get("X-Test-Addr")
		if addr == "" {
			addr = "203.0.113.9"
		}
		ctx := WithClientAddr(WithPublic(r.Context()), netip.MustParseAddr(addr))
		h.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(hs.Close)
	return hs.URL
}

type oauthResp struct {
	status int
	hdr    http.Header
	body   map[string]any
	raw    string
}

func (r oauthResp) str(k string) string { s, _ := r.body[k].(string); return s }

func (e *oauthEnv) do(t *testing.T, method, path, ctype, body, addr string) oauthResp {
	t.Helper()
	req, err := http.NewRequest(method, e.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if addr != "" {
		req.Header.Set("X-Test-Addr", addr)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	out := oauthResp{status: res.StatusCode, hdr: res.Header, raw: string(b)}
	_ = json.Unmarshal(b, &out.body)
	return out
}

func (e *oauthEnv) form(t *testing.T, path string, v url.Values) oauthResp {
	t.Helper()
	return e.do(t, http.MethodPost, path, "application/x-www-form-urlencoded", v.Encode(), "")
}

func (e *oauthEnv) postJSON(t *testing.T, path string, v any, addr string) oauthResp {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return e.do(t, http.MethodPost, path, "application/json", string(b), addr)
}

// wantOAuthError checks an RFC 6749 §5.2 error answer.
func wantOAuthError(t *testing.T, what string, r oauthResp, status int, code string) {
	t.Helper()
	if r.status != status || r.str("error") != code {
		t.Errorf("%s: %d %s, want %d %s", what, r.status, r.raw, status, code)
	}
}

func (e *oauthEnv) register(t *testing.T, name string, uris ...string) string {
	t.Helper()
	r := e.postJSON(t, "/oauth/register", map[string]any{"client_name": name, "redirect_uris": uris}, "")
	if r.status != http.StatusCreated || r.str("client_id") == "" {
		t.Fatalf("register %q: %d %s", name, r.status, r.raw)
	}
	return r.str("client_id")
}

func (e *oauthEnv) startDevice(t *testing.T, client, scope string) (device, user string) {
	t.Helper()
	r := e.form(t, "/oauth/device_authorization", url.Values{"client_id": {client}, "scope": {scope}})
	if r.status != http.StatusOK {
		t.Fatalf("device authorization: %d %s", r.status, r.raw)
	}
	return r.str("device_code"), r.str("user_code")
}

func (e *oauthEnv) pollDevice(t *testing.T, client, device string) oauthResp {
	t.Helper()
	return e.form(t, "/oauth/token", url.Values{"grant_type": {grantDeviceCode}, "device_code": {device}, "client_id": {client}})
}

// approveDevice stands in for the consent page (Task 4): the person
// approves the device code in org with scopes and a lifetime.
func (e *oauthEnv) approveDevice(t *testing.T, device, account string, scopes []string, life time.Duration) {
	t.Helper()
	if err := e.f.st.ApproveCode(context.Background(), hashToken(device), org, account, scopes, nil, int64(life/time.Second)); err != nil {
		t.Fatal(err)
	}
}

// deviceTokens runs the device flow for the CLI client through to a token
// answer, approved for account with scopes.
func (e *oauthEnv) deviceTokens(t *testing.T, account string, scopes ...string) oauthResp {
	t.Helper()
	dc, _ := e.startDevice(t, cliClientID, strings.Join(scopes, " "))
	e.approveDevice(t, dc, account, scopes, 24*time.Hour)
	e.clk.Add(pollInterval)
	r := e.pollDevice(t, cliClientID, dc)
	if r.status != http.StatusOK {
		t.Fatalf("device token: %d %s", r.status, r.raw)
	}
	return r
}

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

const testVerifier = "verifier-0123456789-abcdefghijklmnopqrstuvwxyz"

// putCode stands in for the authorize page (Task 4): an approved
// authorisation code for client, bound to redirect, challenge and resource.
func (e *oauthEnv) putCode(t *testing.T, client, redirect, challenge, resource, account string) string {
	t.Helper()
	code, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.f.st.PutCode(context.Background(), store.OAuthCode{Hash: hashToken(code), Kind: "code", ClientID: client,
		OrgID: org, AccountID: account, Scopes: []string{"deploy"}, RedirectURI: redirect, Challenge: challenge,
		Resource: resource, LifetimeS: 86400, State: "approved", ExpiresAt: e.clk.Now().Add(codeTTL)}); err != nil {
		t.Fatal(err)
	}
	return code
}

func (e *oauthEnv) redeem(t *testing.T, client, code, verifier, redirect, resource string) oauthResp {
	t.Helper()
	v := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {redirect}}
	if resource != "" {
		v.Set("resource", resource)
	}
	return e.form(t, "/oauth/token", v)
}

func TestDiscoveryDocuments(t *testing.T) {
	e := newOAuthEnv(t)
	r := e.do(t, http.MethodGet, "/.well-known/oauth-authorization-server", "", "", "")
	if r.status != http.StatusOK || !strings.HasPrefix(r.hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("metadata: %d %s %s", r.status, r.hdr.Get("Content-Type"), r.raw)
	}
	want := map[string]any{
		"issuer":                                         testIssuer,
		"authorization_endpoint":                         testIssuer + "/oauth/authorize",
		"token_endpoint":                                 testIssuer + "/oauth/token",
		"registration_endpoint":                          testIssuer + "/oauth/register",
		"device_authorization_endpoint":                  testIssuer + "/oauth/device_authorization",
		"revocation_endpoint":                            testIssuer + "/oauth/revoke",
		"response_types_supported":                       []any{"code"},
		"grant_types_supported":                          []any{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
		"code_challenge_methods_supported":               []any{"S256"},
		"token_endpoint_auth_methods_supported":          []any{"none"},
		"scopes_supported":                               []any{"read", "deploy", "write", "secrets", "db.read", "admin"},
		"authorization_response_iss_parameter_supported": true,
	}
	if !reflect.DeepEqual(r.body, want) {
		t.Errorf("authorization server metadata:\n got %v\nwant %v", r.body, want)
	}
	r = e.do(t, http.MethodGet, "/.well-known/oauth-protected-resource", "", "", "")
	want = map[string]any{
		"resource":                 testIssuer,
		"authorization_servers":    []any{testIssuer},
		"scopes_supported":         []any{"read", "deploy", "write", "secrets", "db.read", "admin"},
		"bearer_methods_supported": []any{"header"},
	}
	if r.status != http.StatusOK || !reflect.DeepEqual(r.body, want) {
		t.Errorf("protected resource metadata: %d\n got %v\nwant %v", r.status, r.body, want)
	}
	// No public hostname: there is no issuer, so nothing is served.
	u := serveOAuth(t, e.svc, "")
	res, err := http.Get(u + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("metadata with no public hostname = %d, want 404", res.StatusCode)
	}
}

func TestRegistrationValidates(t *testing.T) {
	e := newOAuthEnv(t)
	good := []string{"http://127.0.0.1:4312/cb"}
	for _, tc := range []struct {
		what string
		body map[string]any
	}{
		{"secret given", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "client_secret": "s3cret"}},
		{"jwks given", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "jwks": map[string]any{"keys": []any{}}}},
		{"jwks_uri given", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "jwks_uri": "https://k.example.net/jwks"}},
		{"software statement", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "software_statement": "eyJ.x.y"}},
		{"client_secret_basic", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "token_endpoint_auth_method": "client_secret_basic"}},
		{"empty name", map[string]any{"client_name": "", "redirect_uris": good}},
		{"blank name", map[string]any{"client_name": "   ", "redirect_uris": good}},
		{"no name", map[string]any{"redirect_uris": good}},
		{"65-char name", map[string]any{"client_name": strings.Repeat("a", 65), "redirect_uris": good}},
		{"SheerGlass helper", map[string]any{"client_name": "SheerGlass helper", "redirect_uris": good}},
		{"sheerglass inside", map[string]any{"client_name": "My SHEERGLASS bot", "redirect_uris": good}},
		{"bidi char", map[string]any{"client_name": "Claude‮edoC", "redirect_uris": good}},
		{"control char", map[string]any{"client_name": "Claude\nCode", "redirect_uris": good}},
		{"zero-width char", map[string]any{"client_name": "Claude​Code", "redirect_uris": good}},
		{"http redirect", map[string]any{"client_name": "Claude Code", "redirect_uris": []string{"http://example.net/cb"}}},
		{"fragment redirect", map[string]any{"client_name": "Claude Code", "redirect_uris": []string{"https://example.net/cb#x"}}},
		{"one bad of two", map[string]any{"client_name": "Claude Code", "redirect_uris": []string{"https://example.net/cb", "javascript:x"}}},
		{"code flow without redirect", map[string]any{"client_name": "Claude Code"}},
		{"unknown grant type", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "grant_types": []string{"client_credentials"}}},
		{"token response type", map[string]any{"client_name": "Claude Code", "redirect_uris": good, "response_types": []string{"token"}}},
	} {
		r := e.postJSON(t, "/oauth/register", tc.body, "")
		wantOAuthError(t, tc.what, r, http.StatusBadRequest, "invalid_client_metadata")
		if strings.Contains(r.raw, "s3cret") {
			t.Errorf("%s: the answer echoes the secret: %s", tc.what, r.raw)
		}
	}
	if r := e.do(t, http.MethodPost, "/oauth/register", "application/json", "{not json", ""); r.status != http.StatusBadRequest {
		t.Errorf("malformed JSON = %d", r.status)
	}

	r := e.postJSON(t, "/oauth/register", map[string]any{"client_name": "Claude Code", "redirect_uris": good,
		"token_endpoint_auth_method": "none", "logo_uri": "https://logo.example.net/x.png", "unknown_field": 1}, "")
	if r.status != http.StatusCreated || r.str("client_id") == "" || r.str("token_endpoint_auth_method") != "none" || r.str("client_name") != "Claude Code" {
		t.Fatalf("good registration: %d %s", r.status, r.raw)
	}
	if _, ok := r.body["client_secret"]; ok {
		t.Error("a public client was given a secret")
	}
	c, err := e.f.st.OAuthClient(context.Background(), r.str("client_id"))
	if err != nil || c.Name != "Claude Code" || c.CreatedAddr != "203.0.113.9" || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != good[0] || c.FirstParty {
		t.Errorf("stored client = %+v %v", c, err)
	}
	if es := auditEntries(t, e.f, platformOrg, "oauth.client.register"); len(es) != 1 || es[0].Target != c.ID || es[0].Data["client_name"] != "Claude Code" {
		t.Errorf("register audit = %+v", es)
	}
	// A device-only client needs no redirect URI.
	r = e.postJSON(t, "/oauth/register", map[string]any{"client_name": "Headless agent",
		"grant_types": []string{grantDeviceCode, "refresh_token"}}, "")
	if r.status != http.StatusCreated {
		t.Errorf("device-only registration: %d %s", r.status, r.raw)
	}
}

func TestRegistrationRateLimit(t *testing.T) {
	e := newOAuthEnv(t)
	body := map[string]any{"client_name": "Claude Code", "redirect_uris": []string{"http://127.0.0.1/cb"}}
	for i := 0; i < 10; i++ {
		if r := e.postJSON(t, "/oauth/register", body, "198.51.100.7"); r.status != http.StatusCreated {
			t.Fatalf("registration %d: %d %s", i+1, r.status, r.raw)
		}
	}
	// A refused registration does not count.
	if r := e.postJSON(t, "/oauth/register", map[string]any{"client_name": ""}, "198.51.100.8"); r.status != http.StatusBadRequest {
		t.Fatalf("bad registration: %d", r.status)
	}
	r := e.postJSON(t, "/oauth/register", body, "198.51.100.7")
	if r.status != http.StatusTooManyRequests {
		t.Errorf("11th registration from one address: %d %s, want 429", r.status, r.raw)
	}
	if r := e.postJSON(t, "/oauth/register", body, "198.51.100.8"); r.status != http.StatusCreated {
		t.Errorf("another address: %d %s", r.status, r.raw)
	}
	// An hour later the address may register again.
	e.clk.Add(time.Hour + time.Second)
	if r := e.postJSON(t, "/oauth/register", body, "198.51.100.7"); r.status != http.StatusCreated {
		t.Errorf("an hour later: %d %s", r.status, r.raw)
	}
	// 1000 clients with no grant: registration is refused for everyone.
	ctx := context.Background()
	if err := e.f.st.Tx(ctx, func(tx *store.Store) error {
		for i := 0; ; i++ {
			n, err := tx.CountUngrantedClients(ctx)
			if err != nil || n >= maxUngrantedClients {
				return err
			}
			if err := tx.PutOAuthClient(ctx, store.OAuthClient{ID: "bulk-" + strconv.Itoa(i), Name: "bulk"}); err != nil {
				return err
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if r := e.postJSON(t, "/oauth/register", body, "198.51.100.9"); r.status != http.StatusServiceUnavailable || r.str("error") != "temporarily_unavailable" {
		t.Errorf("registration at the client cap: %d %s", r.status, r.raw)
	}
}

func TestCodeFlowPKCE(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)
	redirect := "http://127.0.0.1:4312/cb"
	client := e.register(t, "Claude Code", redirect)
	ch := s256(testVerifier)

	first := e.putCode(t, client, redirect, ch, testIssuer, dana.ID)
	r := e.redeem(t, client, first, testVerifier, redirect, testIssuer)
	if r.status != http.StatusOK {
		t.Fatalf("redeem: %d %s", r.status, r.raw)
	}
	if !strings.HasPrefix(r.str("access_token"), "sga_") || !strings.HasPrefix(r.str("refresh_token"), "sgr_") ||
		r.str("token_type") != "Bearer" || r.body["expires_in"] != float64(3600) || r.str("scope") != "deploy" {
		t.Errorf("token answer: %s", r.raw)
	}
	if r.hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", r.hdr.Get("Cache-Control"))
	}
	a, err := e.svc.Authenticate(ctx, r.str("access_token"))
	if err != nil || !a.IsAgent() || a.Account != dana.ID || a.ClientID != client || orgSet(a.Access, org) != roleSet(RoleAdmin)&authz.ScopeSet([]string{"deploy"}, false) || a.Operator {
		t.Fatalf("access token = %+v %v", a, err)
	}
	g, err := e.f.st.Grant(ctx, a.GrantID)
	if err != nil || g.ClientID != client || g.OrgID != org || g.AccountID != dana.ID ||
		g.ExpiresAt.Sub(e.clk.Now()) < 23*time.Hour || g.ExpiresAt.Sub(e.clk.Now()) > 25*time.Hour {
		t.Errorf("grant = %+v %v", g, err)
	}
	if es := auditEntries(t, e.f, org, "oauth.grant.issue"); len(es) != 1 || es[0].Actor != "dana" || es[0].Data["grant"] != a.GrantID ||
		es[0].Data["client_id"] != client || es[0].Data["client_name"] != "Claude Code" || es[0].Source != SourceOAuth {
		t.Errorf("grant audit = %+v", es)
	}

	refused := func(what string, r oauthResp) {
		t.Helper()
		wantOAuthError(t, what, r, http.StatusBadRequest, "invalid_grant")
	}
	refused("wrong verifier", e.redeem(t, client, e.putCode(t, client, redirect, ch, testIssuer, dana.ID), testVerifier+"x", redirect, testIssuer))
	refused("no verifier", e.redeem(t, client, e.putCode(t, client, redirect, ch, testIssuer, dana.ID), "", redirect, testIssuer))
	refused("plain challenge", e.redeem(t, client, e.putCode(t, client, redirect, testVerifier, testIssuer, dana.ID), testVerifier, redirect, testIssuer))
	refused("wrong redirect", e.redeem(t, client, e.putCode(t, client, redirect, ch, testIssuer, dana.ID), testVerifier, "http://127.0.0.1:4313/cb", testIssuer))
	refused("resource dropped", e.redeem(t, client, e.putCode(t, client, redirect, ch, testIssuer, dana.ID), testVerifier, redirect, ""))
	other := e.register(t, "Other agent", redirect)
	refused("other client", e.redeem(t, other, e.putCode(t, client, redirect, ch, testIssuer, dana.ID), testVerifier, redirect, testIssuer))
	refused("unknown code", e.redeem(t, client, "nope", testVerifier, redirect, testIssuer))
	wantOAuthError(t, "another resource", e.redeem(t, client, e.putCode(t, client, redirect, ch, testIssuer, dana.ID), testVerifier, redirect, "https://other.example.net"),
		http.StatusBadRequest, "invalid_target")
	wantOAuthError(t, "unknown client", e.redeem(t, "no-such-client", first, testVerifier, redirect, testIssuer), http.StatusUnauthorized, "invalid_client")
	late := e.putCode(t, client, redirect, ch, testIssuer, dana.ID)
	e.clk.Add(codeTTL + time.Second)
	refused("after 60 s", e.redeem(t, client, late, testVerifier, redirect, testIssuer))

	// The first code again: refused, and what it issued is gone.
	refused("second use", e.redeem(t, client, first, testVerifier, redirect, testIssuer))
	if _, err := e.f.st.Grant(ctx, a.GrantID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("grant after code reuse: %v, want ErrNotFound", err)
	}
	if _, err := e.svc.Authenticate(ctx, r.str("access_token")); err == nil {
		t.Error("the access token works after its code was reused")
	}
	if es := auditEntries(t, e.f, org, "oauth.code_reuse"); len(es) != 1 || es[0].Data["grant"] != a.GrantID {
		t.Errorf("code reuse audit = %+v", es)
	}
	// Only GET-free POSTs with a known grant type.
	wantOAuthError(t, "unknown grant type", e.form(t, "/oauth/token", url.Values{"grant_type": {"password"}, "client_id": {client}}),
		http.StatusBadRequest, "unsupported_grant_type")
	if r := e.do(t, http.MethodGet, "/oauth/token", "", "", ""); r.status != http.StatusMethodNotAllowed {
		t.Errorf("GET /oauth/token = %d", r.status)
	}
}

var userCodeRE = regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`)

func TestDeviceFlowPolling(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)

	r := e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "scope": {"deploy secrets"}, "resource": {testIssuer}})
	if r.status != http.StatusOK {
		t.Fatalf("device authorization: %d %s", r.status, r.raw)
	}
	dc, uc := r.str("device_code"), r.str("user_code")
	if len(dc) < 43 || !userCodeRE.MatchString(uc) || r.str("verification_uri") != testIssuer+"/device" ||
		r.body["expires_in"] != float64(600) || r.body["interval"] != float64(5) {
		t.Errorf("device answer: %s", r.raw)
	}
	if _, ok := r.body["verification_uri_complete"]; ok {
		t.Error("verification_uri_complete sent: the consent page never pre-fills")
	}
	if r.hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", r.hdr.Get("Cache-Control"))
	}
	stored, err := e.f.st.CodeByUserCode(ctx, userCodeHash(uc))
	if err != nil || stored.Hash != hashToken(dc) || stored.Kind != "device" || stored.State != "pending" ||
		strings.Join(stored.Scopes, " ") != "deploy secrets" || stored.Resource != testIssuer {
		t.Fatalf("stored device code = %+v %v", stored, err)
	}

	wantOAuthError(t, "pending", e.pollDevice(t, cliClientID, dc), http.StatusBadRequest, "authorization_pending")
	wantOAuthError(t, "too fast", e.pollDevice(t, cliClientID, dc), http.StatusBadRequest, "slow_down")
	e.clk.Add(pollInterval)
	wantOAuthError(t, "pending after the interval", e.pollDevice(t, cliClientID, dc), http.StatusBadRequest, "authorization_pending")
	wantOAuthError(t, "unknown device code", e.pollDevice(t, cliClientID, "nope"), http.StatusBadRequest, "invalid_grant")
	// Sent as an authorisation code it is refused, and not used up: the
	// approved poll below still succeeds.
	wantOAuthError(t, "device code as an authorization code", e.redeem(t, cliClientID, dc, testVerifier, "", ""),
		http.StatusBadRequest, "invalid_grant")
	other := e.register(t, "Other agent", "http://127.0.0.1/cb")
	e.clk.Add(pollInterval)
	wantOAuthError(t, "other client", e.pollDevice(t, other, dc), http.StatusBadRequest, "invalid_grant")

	e.approveDevice(t, dc, dana.ID, []string{"deploy"}, 8*time.Hour)
	e.clk.Add(pollInterval)
	r = e.pollDevice(t, cliClientID, dc)
	if r.status != http.StatusOK || !strings.HasPrefix(r.str("access_token"), "sga_") || r.str("scope") != "deploy" || r.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("approved poll: %d %s", r.status, r.raw)
	}
	a, err := e.svc.Authenticate(ctx, r.str("access_token"))
	if err != nil || a.ClientID != cliClientID || a.ClientName != "SheerGlass CLI" {
		t.Fatalf("device access token = %+v %v", a, err)
	}
	if g, _ := e.f.st.Grant(ctx, a.GrantID); g.ExpiresAt.Sub(e.clk.Now()) > 8*time.Hour+time.Second {
		t.Errorf("grant lifetime %v, want the approved 8h", g.ExpiresAt.Sub(e.clk.Now()))
	}
	// Polled again after its tokens were issued: refused, the grant ended.
	e.clk.Add(pollInterval)
	wantOAuthError(t, "after success", e.pollDevice(t, cliClientID, dc), http.StatusBadRequest, "invalid_grant")
	if _, err := e.f.st.Grant(ctx, a.GrantID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("grant after device code reuse: %v", err)
	}

	denied, _ := e.startDevice(t, cliClientID, "")
	if c, _ := e.f.st.CodeByHash(ctx, hashToken(denied)); strings.Join(c.Scopes, " ") != "read" {
		t.Errorf("no scope asked: %v, want read", c.Scopes)
	}
	if err := e.f.st.SetCodeState(ctx, hashToken(denied), "denied", ""); err != nil {
		t.Fatal(err)
	}
	wantOAuthError(t, "denied", e.pollDevice(t, cliClientID, denied), http.StatusBadRequest, "access_denied")

	expired, _ := e.startDevice(t, cliClientID, "read")
	e.clk.Add(deviceTTL + time.Second)
	wantOAuthError(t, "expired", e.pollDevice(t, cliClientID, expired), http.StatusBadRequest, "expired_token")
	e.approveDevice(t, expired, dana.ID, []string{"read"}, time.Hour)
	wantOAuthError(t, "expired though approved", e.pollDevice(t, cliClientID, expired), http.StatusBadRequest, "expired_token")

	wantOAuthError(t, "unknown client", e.form(t, "/oauth/device_authorization", url.Values{"client_id": {"nope"}}), http.StatusUnauthorized, "invalid_client")
	wantOAuthError(t, "unknown scope", e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "scope": {"root"}}),
		http.StatusBadRequest, "invalid_scope")
	wantOAuthError(t, "another resource", e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "resource": {"https://other.example.net"}}),
		http.StatusBadRequest, "invalid_target")
}

func TestRefreshRotation(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)
	first := e.deviceTokens(t, dana.ID, "deploy")
	refresh := func(client, tok string) oauthResp {
		t.Helper()
		return e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}, "client_id": {client}})
	}
	second := refresh(cliClientID, first.str("refresh_token"))
	if second.status != http.StatusOK || second.str("access_token") == first.str("access_token") ||
		second.str("refresh_token") == first.str("refresh_token") || !strings.HasPrefix(second.str("refresh_token"), "sgr_") ||
		second.str("scope") != "deploy" || second.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("refresh: %d %s", second.status, second.raw)
	}
	a, err := e.svc.Authenticate(ctx, second.str("access_token"))
	if err != nil {
		t.Fatalf("new access token: %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, first.str("access_token")); err != nil {
		t.Errorf("the old access token stops before its expiry: %v", err)
	}
	// Another client cannot use the refresh token, and that changes nothing.
	other := e.register(t, "Other agent", "http://127.0.0.1/cb")
	wantOAuthError(t, "other client", refresh(other, second.str("refresh_token")), http.StatusBadRequest, "invalid_grant")
	wantOAuthError(t, "unknown refresh token", refresh(cliClientID, "sgr_nope"), http.StatusBadRequest, "invalid_grant")
	wantOAuthError(t, "wider scope", e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"refresh_token": {second.str("refresh_token")}, "client_id": {cliClientID}, "scope": {"admin"}}), http.StatusBadRequest, "invalid_scope")
	if _, err := e.f.st.Grant(ctx, a.GrantID); err != nil {
		t.Fatalf("grant after refused refreshes: %v", err)
	}

	// The used refresh token again: the grant ends, with all it issued.
	wantOAuthError(t, "reuse", refresh(cliClientID, first.str("refresh_token")), http.StatusBadRequest, "invalid_grant")
	if _, err := e.f.st.Grant(ctx, a.GrantID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("grant after refresh reuse: %v", err)
	}
	for _, tok := range []string{first.str("access_token"), second.str("access_token")} {
		if _, err := e.svc.Authenticate(ctx, tok); err == nil {
			t.Error("an access token works after refresh reuse")
		}
	}
	wantOAuthError(t, "rotated after reuse", refresh(cliClientID, second.str("refresh_token")), http.StatusBadRequest, "invalid_grant")
	es := auditEntries(t, e.f, org, "oauth.refresh_reuse")
	if len(es) != 1 || es[0].Actor != "dana" || es[0].Data["grant"] != a.GrantID || es[0].Data["client_id"] != cliClientID {
		t.Errorf("refresh reuse audit = %+v", es)
	}

	// An access token never outlives its grant.
	short := putMember(t, e.f.st, org, "sam", RoleViewer, false)
	dc, _ := e.startDevice(t, cliClientID, "read")
	e.approveDevice(t, dc, short.ID, []string{"read"}, 30*time.Minute)
	e.clk.Add(pollInterval)
	r := e.pollDevice(t, cliClientID, dc)
	if r.status != http.StatusOK || r.body["expires_in"].(float64) > 1800 {
		t.Errorf("token on a 30-minute grant: %d %s", r.status, r.raw)
	}
}

func TestRevokeEndpoint(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)
	tok := e.deviceTokens(t, dana.ID, "read")
	a, err := e.svc.Authenticate(ctx, tok.str("access_token"))
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(client, token string) oauthResp {
		t.Helper()
		return e.form(t, "/oauth/revoke", url.Values{"token": {token}, "client_id": {client}})
	}
	// The access token: it stops; the grant stays.
	if r := revoke(cliClientID, tok.str("access_token")); r.status != http.StatusOK {
		t.Fatalf("revoke access: %d %s", r.status, r.raw)
	}
	if _, err := e.svc.Authenticate(ctx, tok.str("access_token")); err == nil {
		t.Error("revoked access token still works")
	}
	if _, err := e.f.st.Grant(ctx, a.GrantID); err != nil {
		t.Errorf("revoking an access token ended the grant: %v", err)
	}
	// Another client's revocation is answered 200 and does nothing.
	other := e.register(t, "Other agent", "http://127.0.0.1/cb")
	if r := revoke(other, tok.str("refresh_token")); r.status != http.StatusOK {
		t.Errorf("revoke by another client: %d", r.status)
	}
	if _, err := e.f.st.Grant(ctx, a.GrantID); err != nil {
		t.Errorf("another client ended the grant: %v", err)
	}
	// The refresh token: the grant ends.
	if r := revoke(cliClientID, tok.str("refresh_token")); r.status != http.StatusOK {
		t.Fatalf("revoke refresh: %d %s", r.status, r.raw)
	}
	if _, err := e.f.st.Grant(ctx, a.GrantID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("grant after refresh revocation: %v", err)
	}
	if es := auditEntries(t, e.f, org, "oauth.revoke"); len(es) != 2 || es[1].Data["grant"] != a.GrantID {
		t.Errorf("revoke audit = %+v", es)
	}
	// Unknown tokens are answered 200 (RFC 7009); a request with no token is malformed.
	if r := revoke(cliClientID, "sga_unknown"); r.status != http.StatusOK {
		t.Errorf("unknown token: %d", r.status)
	}
	if r := revoke(cliClientID, ""); r.status != http.StatusBadRequest || r.str("error") != "invalid_request" {
		t.Errorf("no token: %d %s", r.status, r.raw)
	}
}

// Across every flow, refused and accepted, no code, token, verifier or
// refresh token (nor its hash) reaches the server log or the audit log.
func TestOAuthNeverLogsSecrets(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	e := newOAuthEnv(t)
	ctx := context.Background()
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)
	var secrets []string
	keep := func(s ...string) { secrets = append(secrets, s...) }

	// Device flow: pending, too fast, approved, reused.
	dc, uc := e.startDevice(t, cliClientID, "deploy")
	keep(dc, uc, strings.ReplaceAll(uc, "-", ""))
	e.pollDevice(t, cliClientID, dc)
	e.pollDevice(t, cliClientID, dc)
	e.approveDevice(t, dc, dana.ID, []string{"deploy"}, time.Hour)
	e.clk.Add(pollInterval)
	tok := e.pollDevice(t, cliClientID, dc)
	keep(tok.str("access_token"), tok.str("refresh_token"))
	// Refresh, then reuse of the old refresh token.
	r := e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.str("refresh_token")}, "client_id": {cliClientID}})
	keep(r.str("access_token"), r.str("refresh_token"))
	e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.str("refresh_token")}, "client_id": {cliClientID}})
	e.clk.Add(pollInterval)
	e.pollDevice(t, cliClientID, dc)

	// Code flow: refused, accepted, reused, revoked.
	redirect := "http://127.0.0.1:4312/cb"
	client := e.register(t, "Claude Code", redirect)
	bad := e.putCode(t, client, redirect, s256(testVerifier), testIssuer, dana.ID)
	keep(bad, testVerifier)
	e.redeem(t, client, bad, "wrong-"+testVerifier, redirect, testIssuer)
	code := e.putCode(t, client, redirect, s256(testVerifier), testIssuer, dana.ID)
	keep(code)
	ok := e.redeem(t, client, code, testVerifier, redirect, testIssuer)
	keep(ok.str("access_token"), ok.str("refresh_token"))
	e.form(t, "/oauth/revoke", url.Values{"token": {ok.str("access_token")}, "client_id": {client}})
	e.redeem(t, client, code, testVerifier, redirect, testIssuer)
	e.form(t, "/oauth/revoke", url.Values{"token": {ok.str("refresh_token")}, "client_id": {client}})
	e.form(t, "/oauth/revoke", url.Values{"token": {"sgr_guess"}, "client_id": {client}})
	if err := e.svc.SweepOAuth(ctx); err != nil {
		t.Fatal(err)
	}

	for _, s := range secrets {
		if s == "" {
			t.Fatal("a flow returned no secret: the test did not run it")
		}
	}
	var trail strings.Builder
	rows, err := storetest.Read(t, e.f.st).QueryContext(ctx, `SELECT org_id||' '||actor||' '||action||' '||target||' '||data FROM audit`)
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
	if !strings.Contains(trail.String(), "oauth.refresh_reuse") || !strings.Contains(trail.String(), "oauth.code_reuse") {
		t.Fatalf("the flows were not audited:\n%s", trail.String())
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
}

// Device authorisation writes a row for anyone who knows the CLI's public
// client id: 30 an hour per address, and none while 1000 device codes wait.
func TestDeviceAuthorizationLimits(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	start := func(addr string) oauthResp {
		t.Helper()
		return e.do(t, http.MethodPost, "/oauth/device_authorization", "application/x-www-form-urlencoded",
			url.Values{"client_id": {cliClientID}}.Encode(), addr)
	}
	for i := 0; i < devicesPerHour; i++ {
		if r := start("198.51.100.7"); r.status != http.StatusOK {
			t.Fatalf("device authorization %d: %d %s", i+1, r.status, r.raw)
		}
	}
	// A refused request (unknown client) does not count.
	if r := e.do(t, http.MethodPost, "/oauth/device_authorization", "application/x-www-form-urlencoded",
		url.Values{"client_id": {"nope"}}.Encode(), "198.51.100.8"); r.status != http.StatusUnauthorized {
		t.Fatalf("unknown client: %d", r.status)
	}
	r := start("198.51.100.7")
	wantOAuthError(t, "over the address limit", r, http.StatusTooManyRequests, "temporarily_unavailable")
	if r.hdr.Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	if r := start("198.51.100.8"); r.status != http.StatusOK {
		t.Errorf("another address: %d %s", r.status, r.raw)
	}
	e.clk.Add(time.Hour + time.Second)
	if r := start("198.51.100.7"); r.status != http.StatusOK {
		t.Errorf("an hour later: %d %s", r.status, r.raw)
	}
	// 1000 device codes waiting: refused for everyone.
	if err := e.f.st.Tx(ctx, func(tx *store.Store) error {
		n, err := tx.CountPendingDeviceCodes(ctx, e.clk.Now())
		if err != nil {
			return err
		}
		for i := n; i < maxPendingDeviceCodes; i++ {
			if err := tx.PutCode(ctx, store.OAuthCode{Hash: "bulk-" + strconv.Itoa(i), Kind: "device", UserCodeHash: "u-" + strconv.Itoa(i),
				ClientID: cliClientID, State: "pending", ExpiresAt: e.clk.Now().Add(deviceTTL)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r = start("198.51.100.9")
	wantOAuthError(t, "at the box cap", r, http.StatusBadRequest, "temporarily_unavailable")
	if r.hdr.Get("Retry-After") == "" {
		t.Error("box cap without Retry-After")
	}
	// The refusal at the cap did not use up the address's allowance.
	e.clk.Add(deviceTTL + time.Second)
	for i := 0; i < devicesPerHour; i++ {
		if r := start("198.51.100.9"); r.status != http.StatusOK {
			t.Fatalf("after the codes expired, request %d: %d %s", i+1, r.status, r.raw)
		}
	}
}

// SweepOAuth deletes clients with no grant after a day, expires holds and
// spent tickets, and deletes long-expired codes.
func TestSweepOAuth(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	stale := e.register(t, "Stale agent", "http://127.0.0.1/cb")
	dc, _ := e.startDevice(t, cliClientID, "read")
	if err := allApps(e.f.st, org).PutHold(ctx, store.ApprovalHold{ID: "h1", OrgID: org, GrantID: "g", AccountID: "a", Method: "M", RequestHash: "x",
		State: "pending", CreatedAt: e.clk.Now(), ExpiresAt: e.clk.Now().Add(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// A client whose one grant (an hour) ends, after a refresh; and a
	// two-day grant whose access tokens expire meanwhile.
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)
	ended := e.register(t, "Ended agent", "http://127.0.0.1/cb")
	grantOf := func(client string, life time.Duration) (string, oauthResp) {
		t.Helper()
		dc, _ := e.startDevice(t, client, "read")
		e.approveDevice(t, dc, dana.ID, []string{"read"}, life)
		e.clk.Add(pollInterval)
		r := e.pollDevice(t, client, dc)
		a, err := e.svc.Authenticate(ctx, r.str("access_token"))
		if err != nil {
			t.Fatalf("token: %v %s", err, r.raw)
		}
		r = e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r.str("refresh_token")}, "client_id": {client}})
		if r.status != http.StatusOK {
			t.Fatalf("refresh: %s", r.raw)
		}
		return a.GrantID, r
	}
	endedGrant, _ := grantOf(ended, time.Hour)
	liveGrant, live := grantOf(cliClientID, 48*time.Hour)
	rowsOf := func(g string) int {
		t.Helper()
		var n int
		for _, q := range []string{`SELECT COUNT(*) FROM agent_grants WHERE id=?`, `SELECT COUNT(*) FROM api_tokens WHERE grant_id=?`,
			`SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, `SELECT COUNT(*) FROM oauth_codes WHERE grant_id=?`} {
			var c int
			if err := store.Unscoped(e.f.st, "test").QueryRowContext(ctx, q, g).Scan(&c); err != nil {
				t.Fatal(err)
			}
			n += c
		}
		return n
	}
	if rowsOf(endedGrant) == 0 {
		t.Fatal("the grant has no rows before the sweep")
	}

	e.clk.Add(25 * time.Hour)
	if err := e.svc.SweepOAuth(ctx); err != nil {
		t.Fatal(err)
	}
	if n := rowsOf(endedGrant); n != 0 {
		t.Errorf("rows left of the ended grant: %d", n)
	}
	if _, err := e.f.st.OAuthClient(ctx, ended); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the client whose grant ended: %v, want swept", err)
	}
	if _, err := e.f.st.Grant(ctx, liveGrant); err != nil {
		t.Errorf("the live grant was swept: %v", err)
	}
	var tokens, refresh int
	_ = store.Unscoped(e.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE grant_id=?`, liveGrant).Scan(&tokens)
	_ = store.Unscoped(e.f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, liveGrant).Scan(&refresh)
	if tokens != 0 || refresh != 2 {
		t.Errorf("live grant after the sweep: %d access tokens (want 0: all expired), %d refresh tokens (want 2: kept while it lives)", tokens, refresh)
	}
	if r := e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {live.str("refresh_token")},
		"client_id": {cliClientID}}); r.status != http.StatusOK {
		t.Errorf("refresh after the sweep: %d %s", r.status, r.raw)
	}
	if _, err := e.f.st.OAuthClient(ctx, stale); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("stale client: %v", err)
	}
	if _, err := e.f.st.OAuthClient(ctx, cliClientID); err != nil {
		t.Errorf("the CLI client was swept: %v", err)
	}
	if _, err := e.f.st.CodeByHash(ctx, hashToken(dc)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired device code: %v", err)
	}
	if h, _ := e.f.st.Hold(ctx, "h1"); h.State != "expired" {
		t.Errorf("hold = %s", h.State)
	}
}

// An agent consented for apps acts on those apps alone, whatever the
// person's own access: an admin's grant for x answers y as an app that
// does not exist and is refused at organisation scope. Both flows bind
// the consented apps (by id, the organisation's own x, not the other
// organisation's); an exchange naming other apps than the request is
// refused; a grant whose apps are all gone reaches none.
func TestGrantLimitedToConsentedApps(t *testing.T) {
	r := newScopedReads(t)
	f, svc := r.f, r.svc
	ctx := context.Background()
	xID, yID := appIDOf(t, f.st, org, "x"), appIDOf(t, f.st, org, "y")
	ada := putMember(t, f.st, org, "ada", RoleAdmin, false)
	person := consentActor(t, r, "ada", ada.ID)
	oauthURL := serveOAuth(t, svc, testIssuer)
	post := func(v url.Values) oauthResp {
		t.Helper()
		e := &oauthEnv{f: f, svc: svc, url: oauthURL}
		return e.form(t, "/oauth/token", v)
	}
	// consentCode approves the code flow asking x and y, for apps.
	consentCode := func(apps ...string) string {
		t.Helper()
		req := consentClient(t, r, testIssuer, "app:x", "app:y")
		v, err := svc.PendingAuthorize(ctx, person, req)
		if err != nil || strings.Join(v.AskedApps, ",") != "x,y" {
			t.Fatalf("ada's view = %v %v, want x and y", v.AskedApps, err)
		}
		to, err := svc.ConsentCode(ctx, person, req, Consent{Org: org, Scopes: []Scope{ScopeDeploy}, OnApps: apps,
			Lifetime: 8 * time.Hour, Approve: true})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(to)
		if err != nil || u.Query().Get("code") == "" {
			t.Fatalf("redirect %q %v", to, err)
		}
		return u.Query().Get("code")
	}
	exchange := func(code string, resources ...string) oauthResp {
		t.Helper()
		return post(url.Values{"grant_type": {"authorization_code"}, "client_id": {"mcp-client"}, "code": {code},
			"code_verifier": {testVerifier}, "redirect_uri": {"http://127.0.0.1/cb"}, "resource": resources})
	}
	// Other apps than the request named, or none: refused.
	wantOAuthError(t, "an exchange naming z", exchange(consentCode("x"), testIssuer, "app:x", "app:z"), http.StatusBadRequest, "invalid_grant")
	wantOAuthError(t, "an exchange naming x alone", exchange(consentCode("x"), testIssuer, "app:x"), http.StatusBadRequest, "invalid_grant")
	wantOAuthError(t, "an exchange naming no app", exchange(consentCode("x"), testIssuer), http.StatusBadRequest, "invalid_grant")
	wantOAuthError(t, "an exchange naming another box", exchange(consentCode("x"), "https://other.example.net", "app:x", "app:y"),
		http.StatusBadRequest, "invalid_target")
	// The same apps, in any order: the grant is x's alone.
	tr := exchange(consentCode("x"), "app:y", testIssuer, "app:x")
	if tr.status != http.StatusOK {
		t.Fatalf("exchange = %d %s", tr.status, tr.raw)
	}
	agent := tr.str("access_token")
	routes := func(who, tok string, want map[string]int) {
		t.Helper()
		for path, code := range want {
			if got, _, body := f.call(t, tok, "GET", path, "", nil); got != code {
				t.Errorf("%s: GET %s = %d %s, want %d", who, path, got, body, code)
			}
		}
	}
	routes("ada's agent for x", agent, map[string]int{"/v1/apps/x": 200, "/v1/apps/y": 404, "/v1/apps/nosuch": 404,
		"/v1/apps/y/env": 404, "/v1/info": 200, "/v1/settings": 403})
	if code, _, body := f.call(t, agent, "GET", "/v1/apps/y", "", nil); !strings.Contains(body, `app \"y\" not found`) && !strings.Contains(body, `app "y" not found`) {
		t.Errorf("y answered %d %s, want the unknown app's answer", code, body)
	}
	gs, err := allApps(f.st, org).Grants(ctx, ada.ID)
	if err != nil || len(gs) != 1 || len(gs[0].Apps) != 1 || gs[0].Apps[0] != xID {
		t.Fatalf("ada's grants = %+v %v, want one, for x (%s)", gs, err, xID)
	}
	if views, err := svc.Grants(ctx, person); err != nil || len(views) != 1 || strings.Join(views[0].Apps, ",") != "x" {
		t.Errorf("grants listed %+v %v, want apps [x]", views, err)
	}
	if e, ok := findEntry(f.auditActions(t), "oauth.grant.issue"); !ok || fmt.Sprint(e.Data["apps"]) != "[x]" || fmt.Sprint(e.Data["app_ids"]) != "["+xID+"]" {
		t.Errorf("oauth.grant.issue entry = %+v (%v), want apps [x] and x's id", e.Data, ok)
	}

	// The device flow: asked x and y, consented y.
	e := &oauthEnv{f: f, svc: svc, url: oauthURL}
	dr := e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "scope": {"deploy"}, "resource": {"app:x", "app:y"}})
	if dr.status != http.StatusOK {
		t.Fatalf("device authorization = %d %s", dr.status, dr.raw)
	}
	pub := WithClientAddr(WithPublic(ctx), netip.MustParseAddr("203.0.113.9"))
	v, err := svc.PendingCode(pub, person, dr.str("user_code"))
	if err != nil || strings.Join(v.AskedApps, ",") != "x,y" {
		t.Fatalf("device view = %v %v", v.AskedApps, err)
	}
	if err := svc.ConsentDevice(pub, person, dr.str("user_code"), Consent{Org: org, Scopes: []Scope{ScopeDeploy}, OnApps: []string{"y"},
		Lifetime: 8 * time.Hour, Approve: true}); err != nil {
		t.Fatal(err)
	}
	pr := e.pollDevice(t, cliClientID, dr.str("device_code"))
	if pr.status != http.StatusOK {
		t.Fatalf("device poll = %d %s", pr.status, pr.raw)
	}
	routes("ada's agent for y", pr.str("access_token"), map[string]int{"/v1/apps/y": 200, "/v1/apps/x": 404, "/v1/info": 200})
	if g, err := allApps(f.st, org).Grants(ctx, ada.ID); err != nil || len(g) != 2 {
		t.Fatalf("grants = %+v %v", g, err)
	} else {
		for _, one := range g {
			if one.ClientID == cliClientID && (len(one.Apps) != 1 || one.Apps[0] != yID) {
				t.Errorf("device grant apps = %v, want y (%s)", one.Apps, yID)
			}
		}
	}

	// A grant whose apps are all gone (stored as an empty list) reaches no
	// app, never every app.
	gone := putAgent(t, f.st, org, ada.ID, []string{"read", "deploy"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE agent_grants SET apps='[]' WHERE id=?`, gone.GrantID); err != nil {
		t.Fatal(err)
	}
	routes("an agent whose apps are gone", gone.Token, map[string]int{"/v1/apps/x": 404, "/v1/apps/y": 404, "/v1/info": 403})
	if p, err := svc.authenticate(ctx, gone.Token); err != nil || len(p.access.Limits) != 1 || p.access.Limits[0].Apps == nil {
		t.Errorf("an agent whose apps are gone loads %+v %v, want a limit to no app", p.access.Limits, err)
	}

	// An app gone between the consent and the exchange: the grant's audit
	// entry names it by its id, never by an empty name.
	code := consentCode("y")
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM apps WHERE id=?`, yID); err != nil {
		t.Fatal(err)
	}
	if tr := exchange(code, testIssuer, "app:x", "app:y"); tr.status != http.StatusOK {
		t.Fatalf("exchange after y is gone = %d %s", tr.status, tr.raw)
	}
	var issued map[string]any // the last grant's entry
	for _, e := range f.auditActions(t) {
		if e.Action == "oauth.grant.issue" {
			issued = e.Data
		}
	}
	if fmt.Sprint(issued["apps"]) != "["+yID+"]" || fmt.Sprint(issued["app_ids"]) != "["+yID+"]" {
		t.Errorf("oauth.grant.issue for a gone app = %+v, want y's id for its name", issued)
	}
}
