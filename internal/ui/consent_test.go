package ui

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// The consent pages: /device (the device flow, the person types the code
// from their terminal) and /oauth/authorize (authorization code + PKCE).
// They are the defence against device-code phishing and redirect abuse.

const (
	consentVerifier = "consent-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
	appRedirect     = "https://app.example.net/cb"
	deviceWarning   = "Only approve a code you started yourself, just now."
)

func pkceChallenge(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// consentFixture is the public listener over a service that stores
// settings, with the default account signed in through the public entry.
type consentFixture struct {
	*publicFixture
	cookie string // the public session cookie
}

func newConsentFixture(t *testing.T) *consentFixture {
	t.Helper()
	f := newUIFixtureWith(t, func(o *api.Options) {
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store))
		o.SettingsStore = ss
	})
	c := &consentFixture{publicFixture: newPublicFixtureOver(t, f)}
	c.cookie = c.signInWith(t, c.client)
	return c
}

// signInWith signs the default account in through the public entry with
// client and returns the session cookie.
func (c *consentFixture) signInWith(t *testing.T, client *http.Client) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, c.pub.URL+"/sign-in", strings.NewReader(c.signInForm(t).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.origin())
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}
	for _, ck := range res.Cookies() {
		if ck.Name == session.PublicCookieName {
			return ck.Value
		}
	}
	t.Fatal("sign-in set no session cookie")
	return ""
}

// clientFrom is a cookie-keeping client of the public entry whose requests
// come from addr (as the ingress says).
func (c *consentFixture) clientFrom(t *testing.T, addr string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Transport: viaProxy{c.pub.Client().Transport, addr},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// postWith posts form to path with client and the session's CSRF token.
func (c *consentFixture) postWith(t *testing.T, client *http.Client, cookie, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	form.Set("csrf", session.CSRFToken(cookie))
	req, _ := http.NewRequest(http.MethodPost, c.pub.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.origin())
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

func (c *consentFixture) post(t *testing.T, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	return c.postWith(t, c.client, c.cookie, path, form)
}

func (c *consentFixture) page(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	res := c.get(t, path)
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

// oauthForm posts an OAuth form (no session, no Origin) and decodes the
// JSON answer.
func (c *consentFixture) oauthForm(t *testing.T, path string, form url.Values) (int, map[string]any) {
	t.Helper()
	res := c.do(t, http.MethodPost, path, "", "", form)
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("%s: %d, %v", path, res.StatusCode, err)
	}
	return res.StatusCode, out
}

// register registers a client named name with the redirect URIs.
func (c *consentFixture) register(t *testing.T, name string, uris ...string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"client_name": name, "redirect_uris": uris})
	req, _ := http.NewRequest(http.MethodPost, c.pub.URL+"/oauth/register", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d %v %v", res.StatusCode, out, err)
	}
	return out["client_id"].(string)
}

// startDevice starts a device authorisation of the CLI's client asking
// scope, and returns the device code and the user code.
func (c *consentFixture) startDevice(t *testing.T, scope string) (string, string) {
	t.Helper()
	code, out := c.oauthForm(t, "/oauth/device_authorization", url.Values{"client_id": {"sheerglass-cli"}, "scope": {scope}})
	if code != http.StatusOK {
		t.Fatalf("device authorization: %d %v", code, out)
	}
	return out["device_code"].(string), out["user_code"].(string)
}

func (c *consentFixture) poll(t *testing.T, device string) (int, map[string]any) {
	t.Helper()
	return c.oauthForm(t, "/oauth/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		"client_id": {"sheerglass-cli"}, "device_code": {device}})
}

func (c *consentFixture) advance(d time.Duration) {
	c.clock.mu.Lock()
	c.clock.t = c.clock.t.Add(d)
	c.clock.mu.Unlock()
}

func (c *consentFixture) issuer() string { return "https://" + c.host }

// decide is the consent form's answer for the device flow.
func decide(userCode, decision, lifetime string, scopes ...string) url.Values {
	return url.Values{"user_code": {userCode}, "step": {"decide"}, "org": {fixtureOrg}, "grant_scope": scopes,
		"lifetime": {lifetime}, "decision": {decision}, "agent_label": {"test agent"}, "agent_mode": {"careful"}}
}

func TestDevicePageNoPrefill(t *testing.T) {
	c := newConsentFixture(t)
	_, user := c.startDevice(t, "read")
	res, body := c.page(t, "/device?user_code="+url.QueryEscape(user))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /device: %d", res.StatusCode)
	}
	if !strings.Contains(body, `name="user_code"`) {
		t.Error("the device page has no code field")
	}
	if strings.Contains(body, user) || strings.Contains(body, strings.ReplaceAll(user, "-", "")) {
		t.Error("the device page pre-filled the code from the URL")
	}
	if !strings.Contains(body, deviceWarning) {
		t.Errorf("the device page does not say %q", deviceWarning)
	}
}

func TestDeviceConsentIssues(t *testing.T) {
	c := newConsentFixture(t)
	device, user := c.startDevice(t, "read deploy")

	res, body := c.post(t, "/device", url.Values{"user_code": {strings.ToLower(user)}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("code lookup: %d %s", res.StatusCode, body)
	}
	for _, want := range []string{"SheerGlass CLI", "named by itself, unverified", "sheerglass-cli", "deploy", deviceWarning} {
		if !strings.Contains(body, want) {
			t.Errorf("the consent page lacks %q", want)
		}
	}
	assertFactsLarge(t, body, "Access goes to the terminal or program that shows this code")
	if strings.Contains(body, device) || strings.Contains(body, c.cookie) {
		t.Error("the consent page carries the device code or the session cookie")
	}
	if code, out := c.poll(t, device); code != http.StatusBadRequest || out["error"] != "authorization_pending" {
		t.Fatalf("poll before consent: %d %v", code, out)
	}

	res, body = c.post(t, "/device", decide(user, "approve", "24h", "read"))
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Approved") {
		t.Fatalf("approve: %d %s", res.StatusCode, body)
	}
	c.advance(6 * time.Second)
	code, out := c.poll(t, device)
	if code != http.StatusOK || out["scope"] != "read" || !strings.HasPrefix(out["access_token"].(string), "sga_") {
		t.Fatalf("poll after consent: %d %v", code, out)
	}
	gs, err := allApps(c.st, fixtureOrg).Grants(context.Background(), c.dana.ID)
	if err != nil || len(gs) != 1 {
		t.Fatalf("grants = %v, %v", gs, err)
	}
	if got := gs[0].ExpiresAt.Sub(gs[0].CreatedAt); got != 24*time.Hour {
		t.Errorf("grant lifetime = %v, want 24h", got)
	}
	if strings.Join(gs[0].Scopes, " ") != "read" {
		t.Errorf("grant scopes = %v, want [read]", gs[0].Scopes)
	}
	// The consent is audited, without the code.
	entries, err := c.log.List(context.Background(), allApps(c.st, fixtureOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, e := range entries {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), strings.ReplaceAll(user, "-", "")) || strings.Contains(string(raw), user) || strings.Contains(string(raw), device) {
			t.Errorf("audit entry %s carries a code", e.Action)
		}
		if e.Action == "oauth.consent.approve" {
			seen = true
			if !strings.Contains(string(raw), "sheerglass-cli") || !strings.Contains(string(raw), "86400") {
				t.Errorf("consent entry = %s, want the client id and the lifetime", raw)
			}
		}
	}
	if !seen {
		t.Error("no oauth.consent.approve entry")
	}

	// Denied: the client hears access_denied.
	device2, user2 := c.startDevice(t, "read")
	if res, body := c.post(t, "/device", decide(user2, "deny", "", "read")); res.StatusCode != http.StatusOK {
		t.Fatalf("deny: %d %s", res.StatusCode, body)
	}
	if code, out := c.poll(t, device2); out["error"] != "access_denied" {
		t.Errorf("poll after deny: %d %v", code, out)
	}
}

func TestDeviceCodeGuessLimit(t *testing.T) {
	c := newConsentFixture(t)
	_, user := c.startDevice(t, "read")
	wrong := "BBBB-BBBB"
	if user == wrong {
		wrong = "CCCC-CCCC"
	}
	for i := range 10 {
		res, body := c.post(t, "/device", url.Values{"user_code": {wrong}})
		if res.StatusCode == http.StatusOK && !strings.Contains(body, "not valid") || res.StatusCode >= 500 {
			t.Fatalf("wrong code %d: %d", i+1, res.StatusCode)
		}
	}
	// Locked: even the right code is refused, in this session...
	res, body := c.post(t, "/device", url.Values{"user_code": {user}})
	if res.StatusCode != http.StatusTooManyRequests && res.StatusCode != http.StatusForbidden || !strings.Contains(body, "15 minutes") {
		t.Fatalf("right code after 10 wrong: %d %s", res.StatusCode, body)
	}
	// ...in another session from the same address...
	same := c.clientFrom(t, "203.0.113.9")
	cookie := c.signInWith(t, same)
	if res, _ := c.postWith(t, same, cookie, "/device", url.Values{"user_code": {user}}); res.StatusCode == http.StatusOK {
		t.Error("another session from the same address was not locked")
	}
	// ...and in this session from another address.
	other := c.clientFrom(t, "198.51.100.7")
	for _, ck := range c.client.Jar.Cookies(mustURL(t, c.pub.URL)) {
		other.Jar.SetCookies(mustURL(t, c.pub.URL), []*http.Cookie{ck})
	}
	if res, _ := c.postWith(t, other, c.cookie, "/device", url.Values{"user_code": {user}}); res.StatusCode == http.StatusOK {
		t.Error("the session was not locked from another address")
	}
	// A third session from a third address is not locked.
	third := c.clientFrom(t, "192.0.2.77")
	tc := c.signInWith(t, third)
	if res, body := c.postWith(t, third, tc, "/device", url.Values{"user_code": {user}}); res.StatusCode != http.StatusOK {
		t.Errorf("an unrelated session and address: %d %s", res.StatusCode, body)
	}

	// 15 minutes on, the lock is over.
	c.advance(16 * time.Minute)
	_, user = c.startDevice(t, "read")
	if res, body := c.post(t, "/device", url.Values{"user_code": {user}}); res.StatusCode != http.StatusOK {
		t.Errorf("after 15 minutes: %d %s", res.StatusCode, body)
	}
	// A right code does not count: 20 right lookups lock nothing.
	for range 20 {
		if res, _ := c.post(t, "/device", url.Values{"user_code": {user}}); res.StatusCode != http.StatusOK {
			t.Fatalf("right code: %d", res.StatusCode)
		}
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// authorizeQuery is an authorization request of client to redirect.
func authorizeQuery(client, redirect string) url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "scope": {"read deploy"},
		"state": {"st-123"}, "code_challenge": {pkceChallenge(consentVerifier)}, "code_challenge_method": {"S256"}}
}

func TestAuthorizeBadRedirectNoRedirect(t *testing.T) {
	c := newConsentFixture(t)
	client := c.register(t, "Claude Code", appRedirect)
	cases := map[string]url.Values{}
	q := authorizeQuery(client, "https://evil.example/cb")
	cases["unregistered redirect"] = q
	q = authorizeQuery(client, appRedirect+"/more")
	cases["redirect with more path"] = q
	q = authorizeQuery("nosuchclient", appRedirect)
	cases["unknown client"] = q
	q = authorizeQuery(client, "")
	cases["no redirect"] = q
	q = authorizeQuery(client, "javascript:alert(1)")
	cases["javascript redirect"] = q
	q = authorizeQuery(client, appRedirect)
	q.Set("code_challenge_method", "plain")
	cases["plain PKCE"] = q
	q = authorizeQuery(client, appRedirect)
	q.Del("code_challenge")
	cases["no PKCE"] = q
	q = authorizeQuery(client, appRedirect)
	q.Set("resource", "https://other.example.net")
	cases["another resource"] = q
	for name, q := range cases {
		res, body := c.page(t, "/oauth/authorize?"+q.Encode())
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d, Location %q, want 400 and no redirect", name, res.StatusCode, res.Header.Get("Location"))
		}
		if !strings.Contains(body, "class=\"banner") {
			t.Errorf("%s: the page shows no error", name)
		}
		// Posting it is refused the same way: no redirect.
		res, _ = c.post(t, "/oauth/authorize", withDecision(q, "approve"))
		if res.Header.Get("Location") != "" || res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s posted: %d, Location %q", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
}

func withDecision(q url.Values, decision string) url.Values {
	f := url.Values{}
	for k, v := range q {
		f[k] = append([]string(nil), v...)
	}
	f.Set("org", fixtureOrg)
	f["grant_scope"] = []string{"read"}
	f.Set("lifetime", "8h")
	f.Set("decision", decision)
	f.Set("agent_label", "test agent")
	f.Set("agent_mode", "careful")
	return f
}

func TestAuthorizeCSPAllowsOnlyThatOrigin(t *testing.T) {
	c := newConsentFixture(t)
	client := c.register(t, "Claude Code", appRedirect)
	q := authorizeQuery(client, appRedirect)
	res, body := c.page(t, "/oauth/authorize?"+q.Encode())
	if res.StatusCode != http.StatusOK {
		t.Fatalf("authorize page: %d %s", res.StatusCode, body)
	}
	want := strings.Replace(csp, "form-action 'self'", "form-action 'self' https://app.example.net", 1)
	if got := res.Header.Get("Content-Security-Policy"); got != want {
		t.Errorf("CSP = %q\nwant %q", got, want)
	}
	for _, s := range []string{"Claude Code", "named by itself, unverified", client, "app.example.net"} {
		if !strings.Contains(body, s) {
			t.Errorf("the authorize page lacks %q", s)
		}
	}
	assertFactsLarge(t, body, "Access goes to app.example.net")
	if strings.Contains(body, c.cookie) {
		t.Error("the authorize page carries the session cookie")
	}
	// Any other page keeps the plain policy.
	if res, _ := c.page(t, "/device"); res.Header.Get("Content-Security-Policy") != csp {
		t.Errorf("/device CSP = %q", res.Header.Get("Content-Security-Policy"))
	}

	// Approve: back to the client with code, state and iss; the code redeems.
	res, body = c.post(t, "/oauth/authorize", withDecision(q, "approve"))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve: %d %s", res.StatusCode, body)
	}
	if got := res.Header.Get("Content-Security-Policy"); got != want {
		t.Errorf("approve CSP = %q", got)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || loc.Scheme+"://"+loc.Host+loc.Path != appRedirect {
		t.Fatalf("approve Location = %q", res.Header.Get("Location"))
	}
	if loc.Query().Get("state") != "st-123" || loc.Query().Get("iss") != c.issuer() || loc.Query().Get("code") == "" {
		t.Fatalf("approve Location query = %v", loc.Query())
	}
	code, out := c.oauthForm(t, "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {client},
		"code": {loc.Query().Get("code")}, "code_verifier": {consentVerifier}, "redirect_uri": {appRedirect}})
	if code != http.StatusOK || out["scope"] != "read" {
		t.Fatalf("redeem: %d %v", code, out)
	}

	// Deny: access_denied, state and iss; no code.
	res, _ = c.post(t, "/oauth/authorize", withDecision(q, "deny"))
	loc, _ = url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc == nil || loc.Query().Get("error") != "access_denied" ||
		loc.Query().Get("state") != "st-123" || loc.Query().Get("iss") != c.issuer() || loc.Query().Has("code") {
		t.Errorf("deny: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// A loopback client: its redirect matches on any port; the page says
	// "this machine" and allows that origin only.
	lo := c.register(t, "Local tool", "http://127.0.0.1/callback")
	q = authorizeQuery(lo, "http://127.0.0.1:53111/callback")
	res, body = c.page(t, "/oauth/authorize?"+q.Encode())
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "this machine") {
		t.Fatalf("loopback authorize page: %d", res.StatusCode)
	}
	want = strings.Replace(csp, "form-action 'self'", "form-action 'self' http://127.0.0.1:53111", 1)
	if got := res.Header.Get("Content-Security-Policy"); got != want {
		t.Errorf("loopback CSP = %q", got)
	}
}

func TestConsentNeverWidens(t *testing.T) {
	c := newConsentFixture(t)
	device, user := c.startDevice(t, "deploy")
	res, body := c.post(t, "/device", decide(user, "approve", "24h", "admin"))
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "admin") {
		t.Errorf("posting admin for a deploy request: %d", res.StatusCode)
	}
	if res, _ := c.post(t, "/device", decide(user, "approve", "24h", "deploy", "secrets")); res.StatusCode != http.StatusBadRequest {
		t.Errorf("posting deploy+secrets for a deploy request: %d", res.StatusCode)
	}
	if _, out := c.poll(t, device); out["error"] != "authorization_pending" {
		t.Errorf("after refused consents the code is %v, want still pending", out)
	}

	client := c.register(t, "Claude Code", appRedirect)
	q := authorizeQuery(client, appRedirect)
	q.Set("scope", "deploy")
	f := withDecision(q, "approve")
	f["grant_scope"] = []string{"admin"}
	if res, _ := c.post(t, "/oauth/authorize", f); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Errorf("authorize posting admin for deploy: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Narrowing is fine.
	if res, body := c.post(t, "/device", decide(user, "approve", "24h", "read")); res.StatusCode != http.StatusOK {
		t.Errorf("narrowing deploy to read: %d %s", res.StatusCode, body)
	}
}

func TestConsentLifetimeCapped(t *testing.T) {
	c := newConsentFixture(t)
	b, _ := json.Marshal(7)
	if _, err := c.svc.SaveSettings(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI),
		api.SettingsRequest{Values: map[string]json.RawMessage{"agents.max_grant_days": b}}, false); err != nil {
		t.Fatal(err)
	}
	_, user := c.startDevice(t, "read")
	for _, bad := range []string{"720h", "169h", "1h", "0", "-8h", "forever"} {
		if res, _ := c.post(t, "/device", decide(user, "approve", bad, "read")); res.StatusCode != http.StatusBadRequest {
			t.Errorf("lifetime %s: %d, want 400", bad, res.StatusCode)
		}
	}
	res, body := c.post(t, "/device", url.Values{"user_code": {user}})
	if res.StatusCode != http.StatusOK || strings.Contains(body, `value="720h"`) {
		t.Errorf("the consent page offers 30 days under a 7-day maximum")
	}
	if res, body := c.post(t, "/device", decide(user, "approve", "168h", "read")); res.StatusCode != http.StatusOK {
		t.Errorf("lifetime 7 days: %d %s", res.StatusCode, body)
	}
}

func TestConsentPagesPublicOnly(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	for _, path := range []string{"/device", "/oauth/authorize?client_id=x"} {
		if res := f.get(t, c, path, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("private GET %s = %d, want 404", path, res.StatusCode)
		}
	}
	for _, path := range []string{"/device", "/oauth/authorize"} {
		if res := f.post(t, path, url.Values{}); res.StatusCode != http.StatusNotFound {
			t.Errorf("private POST %s = %d, want 404", path, res.StatusCode)
		}
	}
	for _, rt := range f.ui.Served() {
		if rt.Pattern == "/device" || rt.Pattern == "/oauth/authorize" {
			t.Errorf("the private UI serves %s %s", rt.Method, rt.Pattern)
		}
	}
	// On the public listener they are served.
	p := newPublicFixture(t)
	if res := p.get(t, "/device"); res.StatusCode == http.StatusNotFound {
		t.Error("public GET /device = 404")
	}
}

// A signed-out visitor is sent to sign in and comes back to the same page
// afterwards; nothing but the consent pages is a return target.
func TestConsentSignInReturns(t *testing.T) {
	c := newConsentFixture(t)
	client := c.register(t, "Claude Code", appRedirect)
	path := "/oauth/authorize?" + authorizeQuery(client, appRedirect).Encode()
	fresh := c.clientFrom(t, "203.0.113.10")
	res, err := fresh.Get(c.pub.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || loc != "/sign-in?next="+url.QueryEscape(path) {
		t.Fatalf("signed out: %d %q", res.StatusCode, loc)
	}
	res, err = fresh.Get(c.pub.URL + loc)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(b), `name="next"`) {
		t.Fatal("the sign-in page does not carry next")
	}
	form := c.signInForm(t)
	form.Set("next", path)
	req, _ := http.NewRequest(http.MethodPost, c.pub.URL+"/sign-in", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.origin())
	res, err = fresh.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != path {
		t.Errorf("after sign-in: %d %q, want %q", res.StatusCode, res.Header.Get("Location"), path)
	}

	for _, next := range []string{"https://evil.example/", "//evil.example/device", "/\\evil.example", "/apps", "/devicex", "/device/../apps", "javascript:alert(1)"} {
		form := c.signInForm(t)
		form.Set("next", next)
		req, _ := http.NewRequest(http.MethodPost, c.pub.URL+"/sign-in", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", c.origin())
		res, err := c.clientFrom(t, "203.0.113.11").Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
			t.Errorf("next %q: %d %q, want /", next, res.StatusCode, res.Header.Get("Location"))
		}
	}
}

// The signed-out sweep of the consent pages, on the public entry: a page
// sends the browser to sign in (a GET with next), htmx gets 401, and
// nothing is audited.
func TestConsentPagesSignedOut(t *testing.T) {
	p := newPublicFixture(t)
	before := p.auditCount(t)
	for _, rt := range routes {
		if !publicOnly[rt.Pattern] {
			continue
		}
		key := routeKey(rt.Route)
		for _, cookie := range []string{"", "bogus-session-cookie"} {
			for _, hx := range []bool{false, true} {
				req, _ := http.NewRequest(rt.Method, p.pub.URL+rt.Pattern, strings.NewReader(url.Values{"csrf": {"x"}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Origin", p.origin())
				if cookie != "" {
					req.Header.Set("Cookie", session.PublicCookieName+"="+cookie)
				}
				if hx {
					req.Header.Set("HX-Request", "true")
				}
				jar, _ := cookiejar.New(nil)
				c := &http.Client{Jar: jar, Transport: viaProxy{p.pub.Client().Transport, "203.0.113.9"},
					CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				res, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				want := "/sign-in"
				if rt.Method == http.MethodGet {
					want += "?next=" + url.QueryEscape(rt.Pattern)
				}
				switch {
				case hx && (res.StatusCode != http.StatusUnauthorized || res.Header.Get("HX-Redirect") != "/sign-in"):
					t.Errorf("%s (htmx, cookie %q): %d %q", key, cookie, res.StatusCode, res.Header.Get("HX-Redirect"))
				case !hx && (res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != want):
					t.Errorf("%s (cookie %q): %d %q, want 303 to %s", key, cookie, res.StatusCode, res.Header.Get("Location"), want)
				}
			}
		}
	}
	if n := p.auditCount(t) - before; n != 0 {
		t.Errorf("signed-out requests wrote %d audit entries", n)
	}
}

// The CSRF sweep of the consent pages' posts, on the public entry: no
// token, a wrong one, or a foreign, null or missing Origin is 403 and
// changes nothing.
func TestConsentCSRF(t *testing.T) {
	c := newConsentFixture(t)
	device, user := c.startDevice(t, "read")
	client := c.register(t, "Claude Code", appRedirect)
	forms := map[string]url.Values{
		"/device":          decide(user, "approve", "8h", "read"),
		"/oauth/authorize": withDecision(authorizeQuery(client, appRedirect), "approve"),
	}
	before := c.auditCount(t)
	for path, form := range forms {
		send := func(origin, token string) *http.Response {
			f := url.Values{}
			for k, v := range form {
				f[k] = v
			}
			if token != "" {
				f.Set("csrf", token)
			}
			res := c.do(t, http.MethodPost, path, origin, "", f)
			res.Body.Close()
			return res
		}
		if res := send(c.origin(), ""); res.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s without a token: %d", path, res.StatusCode)
		}
		if res := send(c.origin(), "wrong"); res.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s with a wrong token: %d", path, res.StatusCode)
		}
		for _, origin := range []string{"null", "", "https://app.example.net", "http://" + c.host} {
			if res := send(origin, session.CSRFToken(c.cookie)); res.StatusCode != http.StatusForbidden || res.Header.Get("Location") != "" {
				t.Errorf("POST %s with Origin %q: %d %q", path, origin, res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
	if n := c.auditCount(t) - before; n != 0 {
		t.Errorf("refused posts wrote %d audit entries", n)
	}
	if _, out := c.poll(t, device); out["error"] != "authorization_pending" {
		t.Errorf("the device code after refused posts: %v", out)
	}
}

// The authorize page shows the apps a request names (resource app:<name>)
// that the person reaches, ticked; the person may untick one, never add
// one, and the code they approve is for the ticked apps alone.
func TestConsentAppsNarrowOnly(t *testing.T) {
	c := newConsentFixture(t)
	ctx := context.Background()
	all := allApps(c.st, fixtureOrg)
	ids := map[string]string{}
	for _, n := range []string{"shop", "blog", "wiki"} {
		a, err := all.EnsureApp(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		ids[n] = a.ID
	}
	client := c.register(t, "Claude Code", appRedirect)
	q := authorizeQuery(client, appRedirect)
	q["resource"] = []string{c.issuer(), "app:shop", "app:blog"}
	res, body := c.page(t, "/oauth/authorize?"+q.Encode())
	if res.StatusCode != http.StatusOK {
		t.Fatalf("authorize page: %d %s", res.StatusCode, body)
	}
	for _, app := range []string{"shop", "blog"} {
		if !strings.Contains(body, `name="grant_app" value="`+app+`" checked`) {
			t.Errorf("the page does not tick %s", app)
		}
	}
	if strings.Contains(body, `value="wiki"`) {
		t.Error("the page offers an app not asked for")
	}
	// Adding wiki is refused, and nothing redirects.
	f := withDecision(q, "approve")
	f["grant_app"] = []string{"shop", "wiki"}
	if res, _ := c.post(t, "/oauth/authorize", f); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Errorf("adding wiki: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Unticking blog: the code is for shop alone, and redeems naming the
	// same resources as the request.
	f["grant_app"] = []string{"shop"}
	res, body = c.post(t, "/oauth/authorize", f)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve shop: %d %s", res.StatusCode, body)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("approve Location = %q", res.Header.Get("Location"))
	}
	code, out := c.oauthForm(t, "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {client},
		"code": {loc.Query().Get("code")}, "code_verifier": {consentVerifier}, "redirect_uri": {appRedirect},
		"resource": {c.issuer(), "app:blog", "app:shop"}})
	if code != http.StatusOK {
		t.Fatalf("redeem: %d %v", code, out)
	}
	gs, err := all.Grants(ctx, "")
	if err != nil || len(gs) != 1 || len(gs[0].Apps) != 1 || gs[0].Apps[0] != ids["shop"] {
		t.Errorf("grants = %+v %v, want one for shop", gs, err)
	}
}

// The consent page offers the label (the agent's ask prefilled), the
// careful mode, and says what no agent may do; the answer's label names
// the access.
func TestConsentPageLabelModeNeverList(t *testing.T) {
	c := newConsentFixture(t)
	code, out := c.oauthForm(t, "/oauth/device_authorization", url.Values{"client_id": {"sheerglass-cli"}, "scope": {"read"},
		"sg_label": {"laptop"}})
	if code != http.StatusOK {
		t.Fatalf("device authorization: %d %v", code, out)
	}
	device, user := out["device_code"].(string), out["user_code"].(string)
	res, body := c.post(t, "/device", url.Values{"user_code": {user}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("code lookup: %d %s", res.StatusCode, body)
	}
	for _, want := range []string{`name="agent_label"`, `value="laptop"`, `name="agent_mode" value="careful" checked`,
		"cannot read secret values or copy files out", "cannot create tokens"} {
		if !strings.Contains(body, want) {
			t.Errorf("the consent page lacks %q", want)
		}
	}
	if strings.Contains(body, `value="auto"`) {
		t.Error("the consent page offers auto in this release")
	}
	f := decide(user, "approve", "24h", "read")
	f.Set("agent_label", "desk")
	if res, body := c.post(t, "/device", f); res.StatusCode != http.StatusOK || !strings.Contains(body, "Approved") {
		t.Fatalf("approve: %d %s", res.StatusCode, body)
	}
	c.advance(6 * time.Second)
	if code, out := c.poll(t, device); code != http.StatusOK || out["sg_mode"] != "careful" {
		t.Fatalf("poll: %d", code)
	}
	gs, err := allApps(c.st, fixtureOrg).Grants(context.Background(), c.dana.ID)
	if err != nil || len(gs) != 1 || gs[0].Label != "desk" {
		t.Errorf("accesses = %+v %v, want one labelled desk", gs, err)
	}
	// A label the person emptied is refused, and nothing is decided.
	_, user2 := c.startDevice(t, "read")
	f = decide(user2, "approve", "24h", "read")
	f.Set("agent_label", " ")
	if res, body := c.post(t, "/device", f); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "1 to 64 characters") {
		t.Errorf("an empty label: %d", res.StatusCode)
	}

	// The authorize page: the ask is carried with the request, prefilled.
	client := c.register(t, "Claude Code", appRedirect)
	q := authorizeQuery(client, appRedirect)
	q.Set("sg_label", "editor")
	res, body = c.page(t, "/oauth/authorize?"+q.Encode())
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="agent_label"`) || !strings.Contains(body, `value="editor"`) ||
		!strings.Contains(body, "cannot read secret values or copy files out") {
		t.Errorf("authorize page: %d, want the label prefilled and the never-list", res.StatusCode)
	}
}
