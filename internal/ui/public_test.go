package ui

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/docs"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// publicFixture is the public listener as sheerglassd assembles it: the
// public API, the docs, the assets and the public UI behind the entry, on a
// TLS test server whose own address (127.0.0.1) is the pinned ingress peer
// and whose host:port is the public hostname.
type publicFixture struct {
	*uiFixture
	pub    *httptest.Server
	host   string // the public hostname the UI expects
	mode   string
	client *http.Client // sends X-Forwarded-For; keeps cookies (Secure ones work: it is HTTPS)
}

type viaProxy struct {
	rt     http.RoundTripper
	client string
}

func (v viaProxy) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", v.client)
	return v.rt.RoundTrip(r)
}

func newPublicFixture(t *testing.T) *publicFixture {
	t.Helper()
	f := newUIFixture(t)
	p := &publicFixture{uiFixture: f, mode: "tunnel"}
	u := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Version: "test",
		Surface: api.PublicSurface(nil), PublicHost: func() string { return p.host }})
	mux := http.NewServeMux()
	mux.Handle("/v1/", api.NewServer(f.svc, api.PublicSurface(nil)).Handler())
	mux.Handle("/assets/", u.AssetHandler())
	for _, m := range docs.Mounts {
		mux.Handle(m, docs.Handler())
	}
	mux.Handle("/", u.Handler())
	entry := api.PublicEntry{
		Peers: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
		Host:  func() string { return p.host },
		Mode:  func() string { return p.mode },
	}
	p.pub = httptest.NewTLSServer(entry.Wrap(mux))
	t.Cleanup(p.pub.Close)
	p.host = strings.TrimPrefix(p.pub.URL, "https://")
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	p.client = &http.Client{Jar: jar, Transport: viaProxy{p.pub.Client().Transport, "203.0.113.9"},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return p
}

func (p *publicFixture) origin() string { return "https://" + p.host }

// do sends a request with the given Origin ("" for none) and Host
// override ("" for the public host).
func (p *publicFixture) do(t *testing.T, method, path, origin, host string, form url.Values) *http.Response {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, p.pub.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if host != "" {
		req.Host = host
	}
	res, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func (p *publicFixture) get(t *testing.T, path string) *http.Response {
	return p.do(t, http.MethodGet, path, "", "", nil)
}

// signInPublic signs the default account in through the public entry and
// returns the response.
func (p *publicFixture) signInPublic(t *testing.T) *http.Response {
	t.Helper()
	return p.do(t, http.MethodPost, "/sign-in", p.origin(), "", p.signInForm(t))
}

func TestPublicOriginChecks(t *testing.T) {
	p := newPublicFixture(t)
	p.defaultAccount(t)
	cases := []struct {
		name         string
		origin, host string
		want         int
	}{
		{"the public origin", p.origin(), "", http.StatusSeeOther},
		{"no origin", "", "", http.StatusForbidden},
		{"null origin", "null", "", http.StatusForbidden},
		{"plain http origin", "http://" + p.host, "", http.StatusForbidden},
		{"another https origin", "https://evil.example", "", http.StatusForbidden},
		{"a rebound host that agrees with its origin", "https://evil.example", "evil.example", http.StatusForbidden},
		{"the private listen address", "http://100.64.0.1:7700", "100.64.0.1:7700", http.StatusForbidden},
	}
	for _, c := range cases {
		res := p.do(t, http.MethodPost, "/sign-in", c.origin, c.host, p.signInForm(t))
		if res.StatusCode != c.want {
			t.Errorf("%s: %d, want %d", c.name, res.StatusCode, c.want)
		}
	}
}

func TestPublicSessionCookieIsSecure(t *testing.T) {
	p := newPublicFixture(t)
	res := p.signInPublic(t)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}
	var found bool
	for _, c := range res.Cookies() {
		if c.Name != session.CookieName {
			continue
		}
		found = true
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
			t.Errorf("public session cookie = %+v, want Secure, HttpOnly, SameSite=Strict, Path=/", c)
		}
	}
	if !found {
		t.Fatal("no session cookie")
	}
	// The private listener's cookie is unchanged: not Secure (plain HTTP on the tailnet).
	f := newUIFixture(t)
	res = f.postForm(t, newClient(t), "/sign-in", f.origin(), f.signInForm(t), nil)
	for _, c := range res.Cookies() {
		if c.Name == session.CookieName && (c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode) {
			t.Errorf("private session cookie = %+v, want HttpOnly, SameSite=Strict, not Secure", c)
		}
	}
}

func TestClearCookieOnPublicIsSecure(t *testing.T) {
	p := newPublicFixture(t)
	res := p.signInPublic(t)
	var cookie string
	for _, c := range res.Cookies() {
		if c.Name == session.CookieName {
			cookie = c.Value
		}
	}
	res = p.do(t, http.MethodPost, "/sign-out", p.origin(), "", url.Values{"csrf": {session.CSRFToken(cookie)}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out: %d", res.StatusCode)
	}
	var cleared bool
	for _, c := range res.Cookies() {
		if c.Name == session.CookieName {
			cleared = true
			if !c.Secure || c.MaxAge >= 0 {
				t.Errorf("cleared cookie = %+v, want Secure and expired", c)
			}
		}
	}
	if !cleared {
		t.Error("sign-out did not clear the cookie")
	}
	// An expired session's clearing is Secure too.
	res = p.do(t, http.MethodGet, "/apps", "", "", nil)
	for _, c := range res.Cookies() {
		if c.Name == session.CookieName && !c.Secure {
			t.Errorf("cookie cleared by a request without a session is not Secure: %+v", c)
		}
	}
}

func TestPublicResponsesCarryHSTS(t *testing.T) {
	p := newPublicFixture(t)
	for _, path := range []string{"/sign-in", "/v1/nonesuch", "/nonesuch", "/v1/status", "/" + strings.TrimPrefix(p.assets.Path("app.css"), "/"), "/llms.txt"} {
		res := p.get(t, path)
		if got := res.Header.Get("Strict-Transport-Security"); got != "max-age=15552000" {
			t.Errorf("GET %s (%d): HSTS = %q", path, res.StatusCode, got)
		}
	}
}

func TestPrivateResponsesCarryNoHSTS(t *testing.T) {
	f := newUIFixture(t)
	for _, path := range []string{"/sign-in", "/v1/nonesuch", "/nonesuch", "/" + strings.TrimPrefix(f.assets.Path("app.css"), "/")} {
		if got := f.get(t, newClient(t), path, nil).Header.Get("Strict-Transport-Security"); got != "" {
			t.Errorf("private GET %s: HSTS = %q", path, got)
		}
	}
}

func TestPublicAndPrivateShareCSPAndReferrerPolicy(t *testing.T) {
	p := newPublicFixture(t)
	for _, h := range []string{"Content-Security-Policy", "Referrer-Policy", "X-Content-Type-Options"} {
		pub := p.get(t, "/sign-in").Header.Get(h)
		priv := p.uiFixture.get(t, newClient(t), "/sign-in", nil).Header.Get(h)
		if pub == "" || pub != priv {
			t.Errorf("%s: public %q, private %q", h, pub, priv)
		}
	}
}

func TestPublicOffAnswers404(t *testing.T) {
	p := newPublicFixture(t)
	p.mode = "off"
	for _, path := range []string{"/", "/sign-in", "/llms.txt", "/docs/agents.md", "/v1/info", "/" + strings.TrimPrefix(p.assets.Path("app.css"), "/")} {
		if res := p.get(t, path); res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s with the public entry off: %d, want 404", path, res.StatusCode)
		}
	}
	p.mode = "tunnel"
	p.host = ""
	if res := p.get(t, "/sign-in"); res.StatusCode != http.StatusNotFound {
		t.Errorf("no hostname: %d, want 404", res.StatusCode)
	}
}

// The assembled public handler (API, UI, docs, assets behind the entry) 404s
// every private route and serves the public ones.
func TestPublicHandlerServesOnlyPublicRoutes(t *testing.T) {
	p := newPublicFixture(t)
	p.signInPublic(t)
	var pubPaths, privPaths []string
	for _, r := range p.ui.Routes() {
		if r.Method == http.MethodGet && !strings.Contains(r.Pattern, "{") {
			if r.Class == api.ClassPublic {
				pubPaths = append(pubPaths, r.Pattern)
			} else {
				privPaths = append(privPaths, r.Pattern)
			}
		}
	}
	privPaths = append(privPaths, "/v1/settings", "/v1/platform/orgs", "/v1/platform/accounts", "/v1/zones", "/v1/dns", "/v1/update",
		"/v1/upgrades", "/v1/join-tokens", "/v1/nodes/register", "/platform", "/platform/orgs", "/settings", "/settings/updates", "/nodes", "/dns", "/checklist")
	for _, path := range privPaths {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if res := p.do(t, method, path, p.origin(), "", url.Values{}); res.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s on the public handler: %d, want 404", method, path, res.StatusCode)
			}
		}
	}
	for _, path := range append(pubPaths, "/llms.txt", "/docs/agents.md", "/v1/info", "/"+strings.TrimPrefix(p.assets.Path("app.css"), "/")) {
		if strings.HasPrefix(path, "/events") || strings.HasSuffix(path, "/events") || strings.Contains(path, "stream") {
			continue // event streams do not end
		}
		if res := p.get(t, path); res.StatusCode == http.StatusNotFound || res.StatusCode >= 500 {
			t.Errorf("GET %s on the public handler: %d", path, res.StatusCode)
		}
	}
}

// The signed-in public overview shows no box-level part and links to no
// operator page; the private overview of the same box does.
func TestPublicOverviewOmitsBoxLevelParts(t *testing.T) {
	p := newPublicFixture(t)
	p.signInPublic(t)
	res := p.get(t, "/")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview: %d", res.StatusCode)
	}
	pubHTML := body(t, res)
	p.uiFixture.signIn(t)
	privHTML := p.uiFixture.pageText(t, p.uiFixture.client, "/")
	for _, want := range []string{`href="/settings"`, `href="/nodes"`, `href="/dns"`, `href="/platform"`, "checklist-slot", "No node has joined"} {
		if !strings.Contains(privHTML, want) {
			t.Errorf("the private overview lacks %q (the test would prove nothing)", want)
		}
	}
	for _, gone := range []string{`href="/settings`, `href="/nodes`, `href="/dns`, `href="/platform`, `href="/checklist`, `/checklist/`,
		"No node has joined", "join token", "data-update-notice", "Recovery key", "recovery-key"} {
		if strings.Contains(pubHTML, gone) {
			t.Errorf("the public overview carries %q", gone)
		}
	}
	if !strings.Contains(pubHTML, `href="/apps"`) || !strings.Contains(pubHTML, `href="/members"`) {
		t.Error("the public overview lost the tenant navigation")
	}
}
