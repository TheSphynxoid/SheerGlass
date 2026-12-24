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
	pubUI  *UI          // the public UI, for a test that swaps its actorOf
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
	return newPublicFixtureOver(t, newUIFixture(t))
}

// newPublicFixtureOver is newPublicFixture over f's service and sessions,
// with the OAuth endpoints mounted as sheerglassd mounts them (the issuer
// is https://<public host>; /oauth/authorize is the UI's).
func newPublicFixtureOver(t *testing.T, f *uiFixture) *publicFixture {
	t.Helper()
	p := &publicFixture{uiFixture: f, mode: "tunnel"}
	u := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Version: "test",
		Surface: api.PublicSurface(nil), PublicHost: func() string { return p.host }})
	p.pubUI = u
	mux := http.NewServeMux()
	mux.Handle("/v1/", api.NewServer(f.svc, api.PublicSurface(nil)).Handler())
	oauth := api.RequireClientAddr(api.OAuthHandler(f.svc, func() string { return "https://" + p.host }))
	mux.Handle("/oauth/", oauth)
	mux.Handle("/.well-known/", oauth)
	mux.Handle("/oauth/authorize", u.Handler())
	mux.Handle("/assets/", u.AssetHandler())
	for _, m := range docs.Mounts {
		mux.Handle(m, docs.Handler("test", api.NewServer(f.svc, api.PublicSurface(nil)).SignedIn))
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
		if c.Name != session.PublicCookieName {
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
		if c.Name == session.PublicCookieName {
			cookie = c.Value
		}
	}
	res = p.do(t, http.MethodPost, "/sign-out", p.origin(), "", url.Values{"csrf": {session.CSRFToken(cookie, fixtureOrg)}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out: %d", res.StatusCode)
	}
	var cleared bool
	for _, c := range res.Cookies() {
		if c.Name == session.PublicCookieName {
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
		if c.Name == session.PublicCookieName && !c.Secure {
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
	p := newPublicFixtureOver(t, newFreshFixture(t).uiFixture) // with settings: the settings pages are public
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
	privPaths = append(privPaths, "/v1/platform/orgs", "/v1/platform/accounts", "/v1/zones", "/v1/dns", "/v1/update",
		"/v1/upgrades", "/v1/join-tokens", "/v1/nodes/register", "/platform", "/platform/orgs", "/settings/updates", "/settings/updates/status",
		"/nodes", "/dns", "/checklist")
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
	for _, gone := range []string{`href="/settings/updates`, `href="/nodes`, `href="/dns`, `href="/platform`, `href="/checklist`, `/checklist/`,
		"No node has joined", "join token", "data-update-notice", "Recovery key", "recovery-key"} {
		if strings.Contains(pubHTML, gone) {
			t.Errorf("the public overview carries %q", gone)
		}
	}
	if !strings.Contains(pubHTML, `href="/apps"`) || !strings.Contains(pubHTML, `href="/members"`) || !strings.Contains(pubHTML, `href="/settings"`) {
		t.Error("the public overview lost the tenant navigation")
	}
}

// An invite link made on the public listener is https and names the
// configured hostname, not the proxy's view of the request.
func TestPublicInviteLinkIsHTTPS(t *testing.T) {
	p := newPublicFixture(t)
	p.signInPublic(t)
	var cookie string
	u, _ := url.Parse(p.pub.URL)
	for _, c := range p.client.Jar.Cookies(u) {
		if c.Name == session.PublicCookieName {
			cookie = c.Value
		}
	}
	res := p.do(t, http.MethodPost, "/members/invite", p.origin(), "", url.Values{"role": {"viewer"}, "csrf": {session.CSRFToken(cookie, fixtureOrg)}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "https://"+p.host+"/invite/") || strings.Contains(b, "http://") {
		t.Errorf("invite on the public listener: %d, https link %v, any http:// %v", res.StatusCode, strings.Contains(b, "https://"+p.host+"/invite/"), strings.Contains(b, "http://"))
	}
}

// The public session cookie is a __Host- cookie; the private one keeps its name.
func TestPublicCookieIsHostPrefixed(t *testing.T) {
	p := newPublicFixture(t)
	res := p.signInPublic(t)
	var n int
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, "__Host-") && c.Secure && c.Path == "/" && c.Domain == "" {
			n++
		} else if c.Name == session.CookieName {
			t.Error("the public listener set the private cookie name")
		}
	}
	if n != 1 {
		t.Errorf("__Host- cookies = %d, want 1", n)
	}
	// A cookie under the private name does not sign anyone in on the public listener.
	req, _ := http.NewRequest(http.MethodGet, p.pub.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: "x"})
	r2, err := (&http.Client{Transport: p.pub.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	if r2.StatusCode != http.StatusSeeOther {
		t.Errorf("private-named cookie on public: %d, want redirect to sign-in", r2.StatusCode)
	}
}

// A public Host and Origin that agree are not accepted by the private listener.
func TestPublicOriginIsRefusedOnPrivate(t *testing.T) {
	f := newUIFixture(t)
	f.defaultAccount(t)
	res := f.postForm(t, newClient(t), "/sign-in", "https://sheerglass.example.net", f.signInForm(t), map[string]string{"Host": "sheerglass.example.net"})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("public origin on the private listener: %d, want 403", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, f.hs.URL+"/sign-in", strings.NewReader(f.signInForm(t).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = "sheerglass.example.net"
	req.Header.Set("Origin", "https://sheerglass.example.net")
	r2, err := newClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Errorf("public host and origin on the private listener: %d, want 403", r2.StatusCode)
	}
}

// A public UI that is not behind the entry refuses everything: it never
// serves under the TCP peer.
func TestPublicUIWithoutClientAddrFailsClosed(t *testing.T) {
	f := newUIFixture(t)
	pub := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Surface: api.PublicSurface(nil), PublicHost: func() string { return "h.example.net" }})
	w := httptest.NewRecorder()
	pub.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/sign-in", nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("UI without a client address: %d, want 500", w.Code)
	}
	w = httptest.NewRecorder()
	api.NewServer(f.svc, api.PublicSurface(nil)).Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/info", nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("API without a client address: %d, want 500", w.Code)
	}
}

// An operator of no organisation does not get a session on the public listener.
func TestPublicSignInRefusesAnOperatorOfNoOrganisation(t *testing.T) {
	p := newPublicFixture(t)
	op := p.bareOperator(t, "olga")
	res := p.do(t, http.MethodPost, "/sign-in", p.origin(), "", p.formFor(op))
	if res.StatusCode == http.StatusSeeOther {
		t.Fatalf("sign-in of an operator of no organisation on the public listener: %d", res.StatusCode)
	}
	for _, c := range res.Cookies() {
		if c.Name == session.PublicCookieName && c.Value != "" && c.MaxAge >= 0 {
			t.Error("a session cookie was set for an operator of no organisation")
		}
	}
	// The private listener still lands it on /platform.
	if r := p.uiFixture.postForm(t, newClient(t), "/sign-in", p.uiFixture.origin(), p.formFor(op), nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("private sign-in of the same operator: %d", r.StatusCode)
	}
}

// Failures on the public entry, or on the private listener, never keep the
// account out: the right password and code still sign in on both.
func TestAccountFailuresKeepNobodyOut(t *testing.T) {
	bad := func(p *publicFixture, a *testAccount) url.Values {
		return url.Values{"account": {a.Name}, "password": {"wrong password!!"}, "code": {"000000"}}
	}
	t.Run("public failures", func(t *testing.T) {
		p := newPublicFixture(t)
		dana := p.defaultAccount(t)
		for range 6 {
			p.do(t, http.MethodPost, "/sign-in", p.origin(), "", bad(p, dana))
		}
		if res := p.uiFixture.postForm(t, newClient(t), "/sign-in", p.uiFixture.origin(), p.formFor(dana), nil); res.StatusCode != http.StatusSeeOther {
			t.Errorf("private sign-in after public failures: %d, want 303", res.StatusCode)
		}
		if res := p.do(t, http.MethodPost, "/sign-in", p.origin(), "", p.formFor(dana)); res.StatusCode != http.StatusSeeOther {
			t.Errorf("public sign-in after public failures: %d, want 303", res.StatusCode)
		}
	})
	t.Run("private failures", func(t *testing.T) {
		p := newPublicFixture(t)
		dana := p.defaultAccount(t)
		for range 6 {
			p.uiFixture.postForm(t, newClient(t), "/sign-in", p.uiFixture.origin(), bad(p, dana), nil)
		}
		if res := p.do(t, http.MethodPost, "/sign-in", p.origin(), "", p.formFor(dana)); res.StatusCode != http.StatusSeeOther {
			t.Errorf("public sign-in after private failures: %d, want 303", res.StatusCode)
		}
		if res := p.uiFixture.postForm(t, newClient(t), "/sign-in", p.uiFixture.origin(), p.formFor(dana), nil); res.StatusCode != http.StatusSeeOther {
			t.Errorf("private sign-in after private failures: %d, want 303", res.StatusCode)
		}
	})
}

// withClient is h as PublicEntry.Wrap would call it: with a client address.
func withClient(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(api.WithClientAddr(r.Context(), netip.MustParseAddr("203.0.113.9"))))
	})
}
