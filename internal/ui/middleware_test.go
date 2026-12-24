package ui

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

const wantCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func body(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sessionCookie is the sg_session cookie res sets, or nil.
func sessionCookie(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == session.CookieName {
			return c
		}
	}
	return nil
}

// signedIn reports whether c's session still opens a page.
func (f *uiFixture) signedIn(t *testing.T, c *http.Client) bool {
	t.Helper()
	res := f.get(t, c, "/", nil)
	return res.StatusCode == http.StatusOK
}

func TestSignInWithAnAccount(t *testing.T) {
	f := newUIFixture(t)
	c := newClient(t)
	page := f.get(t, c, "/sign-in", nil)
	if page.StatusCode != http.StatusOK {
		t.Fatalf("GET /sign-in: %d", page.StatusCode)
	}
	if b := body(t, page); !strings.Contains(b, `name="account"`) || !strings.Contains(b, `name="password"`) ||
		!strings.Contains(b, `name="code"`) || strings.Contains(b, `name="token"`) || !strings.Contains(b, "SheerGlass") {
		t.Errorf("sign-in page lacks the account, password and code fields, or the wordmark, or still has a token field")
	}

	res := f.postForm(t, c, "/sign-in", f.origin(), f.signInForm(t), nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("POST /sign-in: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	ck := sessionCookie(res)
	if ck == nil {
		t.Fatal("no session cookie")
	}
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" || ck.Secure {
		t.Errorf("cookie attributes: HttpOnly=%v SameSite=%v Path=%q Secure=%v", ck.HttpOnly, ck.SameSite, ck.Path, ck.Secure)
	}
	if ck.Value == f.owner {
		t.Error("the cookie is the owner token")
	}
	if !f.signedIn(t, c) {
		t.Error("the session does not open a page")
	}
	es, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{Action: "ui.sign_in"})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Source != audit.SourceUI || es[0].Actor != "dana" {
		t.Errorf("ui.sign_in audit entries = %d (source of the first: %q)", len(es), firstSource(es))
	}
}

func firstSource(es []audit.Entry) string {
	if len(es) == 0 {
		return ""
	}
	return es[0].Source
}

// A wrong password, a wrong code, an unknown account and an account with a
// pending authenticator get the one answer; nothing the visitor typed is
// echoed back but the account name; no session starts.
func TestSignInRefusals(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	pending := f.pendingAccount(t, "pam")
	cases := map[string]url.Values{
		"wrong password": {"account": {"dana"}, "password": {"not-the-password-1"}, "code": {totpAt(dana.Secret, f.clock.next())}},
		"wrong code":     {"account": {"dana"}, "password": {uiPassword}, "code": {"000000"}},
		"unknown":        {"account": {"nobody"}, "password": {uiPassword}, "code": {"123456"}},
		"pending totp":   {"account": {"pam"}, "password": {uiPassword}, "code": {totpAt(pending.Secret, f.clock.next())}},
		"empty":          {},
	}
	for name, form := range cases {
		c := newClient(t)
		res := f.postForm(t, c, "/sign-in", f.origin(), form, nil)
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, res.StatusCode)
		}
		if sessionCookie(res) != nil {
			t.Errorf("%s: a refused sign-in set a session cookie", name)
		}
		b := body(t, res)
		for _, echoed := range []string{form.Get("password"), form.Get("code")} {
			if echoed != "" && strings.Contains(b, echoed) {
				t.Errorf("%s: the response body echoes %q", name, echoed)
			}
		}
		// The cross is the error badge's icon, next to the word.
		if !strings.Contains(b, `class="badge badge-err"`) || !strings.Contains(b, `<path d="M18 6 6 18">`) || !strings.Contains(b, ">Refused<") {
			t.Errorf("%s: the refusal has no filled error badge with a cross and a word", name)
		}
		if f.signedIn(t, c) {
			t.Errorf("%s: signed in", name)
		}
	}
}

// The legacy owner token still works for the API but not for the UI: it is
// no account, and no other token (a node's, an integration's) signs in
// either, however the form is filled.
func TestTokensCannotSignIn(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	join, err := api.CreateJoinToken(ctx, f.st, f.log, fixtureOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := api.NewClient(f.hs.URL, "").Register(ctx, join, api.NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	itok := "integration-token-for-the-sign-in-test"
	sum := sha256.Sum256([]byte(itok))
	if _, err := allApps(f.st, fixtureOrg).PutAPIToken(ctx, store.APIToken{Hash: hex.EncodeToString(sum[:]), OrgID: fixtureOrg,
		Kind: "integration", Name: "ci", Scopes: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	if a, err := f.svc.Authenticate(ctx, f.owner); err != nil || a.Name != api.ActorOwner {
		t.Fatalf("the legacy owner token no longer works for the API: %+v, %v", a, err)
	}
	for name, tok := range map[string]string{"legacy owner": f.owner, "node": reg.NodeToken, "integration": itok} {
		for field, form := range map[string]url.Values{
			"token field":   {"token": {tok}},
			"as a password": {"account": {"owner"}, "password": {tok}, "code": {"123456"}},
			"as a code":     {"account": {"dana"}, "password": {uiPassword}, "code": {tok}},
		} {
			c := newClient(t)
			res := f.postForm(t, c, "/sign-in", f.origin(), form, nil)
			if res.StatusCode != http.StatusUnauthorized || sessionCookie(res) != nil {
				t.Errorf("%s token, %s: status %d, cookie set %v", name, field, res.StatusCode, sessionCookie(res) != nil)
			}
			if strings.Contains(body(t, res), tok) {
				t.Errorf("%s token, %s: the response body echoes the token", name, field)
			}
		}
	}
}

// An account that is a member of no organisation has nothing to show: the
// sign-in is refused with the reason and starts no session.
func TestSignInWithoutAnOrganisation(t *testing.T) {
	f := newUIFixture(t)
	f.defaultAccount(t)
	// A member who left the only organisation it belonged to, and is no
	// operator, belongs to none. (An operator of none lands on /platform:
	// TestOperatorWithNoOrganisationLandsOnPlatform.)
	ctx := context.Background()
	opal := f.account(t, "opal", api.RoleViewer)
	who, err := f.svc.SessionActor(ctx, opal.ID, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.LeaveOrg(ctx, who); err != nil {
		t.Fatal(err)
	}
	c := newClient(t)
	res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(opal), nil)
	if res.StatusCode != http.StatusForbidden || sessionCookie(res) != nil {
		t.Fatalf("status %d, cookie set %v; want 403 and none", res.StatusCode, sessionCookie(res) != nil)
	}
	if !strings.Contains(body(t, res), "not a member of any organisation") {
		t.Error("the refusal does not say why")
	}
}

// The cookie value is in no column of any table; nor is the owner token.
func TestSessionStoredHashed(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	// One more request, so last_seen and anything else a lookup writes is
	// covered too.
	f.now = f.now.Add(2 * time.Minute)
	if !f.signedIn(t, f.client) {
		t.Fatal("not signed in")
	}
	db := storetest.Read(t, f.st)
	tables, err := db.QueryContext(context.Background(), `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		if err := tables.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	tables.Close()
	needles := map[string]string{"session cookie": f.cookie, "owner token": f.owner, "CSRF token": session.CSRFToken(f.cookie)}
	for _, tbl := range names {
		rows, err := db.QueryContext(context.Background(), `SELECT * FROM "`+tbl+`"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				s := fmt.Sprint(v)
				if b, ok := v.([]byte); ok {
					s = string(b)
				}
				for what, n := range needles {
					if strings.Contains(s, n) {
						t.Errorf("the %s is stored in %s.%s", what, tbl, cols[i])
					}
				}
			}
		}
		rows.Close()
	}
}

func TestSignOut(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	res := f.post(t, "/sign-out", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Fatalf("sign-out: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	if ck := sessionCookie(res); ck == nil || ck.MaxAge >= 0 {
		t.Error("sign-out did not clear the cookie")
	}
	if _, err := f.sessions.Lookup(context.Background(), f.cookie); err == nil {
		t.Error("the session survived sign-out")
	}
	if f.signedIn(t, f.client) {
		t.Error("still signed in")
	}
}

func TestSignOutEverywhere(t *testing.T) {
	f := newUIFixture(t)
	other := f.signIn(t)
	otherCookie := f.cookie
	f.signIn(t) // this browser signs out everywhere
	res := f.post(t, "/sign-out-everywhere", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Fatalf("sign-out-everywhere: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	if f.signedIn(t, f.client) || f.signedIn(t, other) {
		t.Error("a session survived sign out everywhere")
	}
	if _, err := f.sessions.Lookup(context.Background(), otherCookie); err == nil {
		t.Error("the other browser's session is still stored")
	}
	es, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{Action: "ui.sign_out_all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Source != audit.SourceUI {
		t.Errorf("ui.sign_out_all entries = %d (source %q)", len(es), firstSource(es))
	}
}

func TestCSRFRequired(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	tok := session.CSRFToken(f.cookie)
	withToken := url.Values{"csrf": {tok}}
	for _, tc := range []struct {
		name   string
		origin string
		form   url.Values
		hdr    map[string]string
	}{
		{"no token", f.origin(), url.Values{}, nil},
		{"wrong token", f.origin(), url.Values{"csrf": {session.CSRFToken("another-cookie")}}, nil},
		{"wrong header token", f.origin(), url.Values{}, map[string]string{"X-CSRF-Token": "nope"}},
		{"foreign Origin", "http://evil.example", withToken, nil},
		{"https Origin", strings.Replace(f.origin(), "http://", "https://", 1), withToken, nil},
		{"null Origin", "null", withToken, nil},
		{"no Origin", "", withToken, nil},
	} {
		res := f.postForm(t, f.client, "/sign-out", tc.origin, tc.form, tc.hdr)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", tc.name, res.StatusCode)
		}
		if sessionCookie(res) != nil {
			t.Errorf("%s: the refused request touched the cookie", tc.name)
		}
		if !f.signedIn(t, f.client) {
			t.Fatalf("%s: the refused request signed the session out", tc.name)
		}
	}
	// Sign-in, which has no session yet, still needs a matching Origin.
	for _, origin := range []string{"", "http://evil.example"} {
		c := newClient(t)
		res := f.postForm(t, c, "/sign-in", origin, f.signInForm(t), nil)
		if res.StatusCode != http.StatusForbidden || sessionCookie(res) != nil {
			t.Errorf("sign-in with Origin %q: status %d", origin, res.StatusCode)
		}
	}
	// htmx sends the token as a header.
	res := f.postForm(t, f.client, "/sign-out", f.origin(), url.Values{}, map[string]string{"X-CSRF-Token": tok, "HX-Request": "true"})
	if res.StatusCode != http.StatusOK || res.Header.Get("HX-Redirect") != "/sign-in" {
		t.Errorf("htmx sign-out with the header token: status %d, HX-Redirect %q", res.StatusCode, res.Header.Get("HX-Redirect"))
	}
	if f.signedIn(t, f.client) {
		t.Error("a valid htmx sign-out did not sign out")
	}
	// A plain form with the field passes too.
	f.signIn(t)
	if res := f.post(t, "/sign-out", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("form sign-out with the field token: status %d", res.StatusCode)
	}
}

func TestPagesNeedASession(t *testing.T) {
	f := newUIFixture(t)
	c := newClient(t)
	res := f.get(t, c, "/", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("GET / without a session: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	res = f.postForm(t, c, "/sign-out", f.origin(), url.Values{}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("POST /sign-out without a session: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Signed in, the sign-in page sends you home.
	f.signIn(t)
	res = f.get(t, f.client, "/sign-in", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Errorf("GET /sign-in signed in: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Unknown paths are 404, not the home page.
	if res := f.get(t, f.client, "/no-such-page", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("GET /no-such-page: %d, want 404", res.StatusCode)
	}
}

func TestHTMXExpiredSessionRedirects(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	f.now = f.now.Add(session.IdleTimeout + time.Second)
	res := f.get(t, f.client, "/", map[string]string{"HX-Request": "true"})
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("HX-Redirect") != "/sign-in" {
		t.Errorf("htmx with an expired session: %d, HX-Redirect %q", res.StatusCode, res.Header.Get("HX-Redirect"))
	}
	// The expired session is gone, and a plain page load redirects.
	res = f.get(t, f.client, "/", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("page with an expired session: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestSecurityHeaders(t *testing.T) {
	f := newUIFixture(t)
	c := newClient(t)
	paths := []string{"/sign-in", f.assets.Path("app.css"), f.assets.Path("vendor/htmx.min.js"), "/", "/assets/nope.css", "/no-such-page"}
	for _, p := range paths {
		res := f.get(t, c, p, nil)
		h := res.Header
		if got := h.Get("Content-Security-Policy"); got != wantCSP {
			t.Errorf("%s: CSP %q", p, got)
		}
		if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options %q", p, got)
		}
		// same-origin, not no-referrer: under no-referrer browsers send
		// Origin: null on form posts, which the Origin check refuses.
		if got := h.Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("%s: Referrer-Policy %q", p, got)
		}
	}
	res := f.postForm(t, c, "/sign-in", f.origin(), url.Values{"account": {"nope"}}, nil)
	if got := res.Header.Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("POST /sign-in: CSP %q", got)
	}
	// A wrong method (the mux's own 405) carries them too.
	res = f.get(t, c, "/sign-out", nil)
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /sign-out: %d, want 405", res.StatusCode)
	}
	if res.Header.Get("Content-Security-Policy") != wantCSP || res.Header.Get("X-Content-Type-Options") != "nosniff" ||
		res.Header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("GET /sign-out (405): security headers missing: %v", res.Header)
	}
}

// With the listen address configured, a request whose Host and Origin
// agree but name another host (DNS rebinding) is refused.
func TestDNSRebindingRefused(t *testing.T) {
	f := newUIFixture(t)
	u, _ := url.Parse(f.hs.URL)
	f.ui = New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Version: "test", Surface: api.PrivateSurface(), Listen: u.Host})
	h := f.ui.Handler()
	post := func(host, path string, form url.Values, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+path, strings.NewReader(form.Encode()))
		req.Host = host
		req.Header.Set("Origin", "http://"+host)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: session.CookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	evil := "evil.example.com:7700"
	if rec := post(evil, "/sign-in", f.signInForm(t), ""); rec.Code != http.StatusForbidden || sessionCookie(rec.Result()) != nil {
		t.Errorf("sign-in via a rebound host: %d", rec.Code)
	}
	f.signIn(t)
	if rec := post(evil, "/sign-out", url.Values{"csrf": {session.CSRFToken(f.cookie)}}, f.cookie); rec.Code != http.StatusForbidden {
		t.Errorf("sign-out via a rebound host: %d", rec.Code)
	}
	if _, err := f.sessions.Lookup(context.Background(), f.cookie); err != nil {
		t.Errorf("the refused request ended the session: %v", err)
	}
	// The configured address itself still works.
	if rec := post(u.Host, "/sign-in", f.signInForm(t), ""); rec.Code != http.StatusSeeOther {
		t.Errorf("sign-in via the listen address: %d", rec.Code)
	}
}

// Signing in again from a browser that has a session ends that session.
func TestSignInReplacesPriorSession(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	prior := f.cookie
	res := f.postForm(t, c, "/sign-in", f.origin(), f.signInForm(t), nil)
	if res.StatusCode != http.StatusSeeOther || sessionCookie(res) == nil {
		t.Fatalf("second sign-in: %d", res.StatusCode)
	}
	if sessionCookie(res).Value == prior {
		t.Error("the second sign-in reused the session id")
	}
	if _, err := f.sessions.Lookup(context.Background(), prior); err == nil {
		t.Error("the prior session survived a new sign-in")
	}
}

// The sign-in page carries no inline script or style (the CSP forbids
// them) and no third-party URL.
func TestSignInPageNoInline(t *testing.T) {
	f := newUIFixture(t)
	b := body(t, f.get(t, newClient(t), "/sign-in", nil))
	for _, bad := range []string{"<script>", "<style", " style=", " onclick=", " onsubmit=", "javascript:", "https://", "http://"} {
		if strings.Contains(b, bad) {
			t.Errorf("the sign-in page contains %q", bad)
		}
	}
	if !strings.Contains(b, `name="htmx-config"`) {
		t.Error("the sign-in page lacks the htmx-config meta")
	}
}

func TestRoutes(t *testing.T) {
	f := newUIFixture(t)
	want := map[Route]bool{
		{http.MethodGet, "/sign-in", api.ClassPublic}: true, {http.MethodPost, "/sign-in", api.ClassPublic}: true,
		{http.MethodPost, "/org/switch", api.ClassPublic}: true, {http.MethodGet, "/members", api.ClassPublic}: true, {http.MethodGet, "/tokens", api.ClassPublic}: true,
		{http.MethodGet, "/account", api.ClassPublic}: true, {http.MethodGet, "/invite", api.ClassPublic}: true, {http.MethodPost, "/invite", api.ClassPublic}: true,
		{http.MethodPost, "/sign-out", api.ClassPublic}: true, {http.MethodPost, "/sign-out-everywhere", api.ClassPublic}: true,
	}
	got := map[Route]bool{}
	for _, r := range f.ui.Routes() {
		got[r] = true
	}
	for r := range want {
		if !got[r] {
			t.Errorf("Routes() lacks %s %s", r.Method, r.Pattern)
		}
	}
}

// The signed-in home is the app shell: the sidebar with Overview current,
// the org in the breadcrumb, the CSRF meta for htmx and the sign-out forms.
func TestHomeIsTheShell(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	b := body(t, f.get(t, c, "/", nil))
	for _, s := range []string{
		`href="/" title="Overview" aria-current="page"`,
		`<span class="crumb">` + fixtureOrg,
		`name="csrf-token" content="` + session.CSRFToken(f.cookie) + `"`,
		`action="/sign-out"`, `action="/sign-out-everywhere"`,
	} {
		if !strings.Contains(b, s) {
			t.Errorf("home lacks %q", s)
		}
	}
}

// Over TLS the browser's Origin is https://host; over plain HTTP http://host.
// Neither scheme is accepted for the other transport.
func TestSameOriginRequestFollowsTheTransport(t *testing.T) {
	u := &UI{listen: "100.64.0.7:7700"}
	mk := func(origin string, tlsOn bool) *http.Request {
		r := httptest.NewRequest("POST", "/x", nil)
		r.Host = "100.64.0.7:7700"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if tlsOn {
			r.TLS = &tls.ConnectionState{}
		}
		return r
	}
	for _, c := range []struct {
		origin string
		tls    bool
		want   bool
	}{
		{"http://100.64.0.7:7700", false, true},
		{"https://100.64.0.7:7700", true, true},
		{"http://100.64.0.7:7700", true, false},
		{"https://100.64.0.7:7700", false, false},
		{"https://evil.example", true, false},
		{"", true, false},
		{"null", true, false},
	} {
		if got := u.sameOriginRequest(mk(c.origin, c.tls)); got != c.want {
			t.Errorf("origin %q tls=%v: %v, want %v", c.origin, c.tls, got, c.want)
		}
	}
}
