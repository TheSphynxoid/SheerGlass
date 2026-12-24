package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// themeSet is the theme cookie res sets, under either name, nil if none.
func themeSet(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == "sg_theme" || c.Name == "__Host-sg_theme" {
			return c
		}
	}
	return nil
}

// htmlTag is the page's <html> tag.
func htmlTag(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, "<html")
	if i < 0 {
		t.Fatalf("no <html> in %.200q", page)
	}
	tag, _, _ := strings.Cut(page[i:], ">")
	return tag + ">"
}

// A theme is chosen with a form: a cookie holds it, the page is shown again
// in it, and System leaves the choice to the computer.
func TestThemeCookie(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	pressed := func(page string) string {
		var on []string
		for _, v := range []string{"system", "dark", "light"} {
			switch {
			case strings.Contains(page, `name="theme" value="`+v+`" aria-pressed="true"`):
				on = append(on, v)
			case !strings.Contains(page, `name="theme" value="`+v+`" aria-pressed="false"`):
				t.Errorf("the page offers no theme %s", v)
			}
		}
		return strings.Join(on, " ")
	}

	page := body(t, f.get(t, c, "/apps", nil))
	if got := htmlTag(t, page); got != `<html lang="en">` {
		t.Errorf("before a choice: %s", got)
	}
	if got := pressed(page); got != "system" {
		t.Errorf("before a choice, pressed: %q", got)
	}
	for _, want := range []string{`action="/theme"`, `<legend class="label">Theme</legend>`, `name="back" value="/apps"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	for _, tc := range []struct{ theme, tag string }{
		{"light", `<html lang="en" data-theme="light">`},
		{"dark", `<html lang="en" data-theme="dark">`},
		{"system", `<html lang="en">`},
	} {
		res := f.post(t, "/theme", url.Values{"theme": {tc.theme}, "back": {"/apps"}})
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps" {
			t.Errorf("%s: status %d, Location %q; want 303 to /apps", tc.theme, res.StatusCode, res.Header.Get("Location"))
		}
		ck := themeSet(res)
		if ck == nil {
			t.Fatalf("%s: no cookie set", tc.theme)
		}
		if ck.Name != "sg_theme" || ck.Value != tc.theme || ck.Path != "/" || ck.MaxAge != 365*24*60*60 || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Secure {
			t.Errorf("%s: cookie %s", tc.theme, ck.Raw)
		}
		page := body(t, f.get(t, c, "/apps", nil))
		if got := htmlTag(t, page); got != tc.tag {
			t.Errorf("%s: %s, want %s", tc.theme, got, tc.tag)
		}
		if got := pressed(page); got != tc.theme {
			t.Errorf("%s: pressed %q", tc.theme, got)
		}
	}

	for _, form := range []url.Values{{"theme": {"pink"}, "back": {"/apps"}}, {"theme": {""}}, {}} {
		res := f.post(t, "/theme", form)
		if res.StatusCode != http.StatusBadRequest || themeSet(res) != nil {
			t.Errorf("%v: status %d, cookie %v; want 400 and none", form, res.StatusCode, themeSet(res))
		}
		if b := body(t, res); strings.Contains(b, "pink") {
			t.Errorf("the refusal repeats what was sent: %q", b)
		}
	}
}

// The sign-in page has no session and still follows the browser's choice.
func TestThemeOnSignInPage(t *testing.T) {
	f := newUIFixture(t)
	res := f.get(t, newClient(t), "/sign-in", map[string]string{"Cookie": "sg_theme=light"})
	page := body(t, res)
	if got := htmlTag(t, page); res.StatusCode != http.StatusOK || got != `<html lang="en" data-theme="light">` {
		t.Errorf("status %d, %s", res.StatusCode, got)
	}
}

// A cookie that is not one of the three choices, or is sent twice, is no
// choice at all, and its value reaches no page.
func TestThemeCookieMangled(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	long := strings.Repeat("x", 4096)
	for _, tc := range []struct{ name, cookie, value string }{
		{"markup", "sg_theme=<script>", "<script>"},
		{"long", "sg_theme=" + long, long},
		{"twice", "sg_theme=light; sg_theme=dark", ""},
	} {
		for _, path := range []string{"/apps", "/sign-in"} {
			who := c
			if path == "/sign-in" {
				who = newClient(t)
			}
			res := f.get(t, who, path, map[string]string{"Cookie": tc.cookie})
			page := body(t, res)
			if got := htmlTag(t, page); res.StatusCode != http.StatusOK || got != `<html lang="en">` {
				t.Errorf("%s, %s: status %d, %s", tc.name, path, res.StatusCode, got)
			}
			if tc.value != "" && (strings.Contains(page, tc.value) || strings.Contains(page, "&lt;script&gt;")) {
				t.Errorf("%s, %s: the page carries the cookie's value", tc.name, path)
			}
		}
	}
}

// The form goes back to a page this server has, never anywhere else.
func TestThemeBack(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	for back, want := range map[string]string{
		"/":                           "/",
		"/apps":                       "/apps",
		"/apps/shop?x=1":              "/apps/shop",
		"/apps/shop#env":              "/apps/shop",
		"/settings/updates":           "/settings/updates",
		"":                            "/",
		"apps":                        "/",
		"//evil.example":              "/",
		"///evil.example":             "/",
		"//evil.example/apps":         "/",
		`/\evil.example`:              "/",
		`\\evil.example`:              "/",
		"/%5cevil.example":            "/",
		"https://evil.example":        "/",
		"https://evil.example/apps":   "/",
		"https:/apps":                 "/",
		"javascript:alert(1)":         "/",
		"/%2f/evil.example":           "/",
		"/%2fevil.example":            "/",
		"/%2e%2e//evil.example":       "/",
		"/apps/..//evil.example":      "/",
		"/\t/evil.example":            "/",
		"/apps\r\nX-Injected: 1":      "/",
		"/apps/%0d%0aX-Injected:%201": "/",
		"/%zz":                        "/",
		"/apps/":                      "/",
		"/no-such-page":               "/",
		"/sign-out":                   "/", // no GET
		"/theme":                      "/", // no GET
		"/apps/shop/env/reset":        "/", // no GET
		"/apps/shop/events":           "/", // an event stream
		"/sign-in":                    "/", // not a signed-in page
		"/invite/abc":                 "/", // its path holds a code
		"/v1/apps":                    "/", // the API
		"/device":                     "/", // the public listener's
	} {
		res := f.post(t, "/theme", url.Values{"theme": {"light"}, "back": {back}})
		if got := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || got != want {
			t.Errorf("back %q: status %d, Location %q; want 303 to %q", back, res.StatusCode, got, want)
		}
		if res.Header.Get("X-Injected") != "" {
			t.Errorf("back %q set a header", back)
		}
	}
}

// A page that answers an action has a form that comes back to the page at
// the same path, or to the Overview when there is none: the path of an
// action is not repeated.
func TestThemeBackAfterAction(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	for _, tc := range []struct {
		path string
		form url.Values
		want string
	}{
		{"/tokens", url.Values{"name": {""}, "scope": {"read"}, "expires": {"2592000"}}, "/tokens"},
		{"/notifications/mutes/typed-here/delete", nil, "/"},
	} {
		page := body(t, f.post(t, tc.path, tc.form))
		if !strings.Contains(page, `name="back" value="`+tc.want+`"`) {
			t.Errorf("%s: no theme form that comes back to %s", tc.path, tc.want)
		}
	}
}

// On the public listener the cookie is Secure and __Host-, and the form never goes back
// to a page that listener does not serve.
func TestThemePublic(t *testing.T) {
	p := newPublicFixture(t)
	p.signInPublic(t)
	var cookie string
	u, _ := url.Parse(p.pub.URL)
	for _, ck := range p.client.Jar.Cookies(u) {
		if ck.Name == session.PublicCookieName {
			cookie = ck.Value
		}
	}
	for back, want := range map[string]string{"/apps": "/apps", "/settings/updates": "/", "/platform": "/", "/nodes": "/"} {
		res := p.do(t, http.MethodPost, "/theme", p.origin(), "",
			url.Values{"csrf": {session.CSRFToken(cookie, fixtureOrg)}, "theme": {"light"}, "back": {back}})
		if got := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || got != want {
			t.Errorf("back %s: status %d, Location %q; want 303 to %s", back, res.StatusCode, got, want)
		}
		if ck := themeSet(res); ck == nil || ck.Name != "__Host-sg_theme" || !ck.Secure || ck.Path != "/" || ck.Domain != "" {
			t.Errorf("back %s: cookie %v, want __Host-sg_theme, Secure, on / and no domain", back, ck)
		}
	}
}

// Each listener reads its own cookie. A sibling host can set sg_theme for
// the whole domain, so the public one takes no notice of it, not even beside
// its own.
func TestThemeCookieNames(t *testing.T) {
	f := newUIFixture(t)
	p := newPublicFixtureOver(t, f)
	const none, light = `<html lang="en">`, `<html lang="en" data-theme="light">`
	for _, tc := range []struct{ cookie, private, public string }{
		{"sg_theme=light", light, none},
		{"__Host-sg_theme=light", none, light},
		{"sg_theme=dark; __Host-sg_theme=light", `<html lang="en" data-theme="dark">`, light},
	} {
		if got := htmlTag(t, body(t, f.get(t, newClient(t), "/sign-in", map[string]string{"Cookie": tc.cookie}))); got != tc.private {
			t.Errorf("%s, private: %s, want %s", tc.cookie, got, tc.private)
		}
		req, err := http.NewRequest(http.MethodGet, p.pub.URL+"/sign-in", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Cookie", tc.cookie)
		if got := htmlTag(t, fetch(t, p.client, req).body); got != tc.public {
			t.Errorf("%s, public: %s, want %s", tc.cookie, got, tc.public)
		}
	}
}

// app.js changes the theme without loading the page again, which would lose
// what it shows once. It tells a kept choice from a lost session by the
// status, which needs the answers htmx gets.
func TestThemeInPlace(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	form := url.Values{"csrf": {f.csrf()}, "theme": {"light"}, "back": {"/tokens"}}
	hx := map[string]string{"HX-Request": "true"}
	if res := f.postForm(t, f.client, "/theme", f.origin(), form, hx); res.StatusCode != http.StatusOK || themeSet(res) == nil {
		t.Errorf("signed in: status %d, cookie %v; want 200 and a cookie", res.StatusCode, themeSet(res))
	}
	if res := f.postForm(t, newClient(t), "/theme", f.origin(), form, hx); res.StatusCode != http.StatusUnauthorized || themeSet(res) != nil {
		t.Errorf("signed out: status %d, cookie %v; want 401 and none", res.StatusCode, themeSet(res))
	}
}

// Every full page follows the browser's choice, on both listeners, signed in
// and out: also the ones outside the shell, which have no switch.
func TestThemeOnEveryPage(t *testing.T) {
	f := newSecretsFixture(t)
	f.seedRead(t)
	p := newPublicFixtureOver(t, f.uiFixture)
	p.signInPublic(t)
	paths := map[string]string{"GET /device": "/device", "GET /oauth/authorize": "/oauth/authorize"}
	for key, path := range readRoutes {
		paths[key] = path
	}
	for _, l := range []struct {
		name, url, cookie string
		served            []Route
		client            *http.Client
	}{
		{"private", f.hs.URL, "sg_theme=light", f.ui.Served(), f.client},
		{"public", p.pub.URL, "__Host-sg_theme=light", p.pubUI.Served(), p.client},
	} {
		served := map[Route]bool{}
		for _, r := range l.served {
			served[r] = true
		}
		for _, rt := range routes {
			if rt.Method != http.MethodGet || rt.guard == stream || !served[rt.Route] ||
				rt.Pattern == "/settings/updates/status" || rt.Pattern == "/settings/updates/check" { // parts of the Updates page
				continue
			}
			path, ok := paths[routeKey(rt.Route)]
			if !ok {
				continue // TestNoSecretsInPages wants a sample or a reason
			}
			full := 0
			anon := &http.Client{Transport: l.client.Transport, CheckRedirect: l.client.CheckRedirect} // no jar, no session
			for who, c := range map[string]*http.Client{"signed in": l.client, "signed out": anon} {
				req, err := http.NewRequest(http.MethodGet, l.url+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Cookie", l.cookie)
				s := fetch(t, c, req)
				if !strings.HasPrefix(s.header.Get("Content-Type"), "text/html") || s.status >= 300 && s.status < 400 {
					continue
				}
				full++
				if !strings.Contains(s.body, "<html") || !strings.Contains(htmlTag(t, s.body), `data-theme="light"`) {
					t.Errorf("%s, %s, %s: the page does not follow the theme: %.80q", l.name, path, who, s.body)
				}
			}
			if full == 0 && (rt.guard == public || publicOnly[rt.Pattern]) {
				t.Errorf("%s, %s: no page to check", l.name, path)
			}
		}
	}
}

// An operator of no organisation chooses a theme too.
func TestThemePlatformSession(t *testing.T) {
	f := newUIFixture(t)
	f.defaultAccount(t)
	c := f.signInAs(t, f.bareOperator(t, "opie"))
	page := body(t, f.get(t, c, "/platform", nil))
	if !strings.Contains(page, `action="/theme"`) || !strings.Contains(page, `name="back" value="/platform"`) {
		t.Error("/platform has no theme form that comes back to it")
	}
	res := f.post(t, "/theme", url.Values{"theme": {"light"}, "back": {"/platform"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/platform" {
		t.Fatalf("status %d, Location %q; want 303 to /platform", res.StatusCode, res.Header.Get("Location"))
	}
	want := fmt.Sprintf("<html lang=%q data-theme=%q>", "en", "light")
	if got := htmlTag(t, body(t, f.get(t, c, "/platform", nil))); got != want {
		t.Errorf("%s, want %s", got, want)
	}
}
