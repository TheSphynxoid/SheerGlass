package main

import (
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/docs"
	"github.com/TheSphynxoid/sheerglass/internal/ui"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

const strangersHost = "sheerglass.example.net"

// strangerCase is one request of somebody without a session or a token.
type strangerCase struct {
	path string
	body string // a form, or JSON when it starts with "{"
	want int
	// random says that the answer holds a fresh id or secret: only the
	// version is looked for in it, and its headers are compared without
	// Content-Length.
	random bool
}

// strangerCases are the routes of the public listener that answer somebody
// who isn't signed in with more than "sign in": "METHOD pattern" to what is
// asked of it. A new such route needs a case, one for each kind of page or
// answer it has. INVITE stands for a fresh box's invite.
var strangerCases = map[string][]strangerCase{
	"GET /sign-in":       {{path: "/sign-in", want: 200}, {path: "/sign-in?next=/device", want: 200}},
	"POST /sign-in":      {{path: "/sign-in", body: "account=opal&password=wrong&code=123456", want: 401}},
	"GET /invite":        {{path: "/invite", want: 200}},
	"GET /invite/{code}": {{path: "/invite/some-code", want: 200}},
	"POST /invite": {{path: "/invite", body: "code=wrong&name=opal&password=a+long+enough+passphrase+7", want: 400},
		{path: "/invite", body: "code=INVITE&name=opal&password=a+long+enough+passphrase+7", want: 200, random: true}},
	"GET /enrol":  {{path: "/enrol", want: 200}},
	"POST /enrol": {{path: "/enrol", body: "account=opal&password=wrong&code=123456", want: 401}},

	"POST /v1/signin":         {{path: "/v1/signin", body: `{"account":"opal","password":"wrong","totp":"123456"}`, want: 401}},
	"POST /v1/invites/accept": {{path: "/v1/invites/accept", body: `{"code":"wrong","name":"opal","password":"a long enough passphrase 7"}`, want: 400}},
	"POST /v1/account/totp":   {{path: "/v1/account/totp", body: `{"account":"opal","password":"wrong"}`, want: 401}},

	"GET /.well-known/oauth-authorization-server": {{path: "/.well-known/oauth-authorization-server", want: 200}},
	"GET /.well-known/oauth-protected-resource":   {{path: "/.well-known/oauth-protected-resource", want: 200}},
	"POST /oauth/register": {{path: "/oauth/register", body: "{}", want: 400},
		{path: "/oauth/register", body: `{"client_name":"helper","redirect_uris":["http://127.0.0.1/cb"]}`, want: 201, random: true}},
	"POST /oauth/device_authorization": {{path: "/oauth/device_authorization", body: "client_id=nobody", want: 401}},
	"POST /oauth/token":                {{path: "/oauth/token", body: "grant_type=refresh_token&client_id=nobody&refresh_token=x", want: 401}},
	"POST /oauth/revoke":               {{path: "/oauth/revoke", body: "client_id=nobody&token=x", want: 401}},
}

// publicMounts are the paths publicHandler serves something at. Each needs
// its routes in strangersAsk below.
var publicMounts = []string{`"/v1/"`, `"/oauth/"`, `"/.well-known/"`, `"/oauth/authorize"`, `"/assets/"`, "m", `"/"`}

// Nobody without a session or a token learns on the public address which
// release the server runs: every answer is the same, byte for byte and
// header for header, whatever the version.
func TestStrangersLearnNoVersion(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(src), "\nfunc (s *server) publicHandler(")
	body, _, _ = strings.Cut(body, "\n}\n")
	var mounts []string
	for _, m := range regexp.MustCompile(`mux\.Handle(?:Func)?\(([^,]+),`).FindAllStringSubmatch(body, -1) {
		mounts = append(mounts, m[1])
	}
	if !slices.Equal(mounts, publicMounts) {
		t.Fatalf("the public listener serves %v, this test knows %v: add the new one's routes here", mounts, publicMounts)
	}

	old := version
	defer func() { version = old }()
	// An invented version, and the newest the documents name: that one is
	// in their text, as no invented one is.
	first, second := strangersAsk(t, "v7.31.4"), strangersAsk(t, newestRelease(t))
	for _, k := range slices.Sorted(maps.Keys(first)) {
		if a, b := first[k], second[k]; a != b {
			i := 0
			for i < min(len(a), len(b)) && a[i] == b[i] {
				i++
			}
			from := max(0, i-60)
			t.Errorf("%s: the answer depends on the version: %.120q and %.120q", k, a[min(from, len(a)):], b[min(from, len(b)):])
		}
	}
	if len(first) != len(second) {
		t.Errorf("%d answers from one version, %d from the other", len(first), len(second))
	}
}

// newestRelease is the newest release docs/changes.md has an entry for: the
// release this tree becomes, which the documents name.
func newestRelease(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/changes.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## (v[0-9]+\.[0-9]+\.[0-9]+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("docs/changes.md has no release's entry")
	}
	return string(m[1])
}

// strangersAsk runs a server of version v and returns what strangers get
// from every route of its public listener.
func strangersAsk(t *testing.T, v string) map[string]string {
	t.Helper()
	version = v
	f := newPublicFixture(t, "auto")
	stop := f.serve(t)
	defer stop()
	f.waitUp(t, f.private)
	f.waitUp(t, f.public)
	invite, err := os.ReadFile(filepath.Join(f.dir, "invite"))
	if err != nil {
		t.Fatal(err)
	}
	number := strings.TrimPrefix(v, "v")
	out := map[string]string{}
	caller := 0
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ask := func(who, method string, c strangerCase, hdr map[string]string) (int, string, string) {
		t.Helper()
		caller++ // each from an address of its own, so no limit counts them together
		body := strings.ReplaceAll(c.body, "INVITE", strings.TrimSpace(string(invite)))
		req, err := http.NewRequest(method, "http://"+f.public+c.path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = strangersHost
		req.Header.Set("Origin", "https://"+strangersHost)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.%d.%d", caller/250, caller%250+1))
		if strings.HasPrefix(body, "{") {
			req.Header.Set("Content-Type", "application/json")
		} else if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		res.Header.Del("Date")
		if c.random {
			res.Header.Del("Content-Length")
		}
		head := fmt.Sprintf("%d %v", res.StatusCode, res.Header)
		key := who + ": " + method + " " + c.path + " " + c.body
		if strings.Contains(head+string(b), number) {
			t.Errorf("%s tells the version", key)
		}
		if _, again := out[key]; again {
			t.Fatalf("%s is asked twice", key)
		}
		out[key] = head
		if !c.random {
			out[key] += "\n" + string(b)
		}
		return res.StatusCode, res.Header.Get("Location"), string(b)
	}

	// The routes as the parts of the server list them, the ones the public
	// listener refuses included.
	routes := append(api.Routes(), api.OAuthRoutes()...)
	for _, rt := range ui.New(ui.Options{Surface: api.PublicSurface(func() bool { return true }), PublicHost: func() string { return strangersHost }}).Routes() {
		routes = append(routes, rt.Method+" "+rt.Pattern)
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	assets := map[string]bool{}
	asset := regexp.MustCompile(`/assets/[A-Za-z0-9._/-]+`)
	for _, rt := range routes {
		method, pattern, _ := strings.Cut(rt, " ")
		path := param.ReplaceAllString(strings.TrimSuffix(pattern, "{$}"), "x1")
		for who, hdr := range map[string]map[string]string{
			"nobody":         nil,
			"a wrong token":  {"Authorization": "Bearer wrong"},
			"a wrong cookie": {"Cookie": session.NameFor(true) + "=wrong"},
		} {
			code, to, _ := ask(who+", plain", method, strangerCase{path: path}, hdr)
			refused := code == http.StatusNotFound || code == http.StatusUnauthorized && strings.HasPrefix(path, "/v1/") ||
				code == http.StatusSeeOther && strings.HasPrefix(to, "/sign-in")
			if !refused && strangerCases[rt] == nil {
				t.Errorf("%s answers %s with %d: it needs a case in strangerCases", rt, who, code)
			}
			if method == http.MethodGet {
				ask(who+", plain", http.MethodHead, strangerCase{path: path}, hdr)
			}
		}
	}
	for _, rt := range slices.Sorted(maps.Keys(strangerCases)) {
		if !slices.Contains(routes, rt) {
			t.Errorf("strangerCases has %s, which is no route", rt)
		}
		method, _, _ := strings.Cut(rt, " ")
		for _, c := range strangerCases[rt] {
			code, _, b := ask("case", method, c, nil)
			if code != c.want {
				t.Errorf("%s %s: %d, want %d: %.300s", rt, c.body, code, c.want, b)
			}
			for _, a := range asset.FindAllString(b, -1) {
				assets[a] = true
			}
		}
	}
	// The box has an account now: the sign-in page for that.
	ask("with an account", http.MethodGet, strangerCase{path: "/sign-in"}, nil)

	// What the pages load, and what that loads.
	if len(assets) == 0 {
		t.Error("the pages name no asset")
	}
	for done := map[string]bool{}; len(done) < len(assets); {
		for _, a := range slices.Sorted(maps.Keys(assets)) {
			if done[a] {
				continue
			}
			done[a] = true
			code, _, b := ask("asset", http.MethodGet, strangerCase{path: a}, nil)
			if code != http.StatusOK {
				t.Errorf("%s: %d", a, code)
			}
			if strings.HasSuffix(a, ".css") || strings.HasSuffix(a, ".webmanifest") || strings.HasSuffix(a, ".json") {
				for _, more := range asset.FindAllString(b, -1) {
					assets[more] = true
				}
			}
		}
	}

	// Every document, as agents and as browsers ask for it.
	err = fs.WalkDir(docs.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		path := "/" + p
		if d.IsDir() {
			path += "/"
		}
		if path == "/./" {
			return nil
		}
		ask("document", http.MethodGet, strangerCase{path: path}, nil)
		ask("document", http.MethodHead, strangerCase{path: path}, nil)
		ask("document in a browser", http.MethodGet, strangerCase{path: path}, map[string]string{"Accept": "text/html"})
		ask("document, a wrong token", http.MethodGet, strangerCase{path: path}, map[string]string{"Authorization": "Bearer wrong"})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Errors: paths and methods that nothing serves, another origin, and a
	// caller the entry refuses.
	for _, p := range []string{"/nope", "/v1/nope", "/oauth/nope", "/.well-known/nope", "/assets/nope.css", "/docs/nope.md", "/favicon.ico", "/manifest.json", "/robots.txt"} {
		ask("error", http.MethodGet, strangerCase{path: p}, nil)
		ask("error", http.MethodPost, strangerCase{path: p}, nil)
	}
	for _, p := range []string{"/", "/sign-in", "/v1/info", "/llms.txt", "/oauth/token"} {
		ask("error", http.MethodOptions, strangerCase{path: p}, nil)
		ask("error", http.MethodDelete, strangerCase{path: p}, nil)
		ask("no address", http.MethodGet, strangerCase{path: p}, map[string]string{"X-Forwarded-For": ""})
		ask("wrong host", http.MethodGet, strangerCase{path: p}, map[string]string{"X-Forwarded-Host": "other.example.net"})
	}
	ask("another origin", http.MethodPost, strangerCase{path: "/sign-in", body: "account=opal"}, map[string]string{"Origin": "https://other.example.net"})

	// The private address keeps the version on its sign-in page.
	res := f.get(t, f.private, "/sign-in", nil)
	if b, _ := io.ReadAll(res.Body); !strings.Contains(string(b), "SheerGlass "+v) {
		t.Errorf("the private sign-in page doesn't name %s", v)
	}
	return out
}
