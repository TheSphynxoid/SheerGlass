//go:build browser

package ui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The tests here run the UI in an installed Chrome, Chromium or Edge:
//
//	go test -tags browser ./internal/ui/ -run TestBrowser
//
// The page itself says when it is done (testdata/browser/driver.js), so no
// test waits for a span of time.

// browseOpts are how a page is opened and what is done on it.
type browseOpts struct {
	// Script is the body of an async function (out, visit, t): it runs in
	// every page after its load event and writes to out. visit counts the
	// pages from 1; t is driver.js's window.__test.
	Script        string
	Width         int  // the page's, in CSS pixels; 0 is 1280
	Light         bool // the computer is set to light, else to dark
	ReducedMotion bool // the computer asks for less motion
	// Do are what t.server(name) runs in the test.
	Do map[string]func()
}

// browserResult is the page as the script left it, and what it wrote.
type browserResult struct {
	DOM string
	Out map[string]string
}

// browserCeiling is how long a browser may take from one step to the next
// (a page got, a page loaded, the script done). Like testwait.Ceiling, it is
// reached only when something is broken.
const browserCeiling = 3 * time.Minute

// browserMargin is how long before the test binary's own time limit a test
// gives up: that limit ends the binary with a dump of goroutines, and says
// neither which step failed nor ends a browser.
const browserMargin = 30 * time.Second

// browserLimit is browserCeiling from now, or less if the test binary must
// end sooner, with margin to spare.
func browserLimit(t *testing.T, margin time.Duration) time.Duration {
	if end, ok := t.Deadline(); ok {
		return min(browserCeiling, max(0, time.Until(end)-margin))
	}
	return browserCeiling
}

// browsers holds a place for each browser at work: the tests run beside each
// other, and more at once would only take the computer from each other.
var browsers = make(chan struct{}, 3)

// browse opens path of f's private address in a browser of its own, with c's
// cookies.
func browse(t *testing.T, f *uiFixture, c *http.Client, path string, o browseOpts) browserResult {
	t.Helper()
	return browseAt(t, f.hs.URL, c, path, o, httptest.NewServer)
}

// browse opens path of the public address: over TLS, under the hostname the
// UI answers to, which is the proxy's while the browser runs.
func (p *publicFixture) browse(t *testing.T, path string, o browseOpts) browserResult {
	t.Helper()
	return browseAt(t, p.pub.URL, p.client, path, o, func(h http.Handler) *httptest.Server {
		s := httptest.NewTLSServer(h)
		p.host = strings.TrimPrefix(s.URL, "https://")
		return s
	})
}

// browseAt runs o.Script on path of target, behind a proxy that serve
// starts. The proxy hands the browser c's cookies for target, under the
// names target gave them, and adds the driver to every page.
func browseAt(t *testing.T, target string, c *http.Client, path string, o browseOpts, serve func(http.Handler) *httptest.Server) browserResult {
	t.Helper()
	to, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	driver, err := os.ReadFile("testdata/browser/driver.js")
	if err != nil {
		t.Fatal(err)
	}

	if o.Width == 0 {
		o.Width = 1280
	}

	type answer struct {
		Error string            `json:"error"`
		Out   map[string]string `json:"out"`
		DOM   string            `json:"dom"`
	}
	answers := make(chan answer, 1)
	steps := make(chan string, 64) // how far the browser got, for a test that fails
	step := func(s string) {
		select {
		case steps <- s:
		default:
		}
	}
	var visits atomic.Int32
	var network atomic.Value // what t.network was told last
	network.Store("up")

	sheerglass := &httputil.ReverseProxy{
		Transport: c.Transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(to)
			r.Out.Host = r.In.Host // what the browser's Origin names
			r.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(res *http.Response) error {
			if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
				return nil
			}
			page, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil {
				return err
			}
			if bytes.Contains(page, []byte("<head>")) { // not a part htmx asked for
				n := visits.Add(1)
				step("got " + res.Request.URL.Path)
				page = bytes.Replace(page, []byte("<head>"), fmt.Appendf(nil,
					`<head><script src="/__test/driver.js"></script><script src="/__test/script-%d.js"></script>`, n), 1)
			}
			res.Body = io.NopCloser(bytes.NewReader(page))
			res.ContentLength = int64(len(page))
			res.Header.Set("Content-Length", fmt.Sprint(len(page)))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				t.Logf("proxy: %s %s: %v", r.Method, r.URL.Path, err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /__test/start", func(w http.ResponseWriter, r *http.Request) {
		if c.Jar != nil {
			for _, ck := range c.Jar.Cookies(to) {
				http.SetCookie(w, &http.Cookie{Name: ck.Name, Value: ck.Value, Path: "/", HttpOnly: true,
					SameSite: http.SameSiteLaxMode, Secure: to.Scheme == "https"})
			}
		}
		http.Redirect(w, r, path, http.StatusSeeOther)
	})
	js := func(w http.ResponseWriter, b string) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, b)
	}
	mux.HandleFunc("GET /__test/driver.js", func(w http.ResponseWriter, _ *http.Request) { js(w, string(driver)) })
	mux.HandleFunc("GET /__test/{script}", func(w http.ResponseWriter, r *http.Request) {
		n := strings.TrimSuffix(strings.TrimPrefix(r.PathValue("script"), "script-"), ".js")
		js(w, "window.__test.run("+n+", "+fmt.Sprint(o.Width)+", async function (out, visit, t) {\n"+o.Script+"\n});\n")
	})
	mux.HandleFunc("POST /__test/out", func(w http.ResponseWriter, r *http.Request) {
		var a answer
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			a.Error = "the page's answer: " + err.Error()
		}
		select {
		case answers <- a:
		default: // the first answer counts
		}
	})
	mux.HandleFunc("POST /__test/loaded", func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		step("loaded " + string(b))
	})
	mux.HandleFunc("POST /__test/waiting", func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		step("waiting for " + strings.Join(strings.Fields(string(b)), " "))
	})
	mux.HandleFunc("POST /__test/do/{name}", func(w http.ResponseWriter, r *http.Request) {
		do := o.Do[r.PathValue("name")]
		if do == nil {
			http.NotFound(w, r)
			return
		}
		do()
	})
	mux.HandleFunc("POST /__test/network/{state}", func(_ http.ResponseWriter, r *http.Request) { network.Store(r.PathValue("state")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch network.Load() {
		case "cut":
			panic(http.ErrAbortHandler) // the connection closes without an answer
		case "silent":
			_, _ = io.Copy(io.Discard, r.Body) // only then is the browser's giving up seen
			step("silent on " + r.URL.Path)
			<-r.Context().Done()
		default:
			sheerglass.ServeHTTP(w, r)
		}
	})
	proxy := serve(mux)
	defer proxy.Close()
	defer proxy.CloseClientConnections()

	var out <-chan time.Time // the test binary's limit, less the margin
	if end, ok := t.Deadline(); ok {
		out = time.After(time.Until(end) - browserMargin)
	}
	select {
	case browsers <- struct{}{}:
	case <-out:
		t.Fatalf("%s: the time of the whole run was over before a browser was free", path)
	}
	defer func() { <-browsers }()
	ended, output, stop := startBrowser(t, proxy, o)
	defer stop()
	ceiling := time.NewTimer(browserLimit(t, browserMargin))
	defer ceiling.Stop()
	last, since := "started the browser", time.Now()
	for {
		select {
		case last = <-steps:
			ceiling.Reset(browserLimit(t, browserMargin))
			since = time.Now()
		case a := <-answers:
			if a.Error != "" {
				t.Fatalf("%s: the script failed: %s", path, a.Error)
			}
			return browserResult{DOM: a.DOM, Out: a.Out}
		case err := <-ended:
			t.Fatalf("%s: the browser: %v\n%s", path, err, output())
		case <-ceiling.C:
			t.Fatalf("%s: nothing happened for %v; the last step: %s\n%s", path, time.Since(since).Round(time.Second), last, output())
		}
	}
}

// startBrowser starts a browser with a new profile at proxy's start page. It
// returns a channel that gets the error of a browser that ended by itself or
// opened no page, what it printed, and the function that ends it: that
// process alone, whose own children then end with it.
func startBrowser(t *testing.T, proxy *httptest.Server, o browseOpts) (ended chan error, output func() string, stop func()) {
	t.Helper()
	// Not t.TempDir, which fails a test whose files are still held.
	profile, err := os.MkdirTemp("", "sg-browser-")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--headless=new", "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check",
		"--hide-scrollbars", "--remote-debugging-port=0",
		// A page reaches nothing but the proxy: every other name leads
		// nowhere. What the browser asks by itself is off as far as it can
		// be. On Windows, Edge would also sign the computer's Microsoft
		// account into the profile, which msImplicitSignin stops. Edge still
		// opens a connection to Microsoft, past these rules and a proxy too;
		// no option was found that stops it.
		"--disable-features=msImplicitSignin",
		"--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions",
		"--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		// A window nobody looks at keeps its timers.
		"--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows",
		"--disable-gpu",
	}
	if cert := proxy.Certificate(); cert != nil {
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		args = append(args, "--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(sum[:]))
	}
	cmd := exec.Command(browserPath(t), append(args, "about:blank")...)
	endWithTheRun(t, cmd)
	var out lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	// A child that outlives the browser for a moment holds its output open.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the browser: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended = make(chan error, 2)
	done := make(chan struct{})
	go func() {
		ended <- cmd.Wait()
		close(done)
	}()
	// Windows may take long to finish a process that was ended, so this is
	// waited for when the test is over: tests that run beside each other then
	// wait together.
	t.Cleanup(func() {
		cancel()
		_ = cmd.Process.Kill()
		until := time.Now().Add(browserLimit(t, browserMargin/3))
		select {
		case <-done:
		case <-time.After(time.Until(until)):
		}
		// Its children let go of the profile as they end. One that stays
		// behind says nothing about the UI.
		for ; ; time.Sleep(50 * time.Millisecond) {
			err := os.RemoveAll(profile)
			if err == nil {
				return
			}
			if time.Now().After(until) {
				t.Logf("the browser's profile is left behind: %v", err)
				return
			}
		}
	})
	go func() {
		if err := openPage(ctx, profile, proxy.URL+"/__test/start", o); err != nil && ctx.Err() == nil {
			ended <- fmt.Errorf("open the page: %w", err)
		}
	}()
	return ended, out.String, func() {
		cancel()
		_ = cmd.Process.Kill()
	}
}

// openPage gives the browser's page the width, the colour scheme and the
// motion setting of o and opens u in it. It does so over the browser's DevTools
// connection, as no window is as narrow as a phone. The settings last as long
// as the connection, so it returns when ctx ends.
func openPage(ctx context.Context, profile, u string, o browseOpts) error {
	// The browser writes its port to this file once it listens.
	var port string
	for port == "" {
		b, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if line, _, ok := strings.Cut(string(b), "\n"); err == nil && ok {
			port = strings.TrimSpace(line)
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	var page string
	for page == "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/json/list", nil)
		if err != nil {
			return err
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		var targets []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
			WS   string `json:"webSocketDebuggerUrl"`
		}
		err = json.NewDecoder(res.Body).Decode(&targets)
		res.Body.Close()
		if err != nil {
			return err
		}
		for _, t := range targets {
			if t.Type == "page" && t.URL == "about:blank" {
				page = t.WS
			}
		}
	}
	scheme, motion := "dark", "no-preference"
	if o.Light {
		scheme = "light"
	}
	if o.ReducedMotion {
		motion = "reduce"
	}
	conn, err := dialDevTools(ctx, page)
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, c := range []struct {
		method string
		params map[string]any
	}{
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": o.Width, "height": 800, "deviceScaleFactor": 1, "mobile": false}},
		{"Emulation.setEmulatedMedia", map[string]any{"features": []map[string]string{
			{"name": "prefers-color-scheme", "value": scheme}, {"name": "prefers-reduced-motion", "value": motion}}}},
		{"Page.navigate", map[string]any{"url": u}},
	} {
		if err := conn.call(c.method, c.params); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return nil
}

// devTools is a WebSocket to a page's DevTools: as much of RFC 6455 as short
// commands and their answers need.
type devTools struct {
	net.Conn
	r *bufio.Reader
	n int // the last command's id
}

func dialDevTools(ctx context.Context, ws string) (*devTools, error) {
	u, err := url.Parse(ws)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	// The end of the test ends a read that waits for an answer.
	context.AfterFunc(ctx, func() { c.Close() })
	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", u.Path, u.Host, key); err != nil {
		c.Close()
		return nil, err
	}
	dt := &devTools{Conn: c, r: bufio.NewReader(c)}
	res, err := http.ReadResponse(dt.r, nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		c.Close()
		return nil, fmt.Errorf("DevTools answered %s", res.Status)
	}
	return dt, nil
}

// call sends one command and waits for its answer.
func (d *devTools) call(method string, params map[string]any) error {
	d.n++
	b, err := json.Marshal(map[string]any{"id": d.n, "method": method, "params": params})
	if err != nil {
		return err
	}
	// One text frame; a client's is masked, here with zeros.
	frame := binary.BigEndian.AppendUint16([]byte{0x81, 0x80 | 126}, uint16(len(b)))
	if _, err := d.Write(append(append(frame, 0, 0, 0, 0), b...)); err != nil {
		return err
	}
	for {
		var head [2]byte
		if _, err := io.ReadFull(d.r, head[:]); err != nil {
			return err
		}
		n := uint64(head[1] & 0x7f)
		if n >= 126 {
			long := make([]byte, 2)
			if n == 127 {
				long = make([]byte, 8)
			}
			if _, err := io.ReadFull(d.r, long); err != nil {
				return err
			}
			n = 0
			for _, x := range long {
				n = n<<8 | uint64(x)
			}
		}
		var a struct {
			ID    int `json:"id"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		text := make([]byte, n)
		if _, err := io.ReadFull(d.r, text); err != nil {
			return err
		}
		if err := json.Unmarshal(text, &a); err != nil || a.ID != d.n {
			continue // an event, not the answer
		}
		if a.Error != nil {
			return fmt.Errorf("%s: %s", method, a.Error.Message)
		}
		return nil
	}
}

// lockedBuffer is a buffer a process writes to while a test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// browserPath is SG_BROWSER, else the first of Chrome, Chromium and Edge that
// is installed. Without one the test fails: the build tag asked for it.
func browserPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("SG_BROWSER"); p != "" {
		return p
	}
	names := []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable"}
	switch runtime.GOOS {
	case "windows":
		names = nil
		for _, p := range []string{`Google\Chrome\Application\chrome.exe`, `Chromium\Application\chrome.exe`, `Microsoft\Edge\Application\msedge.exe`} {
			for _, dir := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
				if d := os.Getenv(dir); d != "" {
					names = append(names, filepath.Join(d, p))
				}
			}
		}
	case "darwin":
		names = []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	t.Fatal("no Chrome, Chromium or Edge found: install one, or name it in SG_BROWSER")
	return ""
}

// browserFixture is a UI with galerie deployed and metrics to draw, signed
// in. Its event streams send their first event alone, so nothing on a page
// changes by itself while a script looks at it.
func browserFixture(t *testing.T) *secretsFixture {
	t.Helper()
	f := newSecretsFixtureUI(t, func(o *Options) { o.StreamEvery, o.Heartbeat = time.Hour, time.Hour })
	overviewNode(t, f)
	saveSettings(t, f, fakeTelemetry(t, []string{"started"}))
	return f
}

// withTheme is a client with c's cookies and a theme chosen before.
func withTheme(t *testing.T, f *uiFixture, c *http.Client, theme string) *http.Client {
	t.Helper()
	n := newClient(t)
	u, err := url.Parse(f.hs.URL)
	if err != nil {
		t.Fatal(err)
	}
	n.Jar.SetCookies(u, append(c.Jar.Cookies(u), &http.Cookie{Name: themeCookie(false), Value: theme, Path: "/"}))
	return n
}

// wantOut fails for every value of want that the script did not write.
func wantOut(t *testing.T, got browserResult, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got.Out[k] != v {
			t.Errorf("%s: %q, want %q", k, got.Out[k], v)
		}
	}
}

// choose is the script's function that presses a button of the theme switch
// as a person does: the menu is open and the button has the focus.
const choose = `
const button = (theme) => document.querySelector('form[action="/theme"] button[value="' + theme + '"]');
const choose = (theme) => {
  const b = button(theme);
  b.closest("details").open = true;
  b.focus();
  if (document.activeElement !== b) throw new Error("the button takes no focus");
  b.click();
  return b;
};
const root = document.documentElement;
const pressed = () => [...document.querySelectorAll('form[action="/theme"] [aria-pressed="true"]')].map((b) => b.value).join(" ");
`

// The page has the colours of the theme that is chosen, else the computer's.
func TestBrowserTheme(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)
	const light, dark = "rgb(250, 250, 250)", "rgb(0, 0, 0)"
	for _, tc := range []struct {
		name, theme string
		light       bool
		want        string
	}{
		{"a light computer", "", true, light},
		{"a dark computer", "", false, dark},
		{"dark chosen on a light computer", "dark", true, dark},
		{"light chosen on a dark computer", "light", false, light},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			who := c
			if tc.theme != "" {
				who = withTheme(t, f, c, tc.theme)
			}
			got := browse(t, f, who, "/apps", browseOpts{Light: tc.light, Script: `
				out.path = location.pathname;
				out.background = getComputedStyle(document.body).backgroundColor;
				out.reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;`, ReducedMotion: tc.light})
			wantOut(t, got, map[string]string{"path": "/apps", "background": tc.want, "reduced": fmt.Sprint(tc.light)})
		})
	}
}

// A theme chosen on a page changes it in place: nothing on the page is lost,
// and the next page has the theme too.
func TestBrowserThemeInPlace(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)

	t.Run("the query and the focus stay", func(t *testing.T) {
		t.Parallel()
		got := browse(t, f, c, "/audit?action=token.create", browseOpts{Script: choose + `
			if (visit === 2) { out.next = root.dataset.theme + ", " + pressed(); return; }
			out.before = root.dataset.theme + ", " + pressed();
			for (const theme of ["light", "dark", "system", "light"]) {
				const b = choose(theme);
				await t.until(() => pressed() === theme);
				out[theme] = root.dataset.theme + ", " + getComputedStyle(document.body).backgroundColor;
				out[theme + " focus"] = document.activeElement === b;
			}
			out.address = location.pathname + location.search;
			location.href = "/apps";
			await t.leaves();`})
		wantOut(t, got, map[string]string{
			"before": "undefined, system",
			"light":  "light, rgb(250, 250, 250)", "dark": "dark, rgb(0, 0, 0)", "system": "undefined, rgb(0, 0, 0)",
			"light focus": "true", "dark focus": "true", "system focus": "true",
			"address": "/audit?action=token.create",
			"next":    "light, light",
		})
	})

	t.Run("a token shown once stays", func(t *testing.T) {
		t.Parallel()
		got := browse(t, f, c, "/tokens", browseOpts{Script: choose + `
			if (visit === 1) {
				const form = document.querySelector('form[action="/tokens"]');
				form.querySelector('[name="name"]').value = "ci";
				form.querySelector('[name="scope"][value="read"]').checked = true;
				form.submit();
				await t.leaves();
			}
			const token = () => document.querySelector(".token-result code").textContent;
			const before = token();
			out.shown = before !== "";
			choose("light");
			await t.until(() => pressed() === "light");
			out.theme = root.dataset.theme;
			out.stays = token() === before;`})
		wantOut(t, got, map[string]string{"shown": "true", "theme": "light", "stays": "true"})
	})
}

// On the public address the cookie is __Host-sg_theme, which a browser takes
// only with everything the prefix asks.
func TestBrowserThemePublic(t *testing.T) {
	t.Parallel()
	p := newPublicFixture(t)
	p.signInPublic(t)
	got := p.browse(t, "/apps", browseOpts{Script: choose + `
		if (visit === 1) {
			out.first = location.pathname + " " + pressed();
			choose("light");
			await t.until(() => pressed() === "light");
			location.reload();
			await t.leaves();
		}
		out.next = location.pathname + " " + root.dataset.theme + " " + pressed();`})
	wantOut(t, got, map[string]string{"first": "/apps system", "next": "/apps light light"})
}

// A session that ended while the page was open leads to the sign-in page.
func TestBrowserThemeAfterTheSession(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)
	got := browse(t, f, c, "/tokens", browseOpts{
		Do: map[string]func(){"end": func() {
			if err := f.sessions.End(context.Background(), f.cookie); err != nil {
				t.Error(err)
			}
		}},
		Script: choose + `
			if (visit === 1) {
				await t.server("end");
				choose("light");
				await t.leaves();
			}
			out.path = location.pathname;
			out.form = !!document.querySelector('form[action="/sign-in"]');`})
	wantOut(t, got, map[string]string{"path": "/sign-in", "form": "true"})
}

// With no answer at all, or none within the limit, the page and its theme
// stay, and say Offline; the next choice works again.
func TestBrowserThemeWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)
	got := browse(t, f, c, "/tokens?kept=1", browseOpts{Script: choose + `
		const live = () => document.querySelector("[data-live-word]").textContent;
		const state = () => [visit, root.dataset.theme, pressed(), location.pathname + location.search].join(" ");
		// The limit's clock is the test's: it runs out when the script says.
		let limit, runOut;
		AbortSignal.timeout = (ms) => {
			const c = new AbortController();
			limit = ms;
			runOut = () => c.abort(new DOMException("out of time", "TimeoutError"));
			return c.signal;
		};
		const works = async (theme) => {
			await t.network("up");
			choose(theme);
			await t.until(() => live() === "Live" && pressed() === theme);
			return state();
		};
		out.before = state() + " " + live();
		await t.network("cut");
		choose("light");
		await t.until(() => live() === "Offline");
		out.cut = state();
		out["after cut"] = await works("light");
		await t.network("silent");
		choose("dark");
		await t.until(() => runOut && limit);
		out.limit = limit;
		runOut();
		await t.until(() => live() === "Offline");
		out.silent = state();
		out["after silent"] = await works("dark");`})
	wantOut(t, got, map[string]string{
		"before": "1  system /tokens?kept=1 Live",
		"cut":    "1  system /tokens?kept=1", "after cut": "1 light light /tokens?kept=1",
		"limit": "10000", "silent": "1 light light /tokens?kept=1", "after silent": "1 dark dark /tokens?kept=1",
	})
}

// Choices are sent one at a time: sent together, the server could take them in
// another order, and the last one would not be the one kept.
func TestBrowserThemeOneAtATime(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)
	got := browse(t, f, c, "/tokens", browseOpts{Script: choose + `
		if (visit === 2) { out.next = root.dataset.theme + " " + pressed(); return; }
		const sent = [], limits = [], real = window.fetch;
		window.fetch = (to, o) => {
			if (to === "/theme") sent.push(o.body.get("theme"));
			return real(to, o);
		};
		AbortSignal.timeout = () => {
			const c = new AbortController();
			limits.push(() => c.abort(new DOMException("out of time", "TimeoutError")));
			return c.signal;
		};
		await t.network("silent");
		choose("light");
		await t.until(() => sent.length === 1);
		choose("dark");
		// What the choice sends at once is sent by the next turn of the page.
		await new Promise((done) => setTimeout(done));
		out.meanwhile = sent.join(" ");
		await t.network("up");
		limits[0]();
		await t.until(() => pressed() === "dark");
		out.sent = sent.join(" ");
		location.reload();
		await t.leaves();`})
	wantOut(t, got, map[string]string{"meanwhile": "light", "sent": "light dark", "next": "dark dark"})
}

// The charts are drawn on a canvas: they are drawn again in the colours of a
// theme changed under them, with the zoom and the hidden series as they were.
func TestBrowserChartsFollowTheTheme(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/logs", browseOpts{Script: choose + `
		const el = document.querySelector("[data-metrics]");
		await t.until(() => el._plot);
		// has says whether the canvas has a pixel of a token's colour.
		const has = (token) => {
			const probe = document.createElement("canvas").getContext("2d");
			probe.fillStyle = getComputedStyle(root).getPropertyValue(token).trim();
			probe.fillRect(0, 0, 1, 1);
			const [r, g, b] = probe.getImageData(0, 0, 1, 1).data;
			const cv = el.querySelector("canvas");
			const d = cv.getContext("2d").getImageData(0, 0, cv.width, cv.height).data;
			for (let i = 0; i < d.length; i += 4) if (d[i] === r && d[i + 1] === g && d[i + 2] === b && d[i + 3] === 255) return true;
			return false;
		};
		const look = () => [el._plot.scales.x.min, el._plot.scales.x.max, el._plot.series.map((s) => s.show)].join(" ");
		await t.until(() => has("--color-accent") && has("--color-series-blue"));
		// Zoomed in on the samples, and the second series off by its legend.
		const x = el._plot.data[0].filter((_, i) => el._plot.data[1][i] != null);
		el._plot.setScale("x", { min: x[0], max: x[x.length - 2] });
		el.querySelectorAll(".u-legend .u-series")[2].querySelector("th").click();
		await t.until(() => el._plot.series[2].show === false && el._plot.scales.x.min === x[0] && !has("--color-series-blue"));
		const before = look();
		const redrawn = async (name, change) => {
			const old = el._plot;
			change();
			await t.until(() => el._plot && el._plot !== old && el._plot.scales.x.min === x[0] && has("--color-accent"));
			out[name] = look() === before;
			out[name + " hidden"] = !has("--color-series-blue");
			out[name + " canvases"] = el.querySelectorAll("canvas").length;
		};
		await redrawn("attribute", () => root.setAttribute("data-theme", "light"));
		out.accent = getComputedStyle(root).getPropertyValue("--color-accent").trim();
		await redrawn("switch", () => choose("dark"));
		out.accentDark = getComputedStyle(root).getPropertyValue("--color-accent").trim();`})
	wantOut(t, got, map[string]string{
		"attribute": "true", "attribute hidden": "true", "attribute canvases": "1", "accent": "#b93c0a",
		"switch": "true", "switch hidden": "true", "switch canvases": "1", "accentDark": "#ff8a3d",
	})
}

// No page breaks its own content security policy.
func TestBrowserNoCSPErrors(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, tc := range []struct {
		path  string
		who   *http.Client
		chart bool
	}{{"/", f.client, false}, {"/apps/galerie", f.client, false}, {"/apps/galerie/logs", f.client, true}, {"/sign-in", newClient(t), false}} {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			// The last violation is the script's own: it shows that they are
			// seen, and that all before it were.
			got := browse(t, f.uiFixture, tc.who, tc.path, browseOpts{Script: `
				if (` + fmt.Sprint(tc.chart) + `) await t.until(() => document.querySelector("[data-metrics]")._plot);
				out.path = location.pathname;
				const own = "http://own.invalid";
				new Image().src = own + "/x.png";
				await t.until(() => t.violations.some((v) => v.includes(own)));
				out.violations = t.violations.filter((v) => !v.includes(own)).join("; ");`})
			wantOut(t, got, map[string]string{"path": tc.path, "violations": ""})
			if _, ok := got.Out["violations"]; !ok {
				t.Error("the script did not say")
			}
		})
	}
}

// No page scrolls sideways, at the widths of a computer, a tablet and a
// phone: a table wider than its panel scrolls inside it.
func TestBrowserFitsAt1280(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	if _, err := f.svc.CreateToken(context.Background(), apiActor(f.uiFixture, f.dana), api.TokenRequest{Name: "ci", Scopes: []api.Scope{api.ScopeRead}}); err != nil {
		t.Fatal(err)
	}
	pages := []string{"/", "/apps", "/apps/galerie", "/apps/galerie/deployments", "/apps/galerie/domains", "/apps/galerie/env",
		"/apps/galerie/resources", "/apps/galerie/backups", "/apps/galerie/logs", "/apps/galerie/settings", "/apps/galerie/audit", "/apps/galerie/runs",
		"/backups", "/logs", "/secrets", "/nodes", "/settings/general", "/settings/backups", "/settings/updates", "/notify", "/notifications",
		"/audit", "/members", "/tokens", "/approvals", "/account", "/platform", "/platform/nodes", "/platform/accounts"}
	list, err := json.Marshal(pages)
	if err != nil {
		t.Fatal(err)
	}
	for _, width := range []int{1280, 900, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := browse(t, f.uiFixture, f.client, pages[0], browseOpts{Width: width, Script: `
				const pages = ` + string(list) + `;
				const root = document.documentElement;
				out.width = innerWidth;
				const bad = [];
				const title = document.querySelector("main h1"), content = document.querySelector(".content");
				if (!title || !title.textContent.trim() || !title.getClientRects().length) bad.push("has no title: is it empty?");
				if (content && content.scrollWidth > content.clientWidth) bad.push("has content " + content.scrollWidth + " px wide, cut off at " + content.clientWidth);
				if (location.pathname !== pages[visit - 1]) bad.push("is " + location.pathname);
				if (root.scrollWidth > innerWidth) {
					const wide = [...document.querySelectorAll("main *, header *")].filter((e) => e.getBoundingClientRect().right > innerWidth + 0.5);
					bad.push("is " + root.scrollWidth + " px wide, with " + wide.slice(0, 4).map((e) => e.tagName + "." + e.className).join(", "));
				}
				for (const tbl of document.querySelectorAll("table")) {
					if (!tbl.getClientRects().length) continue;
					let box = tbl.parentElement;
					while (box && !/auto|scroll/.test(getComputedStyle(box).overflowX)) box = box.parentElement;
					if (tbl.getBoundingClientRect().right <= innerWidth + 0.5) continue;
					if (!box || box === root || box === document.body) bad.push("has a wide table that does not scroll in a panel");
					else if (box.getBoundingClientRect().right > innerWidth + 0.5) bad.push("has a table whose panel is wider than the screen");
					else out.scrolling = Number(out.scrolling || 0) + 1;
				}
				out["page " + pages[visit - 1]] = bad.join("; ");
				if (visit < pages.length) { location.href = pages[visit]; await t.leaves(); }`})
			wantOut(t, got, map[string]string{"width": fmt.Sprint(width)})
			for _, p := range pages {
				if v, ok := got.Out["page "+p]; !ok || v != "" {
					t.Errorf("%s: %q", p, v)
				}
			}
			if width == 390 && got.Out["scrolling"] == "" {
				t.Error("no page had a table wider than the screen: the test looked at nothing")
			}
		})
	}
}
