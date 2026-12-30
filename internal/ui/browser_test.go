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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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
	Height        int  // the window's; 0 is 800
	Light         bool // the computer is set to light, else to dark
	ReducedMotion bool // the computer asks for less motion
	Print         bool // the page as it is printed
	// Early runs on every page before its own scripts.
	Early         string
	ForcedColours bool // the computer forces its own few colours (Windows contrast themes)
	// Do are what t.server(name) runs in the test.
	Do map[string]func()
	// Answer, when set, may answer a request in SheerGlass's place: it
	// returns false to leave it to SheerGlass.
	Answer func(http.ResponseWriter, *http.Request) bool
	// Shots, when set, takes pictures of the window (pageShots.take).
	Shots *pageShots
}

// pageShots takes pictures of a test's window into dir, for a person to look
// at: SG_SHOTS names the folder, and without it nothing is taken.
type pageShots struct {
	mu   sync.Mutex
	conn *devTools
	dir  string
}

// newPageShots is the pictures of a test, or nil when SG_SHOTS is not set.
func newPageShots() *pageShots {
	if d := os.Getenv("SG_SHOTS"); d != "" {
		return &pageShots{dir: d}
	}
	return nil
}

func (s *pageShots) use(c *devTools) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn = c
}

// take writes the window as it is now to name.png.
func (s *pageShots) take(name string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return errors.New("no page to take a picture of")
	}
	res, err := s.conn.result("Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		return err
	}
	var shot struct {
		Data []byte `json:"data"`
	}
	if err := json.Unmarshal(res, &shot); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir, name+".png"), shot.Data, 0o644)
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
	if o.Height == 0 {
		o.Height = 800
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
		js(w, o.Early+"\nwindow.__test.run("+n+", "+fmt.Sprint(o.Width)+", async function (out, visit, t) {\n"+o.Script+"\n});\n")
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
			if o.Answer == nil || !o.Answer(w, r) {
				sheerglass.ServeHTTP(w, r)
			}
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
	scheme, motion, forced, media := "dark", "no-preference", "none", ""
	if o.Print {
		media = "print"
	}
	if o.Light {
		scheme = "light"
	}
	if o.ReducedMotion {
		motion = "reduce"
	}
	if o.ForcedColours {
		forced = "active"
	}
	conn, err := dialDevTools(ctx, page)
	if err != nil {
		return err
	}
	defer conn.Close()
	if o.Shots != nil {
		o.Shots.use(conn)
	}
	for _, c := range []struct {
		method string
		params map[string]any
	}{
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": o.Width, "height": o.Height, "deviceScaleFactor": 1, "mobile": false}},
		{"Emulation.setEmulatedMedia", map[string]any{"media": media, "features": []map[string]string{
			{"name": "prefers-color-scheme", "value": scheme}, {"name": "prefers-reduced-motion", "value": motion},
			{"name": "forced-colors", "value": forced}}}},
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
	_, err := d.result(method, params)
	return err
}

// result sends one command and returns its answer's result.
func (d *devTools) result(method string, params map[string]any) (json.RawMessage, error) {
	d.n++
	b, err := json.Marshal(map[string]any{"id": d.n, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	// One text frame; a client's is masked, here with zeros.
	frame := binary.BigEndian.AppendUint16([]byte{0x81, 0x80 | 126}, uint16(len(b)))
	if _, err := d.Write(append(append(frame, 0, 0, 0, 0), b...)); err != nil {
		return nil, err
	}
	for {
		var head [2]byte
		if _, err := io.ReadFull(d.r, head[:]); err != nil {
			return nil, err
		}
		n := uint64(head[1] & 0x7f)
		if n >= 126 {
			long := make([]byte, 2)
			if n == 127 {
				long = make([]byte, 8)
			}
			if _, err := io.ReadFull(d.r, long); err != nil {
				return nil, err
			}
			n = 0
			for _, x := range long {
				n = n<<8 | uint64(x)
			}
		}
		var a struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		text := make([]byte, n)
		if _, err := io.ReadFull(d.r, text); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(text, &a); err != nil || a.ID != d.n {
			continue // an event, not the answer
		}
		if a.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, a.Error.Message)
		}
		return a.Result, nil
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
	dana := f.defaultAccount(t)
	putUIGrant(t, f.uiFixture, "g-browser", dana.ID, []string{"read", "operate"})
	now := time.Now().UTC()
	line := "echo " + strings.Repeat("checking the cache ", 30) + "&& " + browserHoldEnd
	body, err := json.Marshal(map[string]any{"method": "POST", "pattern": "POST /v1/apps/{app}/runs", "path": map[string]string{"app": "galerie"},
		"query": map[string]any{}, "body": map[string]any{"service": "web", "command": []string{"sh", "-c", line}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, fixtureOrg).PutHold(context.Background(), store.ApprovalHold{ID: browserHold, OrgID: fixtureOrg, GrantID: "g-browser",
		AccountID: dana.ID, Method: "StartRun", Pattern: "POST /v1/apps/{app}/runs", Summary: "run a command in `galerie/web`",
		RequestHash: "hash-" + browserHold, MaskedRequest: body, State: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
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
		// The badge says it: a message beside it would say it twice.
		const toasts = () => document.querySelectorAll("#toasts > *").length;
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
		out["toasts cut"] = toasts();
		out["after cut"] = await works("light");
		await t.network("silent");
		choose("dark");
		await t.until(() => runOut && limit);
		out.limit = limit;
		runOut();
		await t.until(() => live() === "Offline");
		out.silent = state();
		out["after silent"] = await works("dark");
		out.toasts = toasts();`})
	wantOut(t, got, map[string]string{
		"before": "1  system /tokens?kept=1 Live",
		"cut":    "1  system /tokens?kept=1", "after cut": "1 light light /tokens?kept=1",
		"limit": "10000", "silent": "1 light light /tokens?kept=1", "after silent": "1 dark dark /tokens?kept=1",
		"toasts cut": "0", "toasts": "0",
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

// browserPages are pages of every kind a signed-in person opens.
var browserPages = []string{"/", "/apps", "/apps/galerie", "/apps/galerie/deployments", "/apps/galerie/domains", "/apps/galerie/env",
	"/apps/galerie/resources", "/apps/galerie/backups", "/apps/galerie/logs", "/apps/galerie/settings", "/apps/galerie/audit", "/apps/galerie/runs",
	"/backups", "/logs", "/secrets", "/nodes", "/settings/general", "/settings/backups", "/settings/updates", "/notify", "/notifications",
	"/audit", "/members", "/members/invites", "/tokens", "/approvals", "/approvals/" + browserHold, "/account", "/platform",
	"/platform/nodes", "/platform/nodes/box", "/platform/accounts", "/platform/encryption"}

// browserHold is the id of the request browserFixture holds for approval: a
// command whose line is longer than any screen is wide.
const browserHold = "h-long"

// browserHoldEnd is the end of that command's line.
const browserHoldEnd = "rm -rf /srv/data/everything-at-the-end"

// eachPage runs look, the body of a function that returns what is wrong on
// the page, on each of pages in one browser, and fails for each that has
// something.
func eachPage(t *testing.T, f *secretsFixture, pages []string, o browseOpts, look string) browserResult {
	t.Helper()
	list, err := json.Marshal(pages)
	if err != nil {
		t.Fatal(err)
	}
	o.Script = `
		const pages = ` + string(list) + `;
		const look = async () => {` + look + `};
		out["page " + pages[visit - 1]] = location.pathname === pages[visit - 1] ? (await look()).join("; ") : "is " + location.pathname;
		if (visit < pages.length) { location.href = pages[visit]; await t.leaves(); }`
	got := browse(t, f.uiFixture, f.client, pages[0], o)
	for _, p := range pages {
		if v, ok := got.Out["page "+p]; !ok || v != "" {
			t.Errorf("%s: %q", p, v)
		}
	}
	return got
}

// No page scrolls sideways, at the widths of a computer, a tablet and a
// phone: a table wider than its panel scrolls inside it.
func TestBrowserFitsAt1280(t *testing.T) {
	t.Parallel()
	f := wideTable(t)
	for _, width := range []int{1280, 900, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := eachPage(t, f, browserPages, browseOpts{Width: width}, `
				const root = document.documentElement;
				out.width = innerWidth;
				const bad = [];
				const title = document.querySelector("main h1"), content = document.querySelector(".content");
				if (!title || !title.textContent.trim() || !title.getClientRects().length) bad.push("has no title: is it empty?");
				if (content && content.scrollWidth > content.clientWidth) bad.push("has content " + content.scrollWidth + " px wide, cut off at " + content.clientWidth);
				for (const pre of document.querySelectorAll("main pre")) {
					if (pre.getClientRects().length && pre.scrollWidth > pre.clientWidth + 1) bad.push("has a " + pre.className + " whose lines end " + (pre.scrollWidth - pre.clientWidth) + " px past its edge");
				}
				if (location.pathname === "/approvals/`+browserHold+`") {
					const end = `+"`"+browserHoldEnd+"`"+`;
					const pre = document.querySelector("main pre"), text = pre && pre.textContent;
					if (!text || !text.includes(end)) bad.push("does not show the command's end");
					else {
						const r = document.createRange(), at = text.indexOf(end);
						r.setStart(pre.firstChild, at);
						r.setEnd(pre.firstChild, at + end.length);
						const box = pre.getBoundingClientRect();
						if ([...r.getClientRects()].some((q) => q.right > box.right + 0.5 || q.left < box.left - 0.5)) bad.push("shows the command's end past its box's edge");
					}
				}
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
				return bad;`)
			wantOut(t, got, map[string]string{"width": fmt.Sprint(width)})
			if width == 390 && got.Out["scrolling"] == "" {
				t.Error("no page had a table wider than the screen: the test looked at nothing")
			}
		})
	}
}

// wideTable is a client's UI with a token, whose table is wider than its
// panel in a window of 920 px.
func wideTable(t *testing.T) *secretsFixture {
	t.Helper()
	f := browserFixture(t)
	if _, err := f.svc.CreateToken(context.Background(), apiActor(f.uiFixture, f.dana), api.TokenRequest{Name: "ci", Scopes: []api.Scope{api.ScopeRead}}); err != nil {
		t.Fatal(err)
	}
	return f
}

// Every control can be hit: it is at least 24 by 24 px, also in a menu, a
// disclosure or a dialog once that is open. A label is part of its checkbox's
// target, and a link within a sentence is as high as its line.
func TestBrowserTargets(t *testing.T) {
	t.Parallel()
	f := wideTable(t)
	for _, width := range []int{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := eachPage(t, f, browserPages, browseOpts{Width: width}, `
				const bad = new Set(), seen = new Set();
				const look = (root, where) => {
					for (const e of root.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, summary")) {
						if (seen.has(e) || !e.checkVisibility({ visibilityProperty: true }) || e.matches(".skip-link")) continue;
						seen.add(e);
						out[where] = Number(out[where] || 0) + 1;
						const inText = [...e.parentElement.childNodes].some((n) => n.nodeType === 3 && n.data.trim());
						if (e.matches("a") && getComputedStyle(e).display === "inline" && inText) continue;
						const r = (e.matches("input") && e.closest("label") || e).getBoundingClientRect();
						if (r.width < 23.99 || r.height < 23.99) bad.add(where + ": " + e.tagName + "." + e.className + " " + r.width + "x" + r.height + " " + e.textContent.trim().slice(0, 30));
					}
				};
				const open = (root) => root.querySelectorAll("details").forEach((d) => { d.open = true; });
				look(document, "page");
				open(document);
				look(document, "menus");
				for (const d of document.querySelectorAll("dialog")) {
					if (d.open) d.close();
					// One in a closed part of the page shows nothing: all are open now.
					d.showModal();
					const before = seen.size;
					look(d, "dialogs");
					if (seen.size === before) bad.add("dialog " + d.id + " shows no control");
					d.close();
				}
				for (const e of document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, summary")) {
					if (!seen.has(e) && !e.matches(".skip-link") && !e.closest("template")) bad.add("never shown: " + e.tagName + "." + e.className + " " + e.textContent.trim().slice(0, 30));
				}
				return [...bad];`)
			for _, where := range []string{"page", "menus", "dialogs"} {
				if n := got.Out[where]; len(n) < 2 {
					t.Errorf("looked at %q controls in the %s: too few", n, where)
				}
			}
		})
	}
}

// A link in running text is underlined, in both themes: its colour alone
// would not tell it from the words around it.
func TestBrowserLinksInText(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, light := range []bool{false, true} {
		t.Run(fmt.Sprintf("light %t", light), func(t *testing.T) {
			t.Parallel()
			got := eachPage(t, f, []string{"/dns", "/apps/galerie/settings", "/members", "/settings/general", "/settings/backups", "/platform"}, browseOpts{Light: light}, `
				const bad = [];
				for (const a of document.querySelectorAll("main a[href]")) {
					if (![...a.parentElement.childNodes].some((n) => n.nodeType === 3 && /\p{L}/u.test(n.data))) continue;
					out.looked = Number(out.looked || 0) + 1;
					if (!getComputedStyle(a).textDecorationLine.includes("underline")) bad.push(a.textContent.trim() + " has no underline");
				}
				return bad;`)
			if got.Out["looked"] == "" {
				t.Error("no page had a link in its text: the test looked at nothing")
			}
		})
	}
}

// Where the computer forces its own colours, the entry, the tab, the filter
// and the theme that are chosen still look different from the others.
func TestBrowserChosenWithForcedColours(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, light := range []bool{false, true} {
		t.Run(fmt.Sprintf("light %t", light), func(t *testing.T) {
			t.Parallel()
			eachPage(t, f, []string{"/apps/galerie/logs", "/settings/general"}, browseOpts{Light: light, ForcedColours: true}, `
				const bad = [];
				const lum = (colour) => (colour.match(/[\d.]+/g) || []).slice(0, 3).map((v) => v / 255).map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
					.reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);
				const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
				document.querySelector('form[action="/theme"]').closest("details").open = true;
				const kinds = [[".nav-item", '[aria-current="page"]'], ['form[action="/theme"] button', '[aria-pressed="true"]'],
					location.pathname.startsWith("/apps") ? [".log-filter", ".log-filter-on"] : [".tab", '[aria-current="page"]']];
				const canvas = getComputedStyle(document.body).backgroundColor;
				for (const [kind, chosen] of kinds) {
					const on = document.querySelector(kind + chosen), off = document.querySelector(kind + ":not(" + chosen + ")");
					if (!on || !off) { bad.push(kind + ": none to compare"); continue; }
					const s = getComputedStyle(on);
					if (s.backgroundColor === getComputedStyle(off).backgroundColor || ratio(s.backgroundColor, canvas) < 3) bad.push(kind + " looks like the others");
					if (ratio(s.color, s.backgroundColor) < 4.5) bad.push(kind + " cannot be read: " + s.color + " on " + s.backgroundColor);
				}
				return bad;`)
		})
	}
}

// Escape closes an open menu and gives its button the focus, unless the
// person has moved on to something else.
func TestBrowserMenuEscape(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)
	got := browse(t, f, c, "/apps", browseOpts{Script: `
		const menu = document.querySelector("main .row-menu");
		if (!menu) throw new Error("/apps has no Actions menu");
		const button = menu.querySelector("summary");
		const escape = (from) => from.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
		const item = menu.querySelector(".menu-list button, .menu-list a");
		button.click();
		item.focus();
		out.opened = menu.open && document.activeElement === item;
		escape(item);
		out.closed = !menu.open;
		out.focus = document.activeElement === button;
		button.click();
		button.blur();
		escape(document.body);
		out.fromPage = !menu.open && document.activeElement === button;
		menu.open = true;
		const other = document.querySelector(".nav-item");
		other.focus();
		escape(other);
		out.elsewhere = !menu.open && document.activeElement === other;`})
	wantOut(t, got, map[string]string{"opened": "true", "closed": "true", "focus": "true", "fromPage": "true", "elsewhere": "true"})
}

// A table scrolled to a row's Actions stays where it is as the menu opens, at
// any width, and the whole menu can be reached. A table that fits does not
// grow for it.
func TestBrowserRowMenuKeepsTheTable(t *testing.T) {
	t.Parallel()
	f := wideTable(t)
	for _, tc := range []struct {
		width int
		wide  bool
	}{{390, true}, {920, true}, {1280, false}} {
		t.Run(fmt.Sprint(tc.width), func(t *testing.T) {
			t.Parallel()
			got := browse(t, f.uiFixture, f.client, "/tokens", browseOpts{Width: tc.width, Script: `
				const button = document.querySelector(".tbl .row-menu > summary");
				const box = button.closest(".table-wrap, .panel");
				const height = box.offsetHeight;
				box.scrollLeft = 9999;
				const scrolled = box.scrollLeft, left = button.getBoundingClientRect().left;
				out.wide = scrolled > 0;
				button.click();
				await t.until(() => button.parentElement.open);
				const list = button.parentElement.querySelector(".menu-list").getBoundingClientRect();
				const hit = document.elementFromPoint(list.left + 8, list.bottom - 8);
				out.stays = box.scrollLeft === scrolled && Math.abs(button.getBoundingClientRect().left - left) < 1;
				out.reached = !!hit && button.parentElement.contains(hit);
				out.grew = box.offsetHeight > height;`})
			wantOut(t, got, map[string]string{"wide": fmt.Sprint(tc.wide), "stays": "true", "reached": "true", "grew": fmt.Sprint(tc.wide)})
		})
	}
}

// On a phone every menu of the top bar and of a page's head opens within the
// window.
func TestBrowserMenusFitThePhone(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := eachPage(t, f, browserPages, browseOpts{Width: 390}, `
		const bad = [];
		for (const menu of document.querySelectorAll(".topbar .menu, .page-head-row .menu")) {
			menu.open = true;
			const r = menu.querySelector(".menu-list").getBoundingClientRect();
			out.menus = Number(out.menus || 0) + 1;
			if (r.width < 100 || r.left < 0 || r.right > innerWidth) bad.push(menu.querySelector("summary").textContent.trim() + " opens from " + r.left + " to " + r.right);
			menu.open = false;
		}
		return bad;`)
	if n := got.Out["menus"]; len(n) < 2 {
		t.Errorf("looked at %q menus: too few", n)
	}
}

// What stands in the Overview's email panel and first-run list keeps clear of
// the panel's edges, and buttons beside each other are equally high.
func TestBrowserOverviewPanels(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, width := range []int{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := browse(t, f.uiFixture, f.client, "/", browseOpts{Width: width, Script: `
				const bad = [];
				const email = document.querySelector('[aria-labelledby="email-prompt-h"]'), list = document.querySelector(".checklist");
				out.done = !!list.querySelector("#checklist-done");
				const look = () => {
					for (const panel of [email, list]) {
						const p = panel.getBoundingClientRect();
						for (const e of panel.querySelectorAll(".btn, .badge, summary, b, p")) {
							if (!e.checkVisibility()) continue;
							const range = document.createRange();
							range.selectNodeContents(e);
							const r = (e.matches(".btn, .badge") ? e : range).getBoundingClientRect();
							const gap = Math.min(r.left - p.left, p.right - r.right, r.top - p.top, p.bottom - r.bottom);
							if (gap < 8) bad.push(e.textContent.trim() + " is " + gap + " px from the edge");
						}
					}
				};
				look();
				list.querySelectorAll("details").forEach((d) => { d.open = true; });
				look();
				out.bad = bad.join("; ");
				out.heights = new Set([...email.querySelectorAll(".btn")].map((b) => b.offsetHeight)).size;`})
			wantOut(t, got, map[string]string{"done": "true", "bad": "", "heights": "1"})
		})
	}
}

// On a short window the sidebar shows the entry of the page it is on, and the
// page itself has not moved.
func TestBrowserActiveEntryInView(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, width := range []int{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := eachPage(t, f, []string{"/platform/audit", "/apps/galerie/audit", "/tokens", "/"}, browseOpts{Width: width, Height: 360}, `
				const nav = document.querySelector(".nav"), e = nav.querySelector('[aria-current="page"]');
				const n = nav.getBoundingClientRect(), r = e.getBoundingClientRect();
				const bad = [];
				if (nav.scrollTop > 0) out.scrolled = true;
				if (r.top < n.top || r.bottom > n.bottom) bad.push(e.textContent.trim() + " is at " + r.top + " to " + r.bottom + ", the list at " + n.top + " to " + n.bottom);
				if (scrollY !== 0) bad.push("the page moved to " + scrollY);
				if (location.pathname === "/" && nav.scrollTop !== 0) bad.push("the list moved for an entry in view");
				return bad;`)
			wantOut(t, got, map[string]string{"scrolled": "true"})
		})
	}
}

// What tells a control's state has a contrast of 3:1, in both themes and with
// the computer's own colours.
func TestBrowserControlStates(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	c := f.signIn(t)
	for _, tc := range []struct {
		name          string
		light, forced bool
	}{{"dark", false, false}, {"light", true, false}, {"forced, dark", false, true}, {"forced, light", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := browse(t, f, c, "/apps", browseOpts{Light: tc.light, ForcedColours: tc.forced, ReducedMotion: true, Script: `
				const panel = document.createElement("section");
				panel.className = "panel";
				panel.innerHTML = '<label class="check"><input type="checkbox" checked id="tick"><input type="radio" checked id="radio"><input type="radio" id="radio-off"></label>' +
					'<label class="switch"><input type="checkbox" checked id="on"></label><label class="switch"><input type="checkbox" id="off"></label>' +
					'<div class="bar"><i id="fill"></i></div>';
				document.querySelector("main").append(panel);
				const style = (e, pseudo) => getComputedStyle(typeof e === "string" ? document.getElementById(e) : e, pseudo);
				const pen = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
				// seen is what colours, each painted over the one before, come to on the panel.
				const seen = (...colours) => {
					for (const colour of [style(panel).backgroundColor, ...colours]) { pen.fillStyle = colour; pen.fillRect(0, 0, 1, 1); }
					return [...pen.getImageData(0, 0, 1, 1).data].slice(0, 3);
				};
				const lum = (rgb) => rgb.map((v) => v / 255).map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);
				const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
				const want = (name, a, b) => { const r = ratio(a, b); out[name] = r >= 3 ? "ok" : r.toFixed(2) + " of " + a + " on " + b; };
				const ground = (id, pseudo) => style(id, pseudo).backgroundColor;
				out.forced = matchMedia("(forced-colors: active)").matches;
				want("tick", seen(ground("tick"), style("tick", "::after").borderRightColor), seen(ground("tick")));
				for (const id of ["on", "off"]) {
					want("knob " + id, seen(ground(id), ground(id, "::after")), seen(ground(id)));
					want("border " + id, seen(style(id).borderTopColor), seen());
				}
				out["knob moves"] = style("on", "::after").transform !== style("off", "::after").transform;
				// A ring of the ground's colour, then the dot: two inset shadows.
				const shadows = style("radio").boxShadow.match(/(?:rgba?|color|oklab)\([^)]*\)/g) || [];
				out["radio has a dot"] = shadows.length;
				want("radio", seen(ground("radio"), shadows[1] || "transparent"), seen(ground("radio")));
				out["radio off"] = style("radio-off").boxShadow;
				const bar = document.querySelector("main .bar");
				want("bar", seen(ground("fill")), seen());
				want("bar on its track", seen(ground(bar), ground("fill")), seen(ground(bar)));
				out.track = matchMedia("(forced-colors: active)").matches ? style(bar).borderTopWidth !== "0px" : true;`})
			wantOut(t, got, map[string]string{
				"forced": fmt.Sprint(tc.forced), "tick": "ok", "knob on": "ok", "knob off": "ok", "border on": "ok", "border off": "ok",
				"knob moves": "true", "radio has a dot": "2", "radio": "ok", "radio off": "none", "bar": "ok", "bar on its track": "ok", "track": "true",
			})
		})
	}
}

// Buttons read as they are written, and one with a long name in it stays in
// its dialog or panel on a phone.
func TestBrowserButtonLabels(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/env", browseOpts{Width: 390, Script: `
		const styles = [...document.querySelectorAll(".btn, .menu-item, .link")].map((e) => getComputedStyle(e));
		out.case = [...new Set(styles.map((s) => s.textTransform))].join();
		out.font = [...new Set(styles.map((s) => s.fontFamily.split(",")[0].replaceAll('"', "")))].join();
		const long = "Move " + "a-long-app-name-of-thirty-chars" + " to " + "a-long-organisation-name-of-40-characters" + " as " + "another-app-name-of-thirty-char";
		const bad = [];
		const dialog = document.querySelector("dialog:has(.modal-actions .btn-primary)");
		dialog.showModal();
		const form = document.createElement("section");
		form.className = "panel";
		form.innerHTML = '<form class="action-form"><button type="button" class="btn">x</button></form>';
		document.querySelector("main").append(form);
		for (const [box, b] of [[dialog, dialog.querySelector(".modal-actions .btn-primary")], [form, form.querySelector(".btn")]]) {
			b.textContent = long;
			const p = box.getBoundingClientRect(), r = b.getBoundingClientRect();
			if (r.left < p.left || r.right > p.right || b.scrollWidth > b.clientWidth) bad.push(box.tagName + ": " + r.left + " to " + r.right + " in " + p.left + " to " + p.right);
		}
		const cancel = dialog.querySelector("[data-close-dialog]");
		if (cancel.offsetHeight > 40) bad.push("Cancel is broken over lines");
		out.bad = bad.join("; ");`})
	wantOut(t, got, map[string]string{"case": "none", "font": "Inter", "bad": ""})
}

// The messages a failed request shows.
const (
	toastError     = "Something went wrong. Reload to see whether it was saved."
	toastForbidden = "You can't do that, or your session changed. Reload the page."
	toastNoAnswer  = "SheerGlass didn't answer. It may still have done it: check the connection, then reload."
)

// failing makes SheerGlass's answer to a POST the one t.server(name) chose
// last.
func failing(o browseOpts) browseOpts {
	type answer struct {
		status      int
		kind, body  string
		header, val string
	}
	const text, page = "text/plain; charset=utf-8", "text/html; charset=utf-8"
	var next atomic.Value
	next.Store("500")
	answers := map[string]answer{
		"500":          {status: 500, kind: text, body: "internal error (error 1f in the server's log)"},
		"403":          {status: 403, kind: text, body: "forbidden: missing or invalid CSRF token or Origin"},
		"422":          {status: 422, kind: text, body: "name is taken\n"},
		"404":          {status: 404, kind: text, body: "no such app"},
		"300":          {status: 422, kind: text, body: strings.Repeat("a word ", 42) + "at 300"},
		"301":          {status: 422, kind: text, body: strings.Repeat("a word ", 42) + "at 301."},
		"long":         {status: 422, kind: text, body: strings.Repeat("x", 5000)},
		"empty":        {status: 422, kind: text, body: " \n"},
		"page":         {status: 422, kind: page, body: "<p>name is taken</p>"},
		"markup":       {status: 422, kind: text, body: `<img src=x onerror="window.ran = true">`},
		"secret":       {status: 422, kind: text, body: "the value hunter2-typed is refused"},
		"unknown":      {status: 404, kind: text, body: "404 page not found\n"}, // Go's own
		"notthere":     {status: 422, kind: page, body: `<div class="banner"><span class="badge">Refused</span><div class="banner-text">name is taken</div></div>`, header: "HX-Retarget", val: "#not-on-this-page"},
		"behind":       {status: 200, kind: page, body: `<div role="status"><p class="panel-note">It was set. Reload the page to see it.</p></div>`, header: "HX-Retarget", val: "#main"},
		"behindspaces": {status: 400, kind: page, body: `<div class="banner-text">the value two  spaces  typed is refused</div>`, header: "HX-Retarget", val: "#main"},
		"behindtyped":  {status: 400, kind: page, body: `<div class="banner-text">the value hunter2-typed is refused</div>`, header: "HX-Retarget", val: "#main"},
		"elsewhere":    {status: 422, kind: page, body: "<p id=\"put\">name is taken</p>", header: "HX-Retarget", val: "#secrets-_platform-notice"},
	}
	o.Do = map[string]func(){}
	for name := range answers {
		o.Do[name] = func() { next.Store(name) }
	}
	o.Answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || r.URL.Path == "/theme" {
			return false
		}
		a := answers[next.Load().(string)]
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", a.kind)
		if a.header != "" {
			w.Header().Set(a.header, a.val)
			w.Header().Set("HX-Reswap", "innerHTML")
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
		return true
	}
	return o
}

// post is the script's functions that send the form of /secrets as a person
// does and read the messages shown.
const post = `
const form = document.querySelector("#secrets-_platform > form"), send = form && form.querySelector("button");
const region = document.querySelector("#toasts");
const toasts = () => [...region.children].map((e) => e.querySelector("[data-toast-text]").textContent);
const dismiss = () => region.querySelectorAll("[data-dismiss]").forEach((b) => b.click());
// ended resolves once the next request is over and what follows it has run.
const ended = () => new Promise((done) => document.addEventListener("htmx:afterOnLoad", () => setTimeout(() => setTimeout(done)), { once: true }));
const fill = () => {
  form.elements.name.value = "API_KEY";
  form.elements.value.value = "hunter2-typed";
};
const submit = async (answer) => {
  await t.server(answer);
  fill();
  send.focus();
  const over = ended();
  send.click();
  await over;
};
`

// A request that fails says why, in words: the server's own when it refused
// with a short plain text, else one of three sentences. Nothing of it becomes
// an element, and what was typed as a secret is never repeated.
func TestBrowserErrorToast(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/secrets", failing(browseOpts{Script: post + `
		out.before = toasts().length;
		for (const answer of ["500", "403", "422", "404", "300", "301", "long", "empty", "page", "markup", "secret", "unknown", "notthere"]) {
			await submit(answer);
			out[answer] = toasts().join(" | ");
			if (answer === "markup") out.elements = region.querySelectorAll("img").length + " " + window.ran;
			dismiss();
			out["after " + answer] = toasts().length;
		}
		await submit("elsewhere");
		out.elsewhere = !!document.querySelector("#put") && toasts().length === 0;
		await t.network("cut");
		fill();
		send.click();
		await t.until(() => toasts().length);
		out.cut = toasts().join(" | ");
		out.live = document.querySelector("[data-live-word]").textContent;`}))
	want := map[string]string{
		"before": "0", "500": toastError, "403": toastForbidden, "422": "name is taken", "404": "no such app",
		"300": strings.Repeat("a word ", 42) + "at 300", "301": toastError, "long": toastError, "empty": toastError, "page": toastError,
		"markup": `<img src=x onerror="window.ran = true">`, "elements": "0 undefined", "secret": toastError, "unknown": toastError, "notthere": "name is taken",
		"elsewhere": "true", "cut": toastNoAnswer, "live": "Offline",
	}
	for _, a := range []string{"500", "403", "422", "long", "markup"} {
		want["after "+a] = "0"
	}
	wantOut(t, got, want)
}

// The same failure again is one message, and different ones are at most
// three, the newest last.
func TestBrowserToastsDoNotPile(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/secrets", failing(browseOpts{Script: post + `
		for (let i = 0; i < 4; i++) await submit("500");
		out.same = toasts().length;
		await submit("422");
		await submit("500");
		out.again = toasts().map((s) => s.slice(0, 9)).join(" | ");
		await submit("403");
		await submit("404");
		out.many = toasts().map((s) => s.slice(0, 9)).join(" | ");`}))
	wantOut(t, got, map[string]string{"same": "1", "again": "name is t | Something", "many": "Something | You can't | no such a"})
}

// What the page asks by itself, as the Updates page does while the box
// restarts into a release, fails without a message: nobody pressed anything.
func TestBrowserNoToastForAPoll(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/secrets", browseOpts{Script: post + `
		const poll = document.createElement("div");
		poll.setAttribute("hx-get", "/settings/updates/status");
		poll.setAttribute("hx-trigger", "every 10ms");
		let failed = 0;
		document.addEventListener("htmx:sendError", () => { failed++; });
		await t.network("cut");
		document.querySelector("main").append(poll);
		htmx.process(poll);
		await t.until(() => failed > 1);
		out.toasts = toasts().length;
		out.live = document.querySelector("[data-live-word]").textContent;`})
	wantOut(t, got, map[string]string{"toasts": "0", "live": "Offline"})
}

// A message never keeps a person from a button: what they pressed is in view
// beside it, whatever takes the focus comes clear of it, and at the page's
// end nothing is left under it. The keyboard reaches Dismiss, which gives the
// focus back.
func TestBrowserToastCoversNothing(t *testing.T) {
	t.Parallel()
	f := wideTable(t)
	for _, width := range []int{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := browse(t, f.uiFixture, f.client, "/secrets", failing(browseOpts{Width: width, Height: 500, Script: post + `
				const free = (e) => {
					const r = e.getBoundingClientRect(), hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
					return r.top >= 0 && r.bottom <= region.getBoundingClientRect().top && !!hit && e.contains(hit);
				};
				const bottom = () => scrollTo(0, document.documentElement.scrollHeight);
				const extra = document.createElement("section");
				extra.innerHTML = '<button type="button" class="btn">One more</button>'.repeat(30);
				extra.className = "panel";
				document.querySelector("main").append(extra);
				// The pressed button stands at the window's edge, where the message comes.
				fill();
				await t.server("300");
				scrollBy(0, send.getBoundingClientRect().bottom - innerHeight + 2);
				send.focus({ preventScroll: true });
				const over = ended();
				send.click();
				await over;
				const r = region.getBoundingClientRect();
				out.shown = r.height > 30 && r.height <= innerHeight / 2 && r.left >= 0 && r.right <= innerWidth && Math.abs(r.bottom - innerHeight) < 1;
				out.pressed = free(send);
				out.focus = document.activeElement === send;
				const bad = [];
				const reach = [...document.querySelectorAll("main a[href], main button, main input:not([type=hidden]), main summary")].filter((e) => e.checkVisibility());
				for (const e of reach) {
					scrollTo(0, 0);
					e.focus();
					if (!free(e)) bad.push(e.textContent.trim() || e.name);
				}
				out.covered = bad.join(", ");
				out.reach = reach.length > 30;
				bottom();
				out.end = free(extra.lastElementChild);
				const button = region.querySelector("[data-dismiss]");
				button.focus();
				const b = button.getBoundingClientRect();
				out.target = document.activeElement === button && b.width >= 24 && b.height >= 24 && b.right <= innerWidth;
				button.click();
				out.gone = toasts().length === 0 && region.offsetHeight === 0;
				out.back = document.activeElement === send;
				out.wide = document.documentElement.scrollWidth > innerWidth;`}))
			wantOut(t, got, map[string]string{"shown": "true", "pressed": "true", "focus": "true", "covered": "", "reach": "true",
				"end": "true", "target": "true", "gone": "true", "back": "true", "wide": "false"})
		})
	}
}

// Over an open dialog everything else on the page is out of reach, so the
// message is in the dialog, clear of its buttons, and stays when it closes.
func TestBrowserToastInADialog(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, height := range []int{800, 360} {
		t.Run(fmt.Sprint(height), func(t *testing.T) {
			t.Parallel()
			got := browse(t, f.uiFixture, f.client, "/apps/galerie/settings", failing(browseOpts{Width: 390, Height: height, Script: post + `
				const dialog = document.querySelector("#app-rename"), rename = dialog.querySelector("#app-rename-submit");
				document.querySelector('[data-open-dialog="app-rename"]').click();
				await t.until(() => dialog.open && dialog.contains(region));
				out.moved = true;
				dialog.querySelector('[name="name"]').value = "shop";
				await t.server("422");
				rename.focus();
				const over = ended();
				rename.click();
				await over;
				out.text = toasts().join(" | ");
				const b = region.querySelector("[data-dismiss]").getBoundingClientRect();
				const hit = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
				out.reached = !!hit && region.contains(hit);
				const r = rename.getBoundingClientRect();
				out.clear = r.bottom <= region.getBoundingClientRect().top && r.top >= dialog.getBoundingClientRect().top;
				dialog.close();
				await t.until(() => !dialog.contains(region));
				out.after = toasts().join(" | ") + ", " + region.checkVisibility() + ", " + region.parentElement.className;
				// A dialog that an answer takes away gives the region back too.
				document.querySelector('[data-open-dialog="app-rename"]').click();
				await t.until(() => dialog.contains(region));
				dialog.remove();
				document.dispatchEvent(new CustomEvent("htmx:afterSettle", { detail: {} }));
				out.removed = region.isConnected && toasts().length === 1;`}))
			wantOut(t, got, map[string]string{"moved": "true", "text": "name is taken", "reached": "true", "clear": "true",
				"after": "name is taken, true, shell-main", "removed": "true"})
		})
	}
}

// A message can be read in both themes and with the computer's own colours,
// and nothing of the page shows through it.
func TestBrowserToastReadable(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, tc := range []struct {
		name          string
		light, forced bool
	}{{"dark", false, false}, {"light", true, false}, {"forced, dark", false, true}, {"forced, light", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := browse(t, f.uiFixture, f.client, "/secrets", failing(browseOpts{Light: tc.light, ForcedColours: tc.forced, Width: 390, Script: post + `
				await submit("500");
				const toast = region.firstElementChild, style = getComputedStyle(toast);
				const pen = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
				const seen = (...colours) => {
					pen.clearRect(0, 0, 1, 1);
					for (const colour of colours) { pen.fillStyle = colour; pen.fillRect(0, 0, 1, 1); }
					return [...pen.getImageData(0, 0, 1, 1).data];
				};
				const lum = (rgb) => rgb.slice(0, 3).map((v) => v / 255).map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);
				const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
				const ground = style.backgroundColor;
				out.solid = seen(ground)[3] === 255 && style.backgroundImage === "none";
				const bad = [];
				const badge = toast.querySelector(".badge"), button = toast.querySelector(".btn");
				for (const [name, e, on] of [["text", toast.querySelector("[data-toast-text]"), []], ["badge", badge, [getComputedStyle(badge).backgroundColor]],
					["button", button, [getComputedStyle(button).backgroundColor]]]) {
					const r = ratio(seen(ground, ...on, getComputedStyle(e).color), seen(ground, ...on));
					if (r < 4.5) bad.push(name + " " + r.toFixed(2));
				}
				out.bad = bad.join("; ");
				out.word = badge.textContent.trim() + " " + !!badge.querySelector("svg");
				out.edge = style.borderTopWidth !== "0px";`}))
			wantOut(t, got, map[string]string{"solid": "true", "bad": "", "word": "Failed true", "edge": "true"})
		})
	}
}

// A failure is told also when the button that was pressed, and the form
// around it, have been replaced meanwhile, as the Overview's stream does.
func TestBrowserToastWithoutTheButton(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, tc := range []struct{ name, text, live string }{{"refused", toastError, "Live"}, {"cut", toastNoAnswer, "Offline"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gone, came := make(chan struct{}), make(chan struct{})
			var first sync.Once // a browser may send a request again whose connection was cut
			got := browse(t, f.uiFixture, f.client, "/secrets", browseOpts{
				Do: map[string]func(){"came": func() { <-came }, "answer": func() { close(gone) }},
				Answer: func(w http.ResponseWriter, r *http.Request) bool {
					if r.Method != http.MethodPost {
						return false
					}
					_, _ = io.Copy(io.Discard, r.Body)
					first.Do(func() { close(came) })
					<-gone
					if tc.name == "cut" {
						panic(http.ErrAbortHandler)
					}
					http.Error(w, "internal error", http.StatusInternalServerError)
					return true
				},
				Script: post + `
					send.id = "send-it";
					fill();
					send.focus();
					send.click();
					await t.server("came");
					const section = document.querySelector("#secrets-_platform"), fresh = section.cloneNode(true);
					fresh.querySelector("#send-it").disabled = false;
					section.replaceWith(fresh);
					await t.server("answer");
					await t.until(() => toasts().length);
					out.text = toasts().join(" | ");
					out.live = document.querySelector("[data-live-word]").textContent;
					out.focus = document.activeElement === fresh.querySelector("#send-it");`})
			wantOut(t, got, map[string]string{"text": tc.text, "live": tc.live, "focus": "true"})
		})
	}
}

// refusedForms opens every dialog of a page whose form htmx sends, sends the
// form without what it needs, and looks for the server's own refusal in the
// dialog: behind it nobody would see it.
const refusedForms = `
	const bad = [];
	for (const dialog of document.querySelectorAll("dialog:has(form[hx-post])")) {
		const form = dialog.querySelector("form[hx-post]"), region = document.querySelector("#toasts");
		form.noValidate = true;
		form.querySelectorAll("input:not([name=csrf]):not([name=name]):not([name=app])").forEach((e) => {
			if (/checkbox|radio/.test(e.type)) e.checked = false;
			else e.value = e.name === "resource" ? "no-such-resource" : "";
		});
		const button = form.querySelector('button[type="submit"]'), answer = {};
		button.addEventListener("click", () => { out.sent = Number(out.sent || 0) + 1; });
		form.addEventListener("htmx:beforeRequest", (e) => e.detail.xhr.addEventListener("load", (l) => { answer.status = l.target.status; answer.to = l.target.getResponseHeader("HX-Retarget"); }));
		dialog.showModal();
		await t.until(() => dialog.contains(region));
		button.click();
		await t.until(() => answer.status);
		await new Promise((done) => setTimeout(done));
		const name = dialog.id + " (" + answer.status + " to " + answer.to + ")";
		if (answer.status < 400) bad.push(name + " was not refused");
		else if (!dialog.open) bad.push(name + " closed");
		else {
			const place = document.querySelector(answer.to);
			const shown = region.children.length === 1 ? region.querySelector("[data-toast-text]").textContent : "";
			if (dialog.contains(place) ? !place.textContent.trim() : !shown) bad.push(name + " says nothing in the dialog");
			if (!dialog.contains(place)) {
				out.behind = Number(out.behind || 0) + 1;
				if (/^Something went|\s{2}/.test(shown)) bad.push(name + " says: " + shown);
				if (region.textContent.includes("RefusedRefused")) bad.push(name + " repeats its badge");
			}
			if (dialog.id.includes("SESSION_SECRET")) out.rotate = shown;
		}
		region.querySelectorAll("[data-dismiss]").forEach((b) => b.click());
		dialog.close();
		await t.until(() => !dialog.contains(region));
	}
	return bad;`

// A refusal never lands behind the dialog that asked, for every form in one.
func TestBrowserRefusalInItsDialog(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	// A list set in the dashboard: the Domains page has every access dialog.
	secondDeployment(t, f)
	if _, err := f.svc.SetAccess(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", "caddy", officeList); err != nil {
		t.Fatal(err)
	}
	got := eachPage(t, f, []string{"/apps/galerie/env", "/apps/galerie/domains", "/apps/galerie/backups", "/apps/galerie/runs", "/apps/galerie/settings", "/backups", "/secrets"},
		browseOpts{}, refusedForms)
	wantOut(t, got, map[string]string{"rotate": "secret value is empty"})
	if n := got.Out["behind"]; n == "" || n == "1" {
		t.Errorf("%q refusals were for a place behind the dialog: too few", n)
	}
}

// Who may reach a service is changed in its dialog: a refused list says why
// there, the preview shows what the change closes before it is confirmed,
// and a change made from a list somebody replaced meanwhile is refused there
// too, in the server's words.
func TestBrowserAccessDialog(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	secondDeployment(t, f)
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/domains", browseOpts{
		Do: map[string]func(){"replace": func() {
			if _, err := f.svc.SetAccess(context.Background(), owner, "galerie", "caddy", api.ServiceAccessRequest{
				Allow: []api.AccessEntry{{IPs: []string{"192.0.2.0/24"}}}}); err != nil {
				t.Errorf("replace: %v", err)
			}
		}},
		Script: `
		const open = async () => {
			const dialog = document.querySelector("#access-caddy-dialog");
			document.querySelector('[data-open-dialog="access-caddy-dialog"]').click();
			await t.until(() => dialog.open);
			return dialog;
		};
		// settled resolves once the next answer is in and htmx has wired it.
		const settled = () => new Promise((done) => document.addEventListener("htmx:afterSettle", () => setTimeout(done), { once: true }));
		const preview = async (dialog, entries) => {
			const plan = dialog.querySelector("#access-caddy-plan"), over = settled();
			dialog.querySelector('textarea[name="entries"]').value = entries;
			dialog.querySelector("#access-caddy-preview").click();
			await over;
			return plan;
		};
		// A form sent without htmx loads another page: it says which.
		if (visit > 1) { out.left = location.pathname; return; }
		let dialog = await open();
		let plan = await preview(dialog, "ips=10.0.0.1/8");
		out.refused = dialog.open + ", " + plan.textContent.includes("has host bits set: write 10.0.0.1/32 for that one address, or 10.0.0.0/8 for the whole range");
		plan = await preview(dialog, "ips=203.0.113.0/24");
		out.closes = plan.textContent.includes("It closes:") + ", " + [...plan.querySelectorAll("code.given")].map((e) => e.textContent).join(" ");
		plan.querySelector('input[name="confirm"]').checked = true;
		const changed = settled();
		plan.querySelector("#access-caddy-apply").click();
		await changed;
		out.gone = !document.contains(dialog);
		const panel = document.querySelector("#domains-panel");
		out.limited = panel.textContent.includes("Limited") && panel.textContent.includes("ips=203.0.113.0/24");
		out.offered = !!document.querySelector("#access-caddy-open-dialog") && !!document.querySelector("#access-caddy-clear-dialog");
		// Somebody else changes the list between the preview and the confirmation.
		dialog = await open();
		plan = await preview(dialog, "ips=198.51.100.0/24");
		await t.server("replace");
		plan.querySelector('input[name="confirm"]').checked = true;
		plan.querySelector("#access-caddy-apply").click();
		const notice = plan.querySelector("#access-caddy-notice");
		await t.until(() => notice.textContent.trim() !== "");
		out.meanwhile = dialog.open + ", " + notice.textContent.includes("was changed meanwhile, so nothing was changed");`})
	wantOut(t, got, map[string]string{"refused": "true, true", "closes": "true, 203.0.113.0/24", "limited": "true", "offered": "true",
		"meanwhile": "true, true", "left": "", "gone": "true"})
	if a := accessOf(t, f); len(a.Allow) != 1 || a.Allow[0].IPs[0] != "192.0.2.0/24" {
		t.Errorf("after the refused change: %+v", a)
	}
}

// Opening to everybody and going back to the file's list, each confirmed
// from a list somebody replaced meanwhile, are refused in their own
// dialogs, in the server's words, and change nothing.
func TestBrowserAccessRefusedInItsDialog(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	secondDeployment(t, f)
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)
	if _, err := f.svc.SetAccess(context.Background(), owner, "galerie", "caddy", officeList); err != nil {
		t.Fatal(err)
	}
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/domains", browseOpts{
		Do: map[string]func(){"replace": func() {
			if _, err := f.svc.SetAccess(context.Background(), owner, "galerie", "caddy", api.ServiceAccessRequest{
				Allow: []api.AccessEntry{{IPs: []string{"192.0.2.0/24"}}}}); err != nil {
				t.Errorf("replace: %v", err)
			}
		}},
		Script: `
		// A form sent without htmx loads another page: it says which.
		if (visit > 1) { out.left = location.pathname; return; }
		const refused = async (kind) => {
			const dialog = document.querySelector("#access-caddy-" + kind + "-dialog");
			document.querySelector('[data-open-dialog="access-caddy-' + kind + '-dialog"]').click();
			await t.until(() => dialog.open);
			dialog.querySelector('input[name="confirm"]').checked = true;
			const notice = dialog.querySelector("#access-caddy-" + kind + "-notice");
			dialog.querySelector("#access-caddy-" + kind).click();
			await t.until(() => notice.textContent.trim() !== "");
			const said = dialog.open + ", " + notice.textContent.includes("was changed meanwhile, so nothing was changed");
			dialog.close();
			return said;
		};
		await t.server("replace");
		out.open = await refused("open");
		out.clear = await refused("clear");`})
	wantOut(t, got, map[string]string{"open": "true, true", "clear": "true, true", "left": ""})
	if a := accessOf(t, f); !a.Overridden || len(a.Allow) != 1 || a.Allow[0].IPs[0] != "192.0.2.0/24" {
		t.Errorf("after the refused changes: %+v", a)
	}
}

// An answer for a place behind the dialog that went well says so too, not as
// a failure; and what was typed as a secret is not repeated there either.
func TestBrowserAnswerBehindADialog(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/env", failing(browseOpts{Script: post + `
		const dialog = document.querySelector('dialog:has(form[hx-post] input[type="password"])');
		dialog.showModal();
		await t.until(() => dialog.contains(region));
		const press = async (answer, typed = "hunter2-typed") => {
			await t.server(answer);
			dialog.querySelector('input[type="password"]').value = typed;
			const over = ended();
			dialog.querySelector('button[type="submit"]').click();
			await over;
			const said = [...region.children].map((e) => e.querySelector(".badge").textContent.trim() + ": " + e.querySelector("[data-toast-text]").textContent).join(" | ");
			dismiss();
			return said;
		};
		out.well = await press("behind");
		out.typed = await press("behindtyped");
		out.spaces = await press("behindspaces", "two  spaces  typed");
		out.main = !!document.querySelector("main h1");`}))
	wantOut(t, got, map[string]string{"well": "Done: It was set. Reload the page to see it.", "typed": "Failed: " + toastError, "spaces": "Failed: " + toastError, "main": "true"})
}

// Dismiss leaves the focus where the person is, unless that is the message.
func TestBrowserDismissKeepsTheFocus(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/secrets", failing(browseOpts{Script: post + `
		const field = form.elements.name;
		await submit("500");
		field.focus();
		const button = region.querySelector("[data-dismiss]");
		// A mouse's press would move the focus to the button.
		out.press = button.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true }));
		button.click();
		out.mouse = document.activeElement === field;
		await submit("500");
		field.focus();
		region.querySelector("[data-dismiss]").focus();
		region.querySelector("[data-dismiss]").click();
		out.keyboard = document.activeElement === send;`}))
	wantOut(t, got, map[string]string{"press": "false", "mouse": "true", "keyboard": "true"})
}

// agoClock is a clock that only the script moves, five years ahead of the
// server's, and what the page asks to be run again and again.
const agoClock = `
	window.passed = 0;
	const ahead = Date.now() + 5 * 365 * 86400000;
	Date.now = () => ahead + window.passed;
	performance.now = () => 1000 + window.passed;
	window.repeated = [];
	const realInterval = window.setInterval;
	window.setInterval = (run, ms) => { window.repeated.push({ run, ms }); return realInterval(() => {}, 1e9); };
`

// app.js words a time as the server does, whatever the person's clock says,
// and goes on doing so each minute and when the page is looked at again.
func TestBrowserAgo(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	table, err := os.ReadFile("components/testdata/ago.json")
	if err != nil {
		t.Fatal(err)
	}
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/deployments", browseOpts{Early: agoClock, Script: `
		const table = ` + string(table) + `;
		const box = document.createElement("div");
		document.querySelector("main").append(box);
		const add = (ago, age = 0) => {
			const e = document.createElement("time");
			e.dateTime = new Date(Date.parse(table.now) - ago * 1000).toISOString().replace(".000", "");
			e.setAttribute("data-ago", ago - age);
			e.textContent = "not yet";
			box.append(e);
			return e;
		};
		const bad = [];
		// Each as it comes, and each a day younger when it came.
		const now = table.cases.map((c) => [add(c.ago), c]), later = table.cases.map((c) => [add(c.ago, 86400), c]);
		htmx.trigger(box, "htmx:load", { elt: box });
		for (const [e, c] of now) if (e.textContent !== c.want) bad.push(c.ago + " s: " + e.textContent + ", want " + c.want);
		passed += 86400000;
		const minute = repeated.filter((r) => r.ms === 60000);
		out.minute = minute.length; // the ages, and the figures of a page that has some
		// One that grows 30 days old has its exact time once, like the server's.
		const old = add(2592000, 86400), exactly = document.createElement("span");
		old.textContent = "29 days ago";
		exactly.className = "time-exact";
		exactly.textContent = "2026-11-15 14:20 UTC";
		const cell = document.createElement("div");
		cell.append(old, exactly);
		box.append(cell);
		htmx.trigger(box, "htmx:load", { elt: box });
		passed += 86400000;
		minute.forEach((r) => r.run());
		out.old = cell.textContent;
		passed -= 86400000;
		minute.forEach((r) => r.run());
		for (const [e, c] of later) if (e.textContent !== c.want) bad.push("a day later, " + c.ago + " s: " + e.textContent + ", want " + c.want);
		out.bad = bad.join("; ");
		const one = now[0][0];
		out.day = one.textContent;
		passed += 86400000;
		document.dispatchEvent(new Event("visibilitychange"));
		out.back = one.textContent;
		// A clock set back does not make it younger.
		passed -= 3 * 86400000;
		performance.now = () => 1000 + 2 * 86400000;
		minute.forEach((r) => r.run());
		out.setBack = one.textContent;
		// A word that stays is not written again.
		let changes = 0;
		new MutationObserver((m) => { changes += m.length; }).observe(box, { subtree: true, childList: true, characterData: true });
		minute.forEach((r) => r.run());
		await new Promise((done) => setTimeout(done));
		out.changes = changes;
		// On the page itself nothing announces the change, and the exact time shows.
		const real = document.querySelector("#deployments time[data-ago]");
		out.announced = !!real.closest("[aria-live], [role=status], [role=alert], [role=log]");
		const exact = real.parentElement.querySelector(".time-exact");
		out.exact = exact.checkVisibility() && /^\d{4}-\d\d-\d\d \d\d:\d\d UTC$/.test(exact.textContent);`})
	wantOut(t, got, map[string]string{"minute": "2", "bad": "", "old": "2026-11-15 14:20 UTC", "day": "yesterday", "back": "2 days ago", "setBack": "2 days ago",
		"announced": "false", "changes": "0", "exact": "true"})
}

// On paper "18 min ago" says nothing: the exact time stands alone.
func TestBrowserPrintedTime(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/deployments", browseOpts{Print: true, Script: `
		const ago = document.querySelector("#deployments time[data-ago]");
		out.print = matchMedia("print").matches;
		out.ago = ago.checkVisibility();
		out.exact = ago.parentElement.querySelector(".time-exact").checkVisibility();`})
	wantOut(t, got, map[string]string{"print": "true", "ago": "false", "exact": "true"})
}

// A list of names and values keeps clear of its panel's edges, and a name
// stands beside its value where there is room.
func TestBrowserNamesAndValues(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	for _, width := range []int{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			eachPage(t, f, []string{"/account", "/settings/updates"}, browseOpts{Width: width}, `
				const bad = [], lists = document.querySelectorAll("dl.kv");
				if (!lists.length) bad.push("has no list");
				for (const list of lists) {
					const p = list.closest(".panel").getBoundingClientRect();
					for (const e of list.querySelectorAll("dt, dd")) {
						const range = document.createRange();
						range.selectNodeContents(e);
						const r = range.getBoundingClientRect();
						if (r.width && Math.min(r.left - p.left, p.right - r.right, p.bottom - r.bottom) < 8) bad.push(e.textContent.trim() + " is at the edge");
					}
					const dt = list.querySelector("dt").getBoundingClientRect(), dd = list.querySelector("dd").getBoundingClientRect();
					if (dd.left < dt.right || dd.top >= dt.bottom) bad.push("the value is not beside its name");
				}
				return bad;`)
		})
	}
}

// unreadMade numbers the notifications that withUnread makes.
var unreadMade atomic.Int64

// withUnread gives dana a notification of each severity.
func withUnread(t *testing.T, f *secretsFixture, severities ...string) {
	t.Helper()
	sc := allApps(f.st, fixtureOrg)
	for i, sev := range severities {
		e := store.NotifyEvent{ID: fmt.Sprintf("ev-%d-%s-%d", i, sev, unreadMade.Add(1)), Kind: "node.down", Severity: sev, Title: "Node box is down", Link: "/nodes",
			DedupKey: fmt.Sprint(i, sev, unreadMade.Load()), At: time.Now()}
		if err := sc.PutNotifyEvent(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		if err := sc.AddInbox(context.Background(), f.dana.ID, e); err != nil {
			t.Fatal(err)
		}
	}
}

// The sign for unread notifications stands out from what is around it, in
// both themes, with the computer's own colours and on a phone, where the
// sidebar has no words; a critical one differs by more than its colour.
func TestBrowserUnreadStandsOut(t *testing.T) {
	t.Parallel()
	plain, critical := browserFixture(t), browserFixture(t)
	withUnread(t, plain, "warning", "info")
	withUnread(t, critical, append([]string{"critical"}, slices.Repeat([]string{"warning"}, 99)...)...)
	for _, width := range []int{1280, 390} {
		for _, light := range []bool{false, true} {
			for _, forced := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d, light %t, forced %t", width, light, forced), func(t *testing.T) {
					t.Parallel()
					looks := map[string]string{}
					for name, f := range map[string]*secretsFixture{"plain": plain, "critical": critical} {
						got := browse(t, f.uiFixture, f.client, "/tokens", browseOpts{Width: width, Light: light, ForcedColours: forced, Script: `
							const pen = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
							const rgb = (colour) => { pen.clearRect(0, 0, 1, 1); pen.fillStyle = colour; pen.fillRect(0, 0, 1, 1); return [...pen.getImageData(0, 0, 1, 1).data]; };
							const lum = (c) => c.slice(0, 3).map((v) => v / 255).map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);
							const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
							const bad = [], signs = [...document.querySelectorAll("[data-unread]")];
							const ground = rgb(getComputedStyle(document.body).backgroundColor);
							for (const e of signs) {
								const s = getComputedStyle(e), r = e.getBoundingClientRect(), box = e.closest("a").getBoundingClientRect();
								const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
								if (!hit || !e.contains(hit) || r.width < 10) bad.push("is not seen");
								if (r.left < box.left - 0.5 || r.right > box.right + 0.5) bad.push("leaves its link: " + r.left + " to " + r.right);
								if (rgb(s.backgroundColor)[3] !== 255 || ratio(rgb(s.backgroundColor), ground) < 3) bad.push("does not stand out: " + s.backgroundColor);
								if (ratio(rgb(s.color), rgb(s.backgroundColor)) < 4.5) bad.push("cannot be read: " + s.color);
								if (e.closest("[aria-live], [role=status], [role=alert]")) bad.push("is announced");
							}
							out.signs = signs.length;
							out.bad = bad.join("; ");
							out.look = getComputedStyle(signs[0]).backgroundColor;
							out.sign = signs.map((e) => e.querySelector("[data-unread-sign]").checkVisibility()).join();
							out.name = signs.map((e) => e.closest("a").textContent.replace(/\s+/g, " ").trim()).join(" | ");
							out.title = document.title;`})
						want := map[string]string{"signs": "2", "bad": "", "sign": "false,false", "title": "(2) Tokens · SheerGlass",
							"name": "Notifications 2 unread | Inbox 2 unread"}
						if name == "critical" {
							want["sign"], want["title"] = "true,true", "(99+) Tokens · SheerGlass"
							want["name"] = "Notifications 99+ unread, at least one critical | Inbox 99+ unread, at least one critical"
						}
						wantOut(t, got, want)
						looks[name] = got.Out["look"]
					}
					if !forced && looks["plain"] == looks["critical"] {
						t.Errorf("a critical one has the colour of an ordinary one: %s", looks["plain"])
					}
				})
			}
		}
	}
}

// The sign changes while the page is open, within a minute and as it is
// looked at again. When asking fails the page keeps what it has and says
// nothing.
func TestBrowserUnreadWhileOpen(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/tokens", browseOpts{
		Early: `
			window.repeated = [];
			const realInterval = window.setInterval;
			window.setInterval = (run, ms) => { window.repeated.push({ run, ms }); return realInterval(() => {}, 1e9); };`,
		Do: map[string]func(){
			"warning":  func() { withUnread(t, f, "warning") },
			"critical": func() { withUnread(t, f, "critical") },
			"read": func() {
				if err := f.svc.MarkRead(context.Background(), apiActor(f.uiFixture, f.dana), api.MarkReadRequest{All: true}); err != nil {
					t.Error(err)
				}
			},
			"end": func() {
				if err := f.sessions.End(context.Background(), f.cookie); err != nil {
					t.Error(err)
				}
			},
		},
		Script: `
			const signs = () => [...document.querySelectorAll("[data-unread]")];
			const state = () => signs().map((e) => e.checkVisibility() ? e.textContent.replace(/\s+/g, " ").trim() + (e.classList.contains("unread-critical") ? "!" : "") : "-").join(" | ") + " / " + document.title;
			const asks = [], real = window.fetch;
			window.fetch = (to, o) => { const p = real(to, o); if (to === "/notifications/unread") asks.push(p.then(() => {}, () => {})); return p; };
			// asked resolves once the answer, or none, has been dealt with.
			const asked = async () => { await asks.at(-1); for (let i = 0; i < 5; i++) await new Promise((done) => setTimeout(done)); };
			const timers = repeated.filter((r) => r.ms === 30000), slow = repeated.filter((r) => r.ms === 120000);
			const tick = async (which = timers) => { which.forEach((r) => r.run()); await asked(); };
			let hidden = false;
			Object.defineProperty(document, "hidden", { get: () => hidden });
			const look = (away) => { hidden = away; document.dispatchEvent(new Event("visibilitychange")); };
			out.timers = timers.length + " " + slow.length;
			out.before = state();
			await t.server("warning");
			await tick();
			await t.until(() => signs()[0].checkVisibility());
			out.warning = state();
			// While it is looked at, the slow timer does nothing.
			await tick(slow);
			out.slow = asks.length;
			// Looked away from it asks more seldom, for the tab's title.
			look(true);
			await t.server("warning");
			await tick();
			out.away = state() + " " + asks.length;
			await tick(slow);
			await t.until(() => document.title.startsWith("(2)"));
			out.seldom = state() + " " + asks.length;
			// Looked at again it asks at once.
			await t.server("critical");
			look(false);
			await t.until(() => document.title.startsWith("(3)"));
			out.critical = state();
			await t.network("cut");
			await tick();
			out.cut = state();
			await t.network("up");
			await t.server("read");
			await tick();
			await t.until(() => !signs()[0].checkVisibility());
			out.read = state();
			await t.server("end");
			await tick();
			out.ended = state() + " " + location.pathname + " " + asks.length;
			// Nobody is signed in any more: it asks no longer, looked at or not.
			await tick();
			look(true);
			await tick(slow);
			look(false);
			out.messages = document.querySelectorAll("#toasts > *").length;
			out.live = document.querySelector("[data-live-word]").textContent;
			out.asks = asks.length;`})
	wantOut(t, got, map[string]string{
		"timers": "1 1", "before": "- | - / Tokens · SheerGlass",
		"warning": "1 unread | 1 unread / (1) Tokens · SheerGlass", "slow": "1",
		"away": "1 unread | 1 unread / (1) Tokens · SheerGlass 1", "seldom": "2 unread | 2 unread / (2) Tokens · SheerGlass 2",
		"critical": "3 unread, at least one critical! | 3 unread, at least one critical! / (3) Tokens · SheerGlass",
		"cut":      "3 unread, at least one critical! | 3 unread, at least one critical! / (3) Tokens · SheerGlass",
		"read":     "- | - / Tokens · SheerGlass", "ended": "- | - / Tokens · SheerGlass /tokens 6", "messages": "0", "live": "Live", "asks": "6",
	})
}

// New app is a button that opens its dialog, and a link without scripts; what
// is refused is said in the dialog, over the page.
func TestBrowserNewApp(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/apps", browseOpts{Width: 390, Script: `
		const dialog = document.querySelector("#new-app");
		const fill = (app) => {
			dialog.querySelector('[name="app"]').value = app;
			dialog.querySelector('[name="name"]').value = "API_KEY";
			dialog.querySelector('[name="value"]').value = "v4lue-typed-01";
		};
		if (visit === 1) {
			document.querySelector('[data-open-dialog="new-app"]').click();
			out.opened = dialog.matches(":modal") + " " + location.search;
			fill("Shop");
			out.name = dialog.querySelector("form").checkValidity();
			fill("galerie");
			dialog.querySelector(".btn-primary").click();
			await t.leaves();
		}
		if (visit === 2) {
			out.refused = dialog.matches(":modal") + " " + dialog.querySelector(".banner-text").textContent.trim();
			out.kept = dialog.querySelector('[name="app"]').value + " " + dialog.querySelector('[name="value"]').value;
			fill("shop");
			dialog.querySelector(".btn-primary").click();
			await t.leaves();
		}
		out.made = location.pathname + " " + document.querySelector("main .badge").textContent.trim();`})
	wantOut(t, got, map[string]string{"opened": "true ", "name": "false",
		"refused": "true There is an app called galerie already. Set its secrets on its own page.", "kept": "galerie ", "made": "/apps/shop Not deployed"})
}

// Deleting a secret asks in a dialog that the server makes: the menu closes,
// Cancel gives the focus back to its button, and the deletion needs the tick.
func TestBrowserDeleteSecret(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/env", browseOpts{Width: 390, Script: `
		const item = () => document.getElementById("delete-SESSION_SECRET");
		const dialog = () => document.getElementById("secret-delete");
		const ask = async () => {
			item().closest("details").querySelector("summary").click();
			item().click();
			await t.until(() => dialog() && dialog().matches(":modal"));
		};
		await ask();
		out.asked = item().closest("details").open + " " + dialog().querySelector(".changes").textContent.trim();
		out.fits = dialog().getBoundingClientRect().width <= innerWidth && dialog().scrollWidth <= dialog().clientWidth;
		document.getElementById("secret-delete-cancel").click();
		await t.until(() => document.activeElement === item().closest("details").querySelector("summary"));
		out.back = document.activeElement.getAttribute("aria-label");
		await ask();
		const form = dialog().querySelector("form");
		out.untold = form.checkValidity();
		form.querySelector('[name="confirm"]').value = "SESSION_SECRET";
		form.querySelector(".btn-danger").click();
		await t.until(() => !item());
		out.done = document.getElementById("secrets-notice").textContent.trim() + " " + location.pathname;`})
	wantOut(t, got, map[string]string{"asked": "false service api, as SESSION_SECRET", "fits": "true", "back": "Actions for SESSION_SECRET",
		"untold": "false", "done": "SESSION_SECRET was deleted. /apps/galerie/env"})
}

// Show puts a secret's value on the page, whole, as code with a Copy button;
// leaving the page takes it away, so Back finds none.
func TestBrowserShowSecret(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	want, err := json.Marshal(f.secretValues["app secret"])
	if err != nil {
		t.Fatal(err)
	}
	got := browse(t, f.uiFixture, f.client, "/apps/galerie/env", browseOpts{Width: 390, Script: `
		const shown = () => document.querySelector("[data-shown-secret]");
		out.before = String(!!shown());
		document.getElementById("apps-galerie-secrets-SESSION_SECRET-show").click();
		await t.until(() => shown());
		const code = shown().querySelector("code");
		out.value = String(code.textContent === ` + string(want) + `);
		out.whole = String(code.scrollWidth <= code.clientWidth);
		out.copy = String(shown().querySelector("[data-copy]").getAttribute("data-copy") === ` + string(want) + `);
		dispatchEvent(new PageTransitionEvent("pagehide", {persisted: true}));
		out.left = String(!shown());`})
	wantOut(t, got, map[string]string{"before": "false", "value": "true", "whole": "true", "copy": "true", "left": "true"})
}

// What an agent wrote is told from SheerGlass's words in an approval: it has
// an edge, and the sentence keeps its case. The page fits a phone.
func TestBrowserApprovalNames(t *testing.T) {
	t.Parallel()
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "operate"})
	now := time.Now().UTC()
	err := allApps(f.st, fixtureOrg).PutHold(context.Background(), store.ApprovalHold{ID: "h1", OrgID: fixtureOrg, GrantID: "g1", AccountID: dana.ID,
		Method: "StartRun", Pattern: "POST /v1/apps/{app}/runs", Summary: "run a command in `blog/web. Nothing else changes.` with the image `ghcr.io/acme/" + strings.Repeat("tools", 20) + ":3`",
		RequestHash: "hash-h1", MaskedRequest: json.RawMessage(`{"method":"POST","pattern":"POST /v1/apps/{app}/runs-` + strings.Repeat("x", 80) + `","path":{"app":"blog"},"query":{},"body":{"service":"web"}}`),
		State: "pending", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	f.signIn(t)
	for _, path := range []string{"/approvals", "/approvals/h1"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			got := browse(t, f, f.client, path, browseOpts{Width: 390, Script: `
				const names = [...document.querySelectorAll("main .given")];
				out.names = names.length + " " + names[0].textContent;
				out.edges = names.every((n) => parseFloat(getComputedStyle(n).borderLeftWidth) > 0 && getComputedStyle(n).borderLeftColor !== getComputedStyle(n.parentElement).backgroundColor);
				out.case = names.every((n) => getComputedStyle(n).textTransform === "none" && getComputedStyle(n.parentElement).textTransform === "none");
				const panel = document.querySelector(".panel");
				out.fits = document.documentElement.scrollWidth <= innerWidth && (document.querySelector("table") !== null || panel.scrollWidth <= panel.clientWidth);`})
			wantOut(t, got, map[string]string{"names": "2 blog/web. Nothing else changes.", "edges": "true", "case": "true", "fits": "true"})
		})
	}
}

// Removing an app that was never deployed asks in the same way, and leads to
// the apps that are left.
func TestBrowserRemoveApp(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	if _, err := f.svc.SetSecret(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "shpo", "API_KEY", "v4lue-typed-02"); err != nil {
		t.Fatal(err)
	}
	got := browse(t, f.uiFixture, f.client, "/apps/shpo", browseOpts{Script: `
		if (visit === 1) {
			document.getElementById("app-actions-menu").click();
			document.getElementById("app-remove-open").click();
			await t.until(() => document.getElementById("app-remove") && document.getElementById("app-remove").matches(":modal"));
			const form = document.querySelector("#app-remove form");
			out.asked = form.checkValidity() + " " + form.querySelector(".changes").textContent.trim();
			form.querySelector('[name="confirm"]').click();
			form.querySelector(".btn-danger").click();
			await t.leaves();
		}
		out.said = document.getElementById("apps-notice").textContent.trim();
		out.left = location.pathname + " " + Array.from(document.querySelectorAll("tbody b"), (b) => b.textContent).join(" ");`})
	wantOut(t, got, map[string]string{"asked": "false API_KEY", "said": "shpo was removed.", "left": "/apps galerie"})
}

// A link that is all there is in a note stands in line with the text above it.
func TestBrowserLinkAloneInLine(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	if _, err := f.svc.SetSecret(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "shop", "API_KEY", "v4lue-0001"); err != nil {
		t.Fatal(err)
	}
	got := eachPage(t, f, []string{"/apps/shop", "/apps/galerie", "/apps/galerie/audit"}, browseOpts{}, `
		const bad = [];
		for (const note of document.querySelectorAll("main .panel-note")) {
			const link = note.querySelector(".link");
			if (!link || !link.checkVisibility() || note.textContent.trim() !== link.textContent.trim()) continue;
			out.looked = Number(out.looked || 0) + 1;
			const off = link.getBoundingClientRect().left - note.getBoundingClientRect().left - parseFloat(getComputedStyle(note).paddingLeft);
			if (Math.abs(off) > 0.5) bad.push(link.textContent.trim() + " is " + off + " px out of line");
		}
		return bad;`)
	if got.Out["looked"] != "3" {
		t.Errorf("looked at %q links alone in a note, want 3", got.Out["looked"])
	}
}

// Changing the password on the Account page: the browser is told which
// fields are the current and which the new password, two new ones that
// differ are refused with the reason on the page, and a change says what
// stays.
func TestBrowserChangePassword(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	dana := f.defaultAccount(t)
	const next = "a brand new passphrase for dana"
	first, second := totpAt(dana.Secret, f.clock.next()), totpAt(dana.Secret, f.clock.Now())
	got := browse(t, f.uiFixture, f.client, "/account", browseOpts{Width: 390, Script: `
		const form = () => document.querySelector('form[action="/account/password"]');
		const fill = (current, code, a, b) => {
			const f = form();
			f.querySelector('[name="password"]').value = current;
			f.querySelector('[name="code"]').value = code;
			f.querySelector('[name="new_password"]').value = a;
			f.querySelector('[name="new_password_again"]').value = b;
		};
		if (visit === 1) {
			out.fields = [...form().querySelectorAll("input:not([type=hidden])")].map((i) => i.name + ":" + i.autocomplete).join(" ");
			out.fits = form().getBoundingClientRect().width <= innerWidth;
			fill(` + "`" + uiPassword + "`" + `, "` + first + `", "` + next + `", "` + next + `x");
			form().querySelector('button[type="submit"]').click();
			await t.leaves();
		}
		if (visit === 2) {
			out.refused = document.querySelector("#account-notice .banner-text").textContent.trim();
			out.cleared = form().querySelector('[name="new_password"]').value;
			fill(` + "`" + uiPassword + "`" + `, "` + second + `", "` + next + `", "` + next + `");
			form().querySelector('button[type="submit"]').click();
			await t.leaves();
		}
		out.done = document.getElementById("account-notice").textContent.trim().startsWith("Your password was changed") + " " + location.pathname;`})
	wantOut(t, got, map[string]string{
		"fields":  "password:current-password code:one-time-code new_password:new-password new_password_again:new-password keep_grants:",
		"fits":    "true",
		"refused": "The two new passwords differ. Nothing was changed.",
		"cleared": "",
		"done":    "true /account/password",
	})
}
