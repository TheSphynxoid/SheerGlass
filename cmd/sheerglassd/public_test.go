package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// publicFixture is an initialised box over a temp state directory (never
// the owner's config), with its two listeners on loopback ports.
type publicFixture struct {
	dir, cfgPath, box string
	s                 *server
	srv               *api.Server // set by serve
	private, public   string      // host:port
	done              chan error  // the latest serve's result, set by serve
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func newPublicFixture(t *testing.T, publicListen string) *publicFixture {
	t.Helper()
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	tokPath := filepath.Join(dir, "box.token")
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", tokPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openServer(context.Background(), cfgPath, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.st.Close() })
	f := &publicFixture{dir: dir, cfgPath: cfgPath, box: strings.TrimSpace(string(b)), s: s, private: freeAddr(t)}
	s.cfg.Listen = f.private
	if publicListen == "auto" {
		publicListen = freeAddr(t)
	}
	s.cfg.PublicListen = publicListen
	f.public = publicListen
	// The loopback client stands in for the ingress proxy.
	s.public = publicState{
		Mode:  func() string { return "tunnel" },
		Host:  func() string { return "sheerglass.example.net" },
		Peers: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	}
	return f
}

// run serves both listeners until the test ends and waits for them.
func (f *publicFixture) serve(t *testing.T) (stop func() error) {
	t.Helper()
	srv, _, err := f.s.start(context.Background(), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = srv
	h, err := f.s.handler(srv)
	if err != nil {
		t.Fatal(err)
	}
	var ph http.Handler
	if f.s.cfg.PublicListen != "" {
		if ph, err = f.s.publicHandler(srv); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	f.done = done
	private, public := newStartGate(clock.Real, nil), newStartGate(clock.Real, nil)
	private.open(h)
	if ph != nil {
		public.open(ph)
	}
	go func() {
		done <- serveListeners(ctx, f.s.cfg, private, public, privateTLS(f.s.cfg, f.s.plainHTTP, &bytes.Buffer{})...)
	}()
	t.Cleanup(cancel)
	return func() error { cancel(); return <-done }
}

// waitUp waits for addr to accept connections. It fails at once with the
// server's own error if serveListeners returns first, and otherwise gives a
// slow runner (the race detector on a busy CI machine) 15 seconds.
func (f *publicFixture) waitUp(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		select {
		case err := <-f.done:
			t.Fatalf("%s never came up: the server stopped: %v", addr, err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("%s never came up within 15s", addr)
}

func (f *publicFixture) get(t *testing.T, addr, path string, hdr map[string]string) *http.Response {
	t.Helper()
	return f.do(t, http.MethodGet, addr, path, hdr)
}

func (f *publicFixture) do(t *testing.T, method, addr, path string, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

// The Review Focus 1 test, one layer up: over real listeners, the public
// one answers 404 for every private route and serves the public ones; the
// private one serves both.
func TestPublicListenerAnswers404ForPrivateRoutes(t *testing.T) {
	f := newPublicFixture(t, "auto")
	f.serve(t)
	f.waitUp(t, f.private)
	f.waitUp(t, f.public)
	auth := map[string]string{"Authorization": "Bearer " + f.box, "X-Forwarded-For": "203.0.113.9"}
	bearer := map[string]string{"Authorization": "Bearer " + f.box}
	pub := func(path string) int { return f.get(t, f.public, path, auth).StatusCode }

	// Private-only routes: present on the private listener (any answer but
	// 404), absent on the public one. (The settings routes are on both;
	// internal/api tests what the public one serves of them.)
	for _, rt := range []struct{ method, path string }{
		{"GET", "/v1/update"}, {"GET", "/v1/zones"}, {"GET", "/v1/dns"}, {"GET", "/v1/platform/orgs"},
		{"POST", "/v1/join-tokens"}, {"POST", "/v1/upgrades"}, {"POST", "/v1/nodes/register"},
		{"GET", "/platform"}, {"GET", "/settings/updates"}, {"GET", "/nodes"}, {"GET", "/dns"},
		// Node routes: with public.nodes off they are not on the public listener.
		{"GET", "/v1/nodes/n1/assignment"}, {"POST", "/v1/nodes/n1/report"},
	} {
		if got := f.do(t, rt.method, f.public, rt.path, auth).StatusCode; got != http.StatusNotFound {
			t.Errorf("public %s %s = %d, want 404", rt.method, rt.path, got)
		}
		if got := f.do(t, rt.method, f.private, rt.path, bearer).StatusCode; got == http.StatusNotFound && rt.path != "/v1/platform/orgs" && !strings.HasPrefix(rt.path, "/v1/nodes/n1/") {
			t.Errorf("private %s %s = 404: the private listener lost a route", rt.method, rt.path)
		}
	}
	for _, p := range []string{"/v1/info", "/sign-in", "/llms.txt", "/docs/agents.md"} {
		if got := pub(p); got != http.StatusOK {
			t.Errorf("public GET %s = %d, want 200", p, got)
		}
	}
	res := f.get(t, f.public, "/sign-in", auth)
	if res.Header.Get("Strict-Transport-Security") == "" || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("public sign-in headers: HSTS %q CSP %q", res.Header.Get("Strict-Transport-Security"), res.Header.Get("Content-Security-Policy"))
	}
	// Not from an ingress proxy: the entry refuses, and without the proxy's
	// client address it refuses too.
	if got := f.get(t, f.public, "/v1/info", map[string]string{"Authorization": "Bearer " + f.box}).StatusCode; got != http.StatusBadRequest {
		t.Errorf("public GET without X-Forwarded-For = %d, want 400", got)
	}
	// The private listener does not treat a forwarded header as an address.
	if got := f.get(t, f.private, "/sign-in", map[string]string{"X-Forwarded-For": "203.0.113.9"}).StatusCode; got != http.StatusOK {
		t.Errorf("private GET /sign-in = %d", got)
	}
	// Assets are public too.
	if got := pub("/assets/nope.css"); got != http.StatusNotFound {
		t.Errorf("public GET unknown asset = %d", got)
	}
}

// Over the assembled listeners, an account's token reads an organisation
// setting on both, and a server setting only on the private one: on the
// public one it answers exactly as an unknown key, and the list carries
// no server setting.
func TestPublicListenerServesOnlyOrgSettings(t *testing.T) {
	f := newPublicFixture(t, "auto")
	f.serve(t)
	f.waitUp(t, f.private)
	f.waitUp(t, f.public)
	ctx := context.Background()
	svc := f.srv.Service()
	code, err := os.ReadFile(filepath.Join(f.dir, "invite"))
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := svc.AcceptInvite(ctx, strings.TrimSpace(string(code)), "opal", "a long enough passphrase 7", "")
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.SessionActor(ctx, id, "default")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := svc.CreateToken(ctx, a, api.TokenRequest{Name: "settings", Scopes: []api.Scope{api.ScopeRead, api.ScopeAdmin}})
	if err != nil {
		t.Fatal(err)
	}
	auth := map[string]string{"Authorization": "Bearer " + tok, "X-Forwarded-For": "203.0.113.9"}
	read := func(addr, path string) (int, string) {
		t.Helper()
		res := f.get(t, addr, path, auth)
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	for _, addr := range []string{f.private, f.public} {
		if c, b := read(addr, "/v1/settings/domain"); c != http.StatusOK {
			t.Errorf("%s GET domain = %d %s", addr, c, b)
		}
	}
	if c, b := read(f.private, "/v1/settings/ingress.node"); c != http.StatusOK {
		t.Errorf("private GET ingress.node = %d %s", c, b)
	}
	c1, b1 := read(f.public, "/v1/settings/ingress.node")
	c2, b2 := read(f.public, "/v1/settings/zzingress.node")
	if c1 != http.StatusNotFound || c1 != c2 || strings.ReplaceAll(b1, "ingress.node", "zzingress.node") != b2 {
		t.Errorf("public GET ingress.node = %d %s; an unknown key = %d %s", c1, b1, c2, b2)
	}
	c, b := read(f.public, "/v1/settings")
	var list api.SettingsResponse
	if err := json.Unmarshal([]byte(b), &list); c != http.StatusOK || err != nil || len(list.Settings) == 0 {
		t.Fatalf("public GET /v1/settings = %d %v", c, err)
	}
	for _, v := range list.Settings {
		if v.Scope != "org" {
			t.Errorf("the public list carries %s, scope %s", v.Key, v.Scope)
		}
	}
}

// With public mode off the public listener exists but answers 404 to all.
func TestPublicListenerIsDarkWhileModeIsOff(t *testing.T) {
	f := newPublicFixture(t, "auto")
	f.s.public.Mode = func() string { return "off" }
	f.serve(t)
	f.waitUp(t, f.public)
	for _, p := range []string{"/sign-in", "/v1/info", "/llms.txt"} {
		if got := f.get(t, f.public, p, map[string]string{"X-Forwarded-For": "203.0.113.9"}).StatusCode; got != http.StatusNotFound {
			t.Errorf("GET %s = %d with mode off", p, got)
		}
	}
}

// The default public state (before the settings exist) is off: a box that
// never opts in serves nothing publicly.
func TestPublicStateDefaultsToOff(t *testing.T) {
	f := newPublicFixture(t, "auto")
	f.s.public = publicState{}
	f.serve(t)
	f.waitUp(t, f.public)
	if got := f.get(t, f.public, "/sign-in", map[string]string{"X-Forwarded-For": "203.0.113.9"}).StatusCode; got != http.StatusNotFound {
		t.Errorf("GET /sign-in = %d", got)
	}
}

func TestServeStartsThePublicListenerOnlyWhenConfigured(t *testing.T) {
	// Not configured: one listener; a busy port elsewhere is of no concern.
	f := newPublicFixture(t, "")
	stop := f.serve(t)
	f.waitUp(t, f.private)
	if err := stop(); err != nil {
		t.Errorf("serve: %v", err)
	}

	// Configured: both come up.
	f = newPublicFixture(t, "auto")
	stop = f.serve(t)
	f.waitUp(t, f.private)
	f.waitUp(t, f.public)
	if err := stop(); err != nil {
		t.Errorf("serve: %v", err)
	}

	// Configured and the public listener cannot start (the address is
	// taken): the private listener keeps serving and serve ends cleanly.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	logs := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(logs)
	defer log.SetOutput(prev)
	f = newPublicFixture(t, busy.Addr().String())
	stop = f.serve(t)
	testwait.For(t, "the public listener to fail", func() bool {
		return strings.Contains(logs.String(), "the public listener is not running")
	})
	f.waitUp(t, f.private)
	if got := f.get(t, f.private, "/sign-in", nil).StatusCode; got != http.StatusOK {
		t.Errorf("private /sign-in = %d with the public listener down", got)
	}
	if err := stop(); err != nil {
		t.Errorf("serve = %v", err)
	}
}

// A public_listen that is not the edge gateway disables only the public
// listener, loudly: the private listener always starts.
func TestAnUnusablePublicListenDisablesOnlyThePublicListener(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:7701", ":7701", "[::]:7701", "100.64.0.9:7701", "203.0.113.9:7701", "example.net:7701", "10.254.254.2:7701"} {
		dir := t.TempDir()
		cfgPath := writeConfig(t, dir)
		if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(cfgPath)
		if err := os.WriteFile(cfgPath, append(b, []byte("public_listen: \""+bad+"\"\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
		logw := &bytes.Buffer{}
		s, err := openServer(context.Background(), cfgPath, logw)
		if err != nil {
			t.Errorf("public_listen %q stopped the server: %v", bad, err)
			continue
		}
		if s.cfg.PublicListen != "" || s.opts.PublicListen != "" {
			t.Errorf("public_listen %q was kept", bad)
		}
		if !strings.Contains(logw.String(), "ERROR") || !strings.Contains(logw.String(), "NO public listener") || !strings.Contains(logw.String(), "the edge network's gateway address") {
			t.Errorf("public_listen %q: log = %q", bad, logw)
		}
		s.st.Close()
	}
	// The gateway of the default edge subnet is kept (nothing is bound here).
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfgPath)
	os.WriteFile(cfgPath, append(b, []byte("public_listen: \"10.254.254.1:7701\"\n")...), 0o600)
	logw := &bytes.Buffer{}
	s, err := openServer(context.Background(), cfgPath, logw)
	if err != nil || s.cfg.PublicListen != "10.254.254.1:7701" || s.opts.PublicListen != "10.254.254.1:7701" || strings.Contains(logw.String(), "ERROR") {
		t.Fatalf("the gateway: %v %q %q", err, s.cfg.PublicListen, logw)
	}
	s.st.Close()
}

// By default the proxies allowed to speak for a client are the pinned
// addresses on the edge subnet.
func TestPublicPeersArePinnedProxyAddresses(t *testing.T) {
	f := newPublicFixture(t, "")
	ps := defaultProxyPeers(f.s)()
	if len(ps) != 2 || ps[0].String() != "10.254.254.3" || ps[1].String() != "10.254.254.4" {
		t.Errorf("peers = %v", ps)
	}
}

func TestInstallUnitsWritesThePublicSocketFromPublicListen(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	body := "listen: \"100.64.0.9:7700\"\npublic_listen: \"10.254.254.1:7701\"\nstate_dir: " + filepath.ToSlash(dir) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	sock, err := os.ReadFile(filepath.Join(dir, "sheerglassd-public.socket"))
	if err != nil || !strings.Contains(string(sock), "ListenStream=10.254.254.1:7701") {
		t.Fatalf("public socket: %v %s", err, sock)
	}
	// A wildcard is refused before anything is written.
	dir2 := t.TempDir()
	cfg2 := filepath.Join(dir2, "sheerglassd.yaml")
	os.WriteFile(cfg2, []byte("listen: \"100.64.0.9:7700\"\npublic_listen: \"0.0.0.0:7701\"\nstate_dir: "+filepath.ToSlash(dir2)+"\n"), 0o600)
	if err := run([]string{"install-units", "-config", cfg2, "-dir", dir2}, &bytes.Buffer{}); err == nil {
		t.Error("install-units accepted a wildcard public_listen")
	}
	if _, err := os.Stat(filepath.Join(dir2, "sheerglassd-public.socket")); err == nil {
		t.Error("a public socket was written for a wildcard")
	}
}

func TestInstallUnitsRefusesAPublicListenOutsideTheEdge(t *testing.T) {
	for _, bad := range []string{"203.0.113.9:7701", "100.64.0.9:7701", "10.254.254.2:7701", "0.0.0.0:7701"} {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "sheerglassd.yaml")
		os.WriteFile(cfg, []byte("listen: \"100.64.0.9:7700\"\npublic_listen: \""+bad+"\"\nstate_dir: "+filepath.ToSlash(dir)+"\n"), 0o600)
		err := run([]string{"install-units", "-config", cfg, "-dir", dir}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "edge network's gateway address") {
			t.Errorf("public_listen %q: %v", bad, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "sheerglassd.socket")); err == nil {
			t.Errorf("public_listen %q: units were written", bad)
		}
	}
	// A changed edge subnet is passed explicitly.
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	os.WriteFile(cfg, []byte("listen: \"100.64.0.9:7700\"\npublic_listen: \"10.9.0.1:7701\"\nstate_dir: "+filepath.ToSlash(dir)+"\n"), 0o600)
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir}, &bytes.Buffer{}); err == nil {
		t.Error("10.9.0.1 accepted against the default subnet")
	}
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir, "-edge-subnet", "10.9.0.0/24"}, &bytes.Buffer{}); err != nil {
		t.Errorf("with --edge-subnet: %v", err)
	}
}

// Without public_listen, install-units removes a public socket an earlier
// setting left.
func TestInstallUnitsRemovesThePublicSocketWhenUnset(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	os.WriteFile(cfg, []byte("listen: \"100.64.0.9:7700\"\npublic_listen: \"10.254.254.1:7701\"\nstate_dir: "+filepath.ToSlash(dir)+"\n"), 0o600)
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "sheerglassd-public.socket")
	if _, err := os.Stat(pub); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(cfg, []byte("listen: \"100.64.0.9:7700\"\nstate_dir: "+filepath.ToSlash(dir)+"\n"), 0o600)
	out := &bytes.Buffer{}
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir}, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pub); err == nil || !strings.Contains(out.String(), "removed") {
		t.Errorf("public socket kept: %v %s", err, out)
	}
}

// public.nodes cannot be turned on yet (it waits for bring-your-own-node):
// the save is refused and the node routes stay closed on the public
// listener. (The routes' own open case is covered in internal/api, with the
// surface built for nodes=true.)
func TestPublicNodesCannotBeTurnedOnYet(t *testing.T) {
	f := newPublicFixture(t, "auto")
	f.s.public.Nodes = nil // follow the settings
	f.serve(t)
	f.waitUp(t, f.public)
	auth := map[string]string{"Authorization": "Bearer " + f.box, "X-Forwarded-For": "203.0.113.9"}
	status := func() int { return f.get(t, f.public, "/v1/nodes/n1/assignment", auth).StatusCode }
	v, _ := json.Marshal(true)
	_, err := f.srv.Service().SaveSettings(context.Background(), api.OwnerActor(f.s.cfg.OrgDefault, api.SourceCLI),
		api.SettingsRequest{Values: map[string]json.RawMessage{"public.nodes": v}}, false)
	if err == nil || !strings.Contains(err.Error(), "bring-your-own-node") {
		t.Fatalf("public.nodes=true: err = %v", err)
	}
	if got := status(); got != http.StatusNotFound {
		t.Errorf("node route after the refused save = %d, want 404", got)
	}
}

// lockedBuffer is a bytes.Buffer safe for the log's writes from other
// goroutines while a test reads it.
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

// Over the assembled listeners, a server tells its version in a header to a
// caller with a valid token only.
func TestServerVersionOnlyWithAToken(t *testing.T) {
	old := version
	version = "v1.2.3"
	defer func() { version = old }()
	f := newPublicFixture(t, "auto")
	stop := f.serve(t)
	defer stop()
	f.waitUp(t, f.private)
	f.waitUp(t, f.public)
	told := func(addr, path, token string) string {
		hdr := map[string]string{"X-Forwarded-For": "203.0.113.9"}
		if token != "" {
			hdr["Authorization"] = "Bearer " + token
		}
		return f.get(t, addr, path, hdr).Header.Get(api.ServerVersionHeader)
	}
	for _, addr := range []string{f.private, f.public} {
		if got := told(addr, "/v1/info", f.box); got != "v1.2.3" {
			t.Errorf("%s tells a signed-in caller %q", addr, got)
		}
	}
	for _, path := range []string{"/v1/info", "/v1/status", "/v1/update", "/sign-in", "/llms.txt", "/nope"} {
		for _, token := range []string{"", "wrong"} {
			if got := told(f.public, path, token); got != "" {
				t.Errorf("public GET %s without a valid token tells %q", path, got)
			}
			if got := told(f.private, path, token); got != "" {
				t.Errorf("private GET %s without a valid token tells %q", path, got)
			}
		}
	}
}

// Both listeners serve the documents without a sign-in, as llms.txt and the
// guide say. The private one names its release to everybody; the public one
// only to a caller with a valid token. A stranger there gets the fingerprint,
// in an answer that is the same whatever the release, and not the list of
// changes.
func TestDocsTellStrangersNoVersion(t *testing.T) {
	old := version
	defer func() { version = old }()
	type answer struct {
		code int
		hdr  http.Header
		body string
	}
	var before map[string]answer
	// A version that no document names, and the newest one they do.
	for _, running := range []string{"v7.31.4", newestRelease(t)} {
		version = running
		f := newPublicFixture(t, "auto")
		stop := f.serve(t)
		f.waitUp(t, f.private)
		f.waitUp(t, f.public)
		get := func(addr, path, token string) answer {
			hdr := map[string]string{"X-Forwarded-For": "203.0.113.9"}
			if token != "" {
				hdr["Authorization"] = "Bearer " + token
			}
			res := f.get(t, addr, path, hdr)
			b, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			res.Header.Del("Date")
			return answer{res.StatusCode, res.Header, string(b)}
		}
		first := func(a answer) string { s, _, _ := strings.Cut(a.body, "\n"); return s }
		now := map[string]answer{}
		for _, path := range []string{"/llms.txt", "/docs/agents.md", "/docs/api.md", "/docs/changes.md"} {
			if a := get(f.private, path, ""); a.code != http.StatusOK || !strings.HasPrefix(first(a), "> For SheerGlass "+running) {
				t.Errorf("private GET %s: %d %q", path, a.code, first(a))
			}
			if a := get(f.public, path, f.box); a.code != http.StatusOK || !strings.HasPrefix(first(a), "> For SheerGlass "+running) ||
				!strings.Contains(a.hdr.Get("Cache-Control"), "private") {
				t.Errorf("public GET %s, signed in: %d %q, %v", path, a.code, first(a), a.hdr)
			}
			for who, token := range map[string]string{"stranger": "", "wrong token": "wrong"} {
				a := get(f.public, path, token)
				if path == "/docs/changes.md" {
					if a.code != http.StatusUnauthorized || strings.Contains(a.body, "v0.") || len(a.body) > 200 {
						t.Errorf("public GET %s, %s: %d %.200q", path, who, a.code, a.body)
					}
				} else if a.code != http.StatusOK || !strings.HasPrefix(first(a), "> Fingerprint of the documents: ") {
					t.Errorf("public GET %s, %s: %d %q", path, who, a.code, first(a))
				}
				if strings.Contains(a.body, running) {
					t.Errorf("public GET %s tells a %s the version", path, who)
				}
				for k, v := range a.hdr {
					if strings.Contains(strings.Join(v, " "), running) || k == "Etag" || k == "Last-Modified" {
						t.Errorf("public GET %s, %s: header %s: %v", path, who, k, v)
					}
				}
				now[who+path] = a
			}
		}
		stop()
		if before != nil && !reflect.DeepEqual(before, now) {
			t.Error("a stranger's answer differs from one release to another with the same documents")
		}
		before = now
	}
}
