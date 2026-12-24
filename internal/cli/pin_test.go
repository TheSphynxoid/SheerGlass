package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// tlsSignIn is a sign-in server that answers TLS only, and its pin.
func tlsSignIn(t *testing.T) (*signInServer, string) {
	t.Helper()
	s := newSignInServer(t)
	hs := httptest.NewTLSServer(s.srv.Handler())
	t.Cleanup(hs.Close)
	pin := api.Pin(hs.Certificate())
	cfg := s.h.cli.ConfigPath
	if err := os.WriteFile(cfg, []byte("server: "+hs.URL+"\ntoken_file: "+s.h.tokenFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, pin
}

func (s *signInServer) loginInput(t *testing.T, secret []byte) {
	t.Helper()
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
}

func TestHTTPSWithoutPinUsesSystemRoots(t *testing.T) {
	s, _ := tlsSignIn(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	s.loginInput(t, secret)
	// The server's self-signed certificate is in no root store: the web PKI
	// refuses it, and nothing falls back to plain http.
	if code := s.h.run("login"); code == 0 {
		t.Fatal("login over https to an untrusted certificate succeeded")
	}
	if e := s.h.stderr.String(); !strings.Contains(e, "certificate") {
		t.Errorf("stderr = %q, want a certificate error", e)
	}
	if _, err := os.Stat(s.h.tokenFile); err == nil {
		t.Error("a token was written")
	}
	// The client of an unpinned https config is the ordinary one: it speaks
	// plain http to nobody by itself, but it is not the pin-only client.
	cl, err := s.h.cli.apiClient(Config{Server: "https://example.invalid"}, "t")
	if err != nil {
		t.Fatal(err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	if resp, err := cl.HTTP.Get(plain.URL); err != nil {
		t.Errorf("an unpinned client is the pin-only one: %v", err)
	} else {
		resp.Body.Close()
	}
	// With a pin, the system roots are never consulted.
	pc, err := s.h.cli.apiClient(Config{Server: "https://example.invalid", ServerPins: []string{"sha256:" + strings.Repeat("ab", 32)}}, "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.HTTP.Get(plain.URL); err == nil {
		t.Error("a pinned client spoke plain http")
	}
}

func TestLoginPinPersistsAndLaterCommandsUseIt(t *testing.T) {
	s, pin := tlsSignIn(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	s.loginInput(t, secret)
	if code := s.h.run("login", "--pin", pin); code != 0 {
		t.Fatalf("exit %d: %s", code, s.h.stderr)
	}
	checkTokenFile(t, s.h.tokenFile)
	b, err := os.ReadFile(s.h.cli.ConfigPath)
	if err != nil || !strings.Contains(string(b), "server_pins") || !strings.Contains(string(b), pin) || !strings.Contains(string(b), "token_file") {
		t.Fatalf("cli.yaml = %q, %v", b, err)
	}
	// Without --pin now: the saved pin serves.
	s.h.stdout.Reset()
	s.h.stderr.Reset()
	if code := s.h.run("apps"); code != 0 {
		t.Fatalf("nodes with the saved pin: exit %d: %s", code, s.h.stderr)
	}
	// A second login with the same pin does not list it twice.
	s.clock.Add(31e9)
	s.loginInput(t, secret)
	if code := s.h.run("login", "--pin", pin); code != 0 {
		t.Fatalf("second login: exit %d: %s", code, s.h.stderr)
	}
	b, _ = os.ReadFile(s.h.cli.ConfigPath)
	if strings.Count(string(b), pin) != 1 {
		t.Errorf("pin listed %d times: %q", strings.Count(string(b), pin), b)
	}
}

func TestPinMismatchRefused(t *testing.T) {
	s, pin := tlsSignIn(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	wrong := "sha256:" + strings.Repeat("ab", 32)
	s.loginInput(t, secret)
	if code := s.h.run("login", "--pin", wrong); code == 0 {
		t.Fatal("login against a server with another key succeeded")
	}
	e := s.h.stderr.String()
	if !strings.Contains(e, wrong[:15]) || !strings.Contains(e, pin[:15]) || strings.Contains(e, pin[:16]) || strings.Contains(e, loginPassword) {
		t.Errorf("stderr = %q", e)
	}
	if _, err := os.Stat(s.h.tokenFile); err == nil {
		t.Error("a token was written")
	}
	if b, _ := os.ReadFile(s.h.cli.ConfigPath); strings.Contains(string(b), wrong) {
		t.Error("a pin that did not match was saved")
	}
}

func TestCLIPinListAcceptsAnyOfThem(t *testing.T) {
	s, pin := tlsSignIn(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	old := "sha256:" + strings.Repeat("cd", 32)
	s.loginInput(t, secret)
	if code := s.h.run("login", "--pin", pin); code != 0 {
		t.Fatalf("exit %d: %s", code, s.h.stderr)
	}
	b, _ := os.ReadFile(s.h.cli.ConfigPath)
	// A staged rotation: the old pin and the new one both listed.
	staged := strings.Replace(string(b), "- "+pin, "- "+old+"\n  - "+pin, 1)
	if staged == string(b) {
		t.Fatalf("cli.yaml has no list to stage in: %q", b)
	}
	if err := os.WriteFile(s.h.cli.ConfigPath, []byte(staged), 0o600); err != nil {
		t.Fatal(err)
	}
	s.h.stderr.Reset()
	if code := s.h.run("apps"); code != 0 {
		t.Fatalf("apps with both pins: exit %d: %s", code, s.h.stderr)
	}
}

func TestHTTPConfigUnchanged(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("/v1/apps", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, []api.AppSummary{}) })
	if code := h.run("apps"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestHTTPWithPinsIsRefused(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("/v1/apps", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, []api.AppSummary{}) })
	if code := h.run("apps", "--server", h.url); code != 0 {
		t.Fatalf("plain: exit %d: %s", code, h.stderr)
	}
	cfg := h.cli.ConfigPath
	if err := os.WriteFile(cfg, []byte("server: "+h.url+"\ntoken_file: "+h.tokenFile+"\nserver_pins: [sha256:"+strings.Repeat("ab", 32)+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.stderr.Reset()
	if code := h.run("apps"); code == 0 || !strings.Contains(h.stderr.String(), "https://") {
		t.Errorf("exit %d, stderr %q: a pinned config over http must be refused", code, h.stderr)
	}
}

func TestUnknownConfigKeysStillRejected(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/cli.yaml"
	if err := os.WriteFile(path, []byte("server: http://x\ntoken_file: t\nserver_pin: oops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Error("an unknown key was accepted")
	}
	if err := os.WriteFile(path, []byte("server: https://x\ntoken_file: t\nserver_pins: [a, b]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig(path); err != nil || len(cfg.ServerPins) != 2 {
		t.Errorf("server_pins: %+v, %v", cfg, err)
	}
}

// Plain http goes only to this machine (a loopback address or localhost)
// unless --insecure-http asks for it, and then with a warning that names it
// on every command; a host name is refused whatever the flag.
func TestPlainHTTPOnlyToLoopback(t *testing.T) {
	s, _ := tlsSignIn(t)
	for _, srv := range []string{"http://sheerglass.example.net", "http://box.local:7700"} {
		for _, insecure := range []bool{false, true} {
			_, err := s.h.cli.apiClient(Config{Server: srv, InsecureHTTP: insecure}, "t")
			if err == nil || !strings.Contains(err.Error(), "use https://") {
				t.Errorf("%s (insecure %v): err = %v", srv, insecure, err)
			}
		}
	}
	for _, srv := range []string{"http://127.0.0.1:7700", "http://localhost:7700", "http://[::1]:7700", "http://127.1.2.3:7700", "https://sheerglass.example.net"} {
		s.h.stderr.Reset()
		if _, err := s.h.cli.apiClient(Config{Server: srv}, "t"); err != nil {
			t.Errorf("%s: err = %v", srv, err)
		}
		if s.h.stderr.Len() != 0 {
			t.Errorf("%s: warned %q", srv, s.h.stderr)
		}
	}
	for _, srv := range []string{"http://100.64.0.1:7700", "http://10.0.0.5:7700", "http://[fd7a:115c:a1e0::1]:7700"} {
		_, err := s.h.cli.apiClient(Config{Server: srv}, "t")
		if err == nil || !strings.Contains(err.Error(), "--insecure-http") || !strings.Contains(err.Error(), "https://") {
			t.Errorf("%s: err = %v, want a refusal naming https:// and --insecure-http", srv, err)
		}
		s.h.stderr.Reset()
		if _, err := s.h.cli.apiClient(Config{Server: srv, InsecureHTTP: true}, "t"); err != nil {
			t.Errorf("%s with --insecure-http: err = %v", srv, err)
		}
		if w := s.h.stderr.String(); !strings.Contains(w, "--insecure-http") || !strings.Contains(w, "plain") {
			t.Errorf("%s with --insecure-http: warning %q", srv, w)
		}
	}
	// Every command takes the flag, login and accept-invite included.
	for _, args := range [][]string{{"login", "--insecure-http", "--server", "http://100.64.0.1:7700"}, {"status", "--insecure-http"}, {"accept-invite", "x", "--insecure-http"}} {
		f := s.h.cli.newFlags(args[0], args[0])
		if f.Lookup("insecure-http") == nil {
			t.Errorf("%s has no --insecure-http", args[0])
		}
	}
	f := s.h.cli.newFlags("status", "status")
	if _, err := f.parse([]string{"--insecure-http", "--server", "http://100.64.0.1:7700"}); err != nil {
		t.Fatal(err)
	}
	if cfg, err := s.h.cli.config(f); err != nil || !cfg.InsecureHTTP {
		t.Errorf("config after --insecure-http: %+v, %v", cfg, err)
	}
	// The flag is never saved to the config file.
	if b, err := os.ReadFile(s.h.cli.ConfigPath); err != nil || strings.Contains(string(b), "insecure") {
		t.Errorf("cli.yaml = %q, %v", b, err)
	}
}
