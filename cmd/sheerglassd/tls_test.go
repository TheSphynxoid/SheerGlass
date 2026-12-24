package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

func tlsConfig(t *testing.T) (cfgPath, state string) {
	t.Helper()
	state = t.TempDir()
	cfgPath = filepath.Join(t.TempDir(), "s.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:7700\nstate_dir: "+filepath.ToSlash(state)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, state
}

func TestTLSFingerprintAndRotate(t *testing.T) {
	cfg, state := tlsConfig(t)
	var a, b, r bytes.Buffer
	if err := run([]string{"tls", "fingerprint", "--config", cfg}, &a); err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(a.String())
	if !strings.HasPrefix(pin, "sha256:") {
		t.Fatalf("pin %q", pin)
	}
	run([]string{"tls", "fingerprint", "--config", cfg}, &b)
	if b.String() != a.String() {
		t.Error("the pin changed between two reads")
	}
	if err := run([]string{"tls", "rotate", "--config", cfg}, &r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.String(), "old pin: "+pin) || strings.Count(r.String(), "sha256:") != 2 || strings.Contains(r.String(), "PRIVATE KEY") {
		t.Errorf("rotate output:\n%s", r.String())
	}
	key, _ := os.ReadFile(filepath.Join(state, "tls", "server.key"))
	if bytes.Contains(r.Bytes(), key) {
		t.Error("the key is in the output")
	}
	if err := run([]string{"tls", "bogus", "--config", cfg}, &r); err == nil {
		t.Error("bogus subcommand accepted")
	}
}

// A certificate that cannot be made still wraps the listener, says so on the
// log, and leaves plain HTTP to the setting.
func TestBrokenTLSStillWrapsAndSaysSo(t *testing.T) {
	state := t.TempDir()
	os.MkdirAll(filepath.Join(state, "tls"), 0o700)
	os.WriteFile(filepath.Join(state, "tls", "server.key"), []byte("garbage"), 0o600)
	plain := true
	s := &server{cfg: &config.Server{Listen: "127.0.0.1:7700", StateDir: state, OrgDefault: "default"},
		holder: settings.NewHolder("default", func(context.Context, string) (*settings.Snapshot, error) {
			return &settings.Snapshot{ListenPlainHTTP: plain}, nil
		})}
	var log bytes.Buffer
	w := privateTLS(s.cfg, s.plainHTTP, &log)
	if len(w) != 1 {
		t.Fatal("the listener was not wrapped")
	}
	if !strings.Contains(log.String(), "ERROR") || strings.Contains(log.String(), "garbage") {
		t.Errorf("log: %q", log.String())
	}
	serve := func() *http.Client {
		inner, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })}
		go hs.Serve(w[0](inner))
		t.Cleanup(func() { hs.Close() })
		return &http.Client{Timeout: 5 * time.Second, Transport: &roundTripTo{inner.Addr().String()}}
	}
	code := func(c *http.Client) int {
		resp, err := c.Get("http://x/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := code(serve()); got != 200 {
		t.Errorf("plain on: %d", got)
	}
	plain = false
	s.holder.Set("default", &settings.Snapshot{ListenPlainHTTP: false})
	if got := code(serve()); got != 426 {
		t.Errorf("plain off with a broken certificate: %d, want 426", got)
	}
}

// roundTripTo sends every request to addr.
type roundTripTo struct{ addr string }

func (r *roundTripTo) RoundTrip(req *http.Request) (*http.Response, error) {
	c := req.Clone(req.Context())
	c.URL.Host = r.addr
	return (&http.Transport{DisableKeepAlives: true}).RoundTrip(c)
}

func TestStageThenActivateRotation(t *testing.T) {
	cfg, state := tlsConfig(t)
	var cur, st, act, after bytes.Buffer
	if err := run([]string{"tls", "fingerprint", "--config", cfg}, &cur); err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(cur.String())
	if err := run([]string{"tls", "rotate", "--stage", "--config", cfg}, &st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.String(), "current pin: "+pin) || strings.Count(st.String(), "sha256:") != 2 {
		t.Fatalf("stage output:\n%s", st.String())
	}
	key, _ := os.ReadFile(filepath.Join(state, "tls", "next", "server.key"))
	if len(key) == 0 || bytes.Contains(st.Bytes(), key) {
		t.Error("no staged key, or the key is in the output")
	}
	run([]string{"tls", "fingerprint", "--config", cfg}, &after)
	if after.String() != cur.String() {
		t.Error("staging changed the pin in use")
	}
	if err := run([]string{"tls", "rotate", "--activate", "--config", cfg}, &act); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(act.String(), "old pin: "+pin) {
		t.Errorf("activate output:\n%s", act.String())
	}
	after.Reset()
	run([]string{"tls", "fingerprint", "--config", cfg}, &after)
	if after.String() == cur.String() || !strings.Contains(st.String(), strings.TrimSpace(after.String())) {
		t.Error("activation did not put the staged pin in use")
	}
	if err := run([]string{"tls", "rotate", "--activate", "--config", cfg}, &act); err == nil {
		t.Error("a second activate succeeded")
	}
	if err := run([]string{"tls", "rotate", "--stage", "--activate", "--config", cfg}, &act); err == nil {
		t.Error("--stage with --activate accepted")
	}
	if err := run([]string{"tls", "fingerprint", "--stage", "--config", cfg}, &act); err == nil {
		t.Error("--stage on fingerprint accepted")
	}
}

func TestJoinTokenCommandCarriesThePin(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var fp, out bytes.Buffer
	if err := run([]string{"tls", "fingerprint", "-config", cfgPath}, &fp); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"join-token", "-config", cfgPath}, &out); err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(out.String())
	pin, secret := api.ParseJoinToken(fields[len(fields)-1])
	if pin != strings.TrimSpace(fp.String()) || secret == "" {
		t.Errorf("token carries pin %q, server's is %q", pin, strings.TrimSpace(fp.String()))
	}
}

func TestStageRefusesToReplaceAStagedPairWithoutForce(t *testing.T) {
	cfg, _ := tlsConfig(t)
	var first, second, forced bytes.Buffer
	if err := run([]string{"tls", "rotate", "--stage", "--config", cfg}, &first); err != nil {
		t.Fatal(err)
	}
	var staged string
	for _, f := range strings.Fields(first.String()) {
		if strings.HasPrefix(f, "sha256:") {
			staged = f // the last one printed is the staged pin
		}
	}
	err := run([]string{"tls", "rotate", "--stage", "--config", cfg}, &second)
	if err == nil || !strings.Contains(err.Error(), staged) || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("restaging: err = %v, want a refusal naming the staged pin and --force", err)
	}
	// The staged pair is still the first.
	var act bytes.Buffer
	if err := run([]string{"tls", "rotate", "--activate", "--config", cfg}, &act); err != nil || !strings.Contains(act.String(), "new pin: "+staged) {
		t.Fatalf("activate: %v\n%s", err, act.String())
	}
	// --force replaces.
	run([]string{"tls", "rotate", "--stage", "--config", cfg}, &bytes.Buffer{})
	if err := run([]string{"tls", "rotate", "--stage", "--force", "--config", cfg}, &forced); err != nil {
		t.Fatalf("--force: %v", err)
	}
	if err := run([]string{"tls", "rotate", "--force", "--config", cfg}, &forced); err == nil {
		t.Error("--force without --stage accepted")
	}
}

func TestJoinTokenWarnsWhileARotationIsStaged(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var plain, warned bytes.Buffer
	if err := run([]string{"join-token", "-config", cfgPath}, &plain); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "staged") {
		t.Errorf("a warning with nothing staged: %q", plain.String())
	}
	if err := run([]string{"tls", "rotate", "--stage", "-config", cfgPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"join-token", "-config", cfgPath}, &warned); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warned.String(), "staged") || !strings.Contains(warned.String(), "only the current pin") {
		t.Errorf("no warning: %q", warned.String())
	}
	fields := strings.Fields(warned.String())
	if pin, secret := api.ParseJoinToken(fields[len(fields)-1]); pin == "" || secret == "" {
		t.Error("the token is no longer the last field")
	}
}
