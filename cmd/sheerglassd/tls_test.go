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
	w := s.privateTLS(&log)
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
