package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

// A certificate that cannot be made leaves the listener up, plain only, with
// the reason on the log.
func TestBrokenTLSServesPlainAndSaysSo(t *testing.T) {
	state := t.TempDir()
	os.MkdirAll(filepath.Join(state, "tls"), 0o700)
	os.WriteFile(filepath.Join(state, "tls", "server.key"), []byte("garbage"), 0o600)
	s := &server{cfg: &config.Server{Listen: "127.0.0.1:7700", StateDir: state, OrgDefault: "default"},
		holder: settings.NewHolder("default", func(context.Context, string) (*settings.Snapshot, error) { return &settings.Snapshot{}, nil })}
	var log bytes.Buffer
	if w := s.privateTLS(&log); len(w) != 0 {
		t.Error("a wrapper was returned without a certificate")
	}
	if !strings.Contains(log.String(), "ERROR") || !strings.Contains(log.String(), "plain HTTP only") || strings.Contains(log.String(), "garbage") {
		t.Errorf("log: %q", log.String())
	}
}
