package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// withLocalAddrs makes this host hold addrs for the test.
func withLocalAddrs(t *testing.T, addrs ...string) {
	t.Helper()
	old := localAddrs
	t.Cleanup(func() { localAddrs = old })
	var as []netip.Addr
	for _, a := range addrs {
		as = append(as, netip.MustParseAddr(a))
	}
	localAddrs = func() ([]netip.Addr, error) { return as, nil }
}

// install-units and upgrade warn, and go on, when sg-edge exists on this
// host and public_listen is not one of its addresses; before sg-edge exists
// they say nothing (the socket binds the address at boot).
func TestPublicListenNotOnThisHostIsWarnedOf(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sheerglassd.yaml")
	body := "listen: \"100.64.0.9:7700\"\npublic_listen: \"10.254.254.128:7701\"\nstate_dir: " + filepath.ToSlash(dir) + "\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Server{PublicListen: "10.254.254.128:7701"}

	withLocalAddrs(t, "127.0.0.1", "10.254.254.1") // a new box: gateway .1
	var out bytes.Buffer
	if err := run([]string{"install-units", "-config", cfgPath, "-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "warning:") || !strings.Contains(out.String(), "10.254.254.1:7701") {
		t.Errorf("install-units output %q, want a warning naming 10.254.254.1:7701", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "sheerglassd-public.socket")); err != nil {
		t.Errorf("the socket was not written: %v", err)
	}
	out.Reset()
	if got := usablePublicListen(cfg, &out); got != cfg.PublicListen || !strings.Contains(out.String(), "10.254.254.1:7701") {
		t.Errorf("upgrade: %q, output %q", got, out.String())
	}

	withLocalAddrs(t, "127.0.0.1") // no sg-edge yet
	out.Reset()
	if err := run([]string{"install-units", "-config", cfgPath, "-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	usablePublicListen(cfg, &out)
	if strings.Contains(out.String(), "not an address of this host") {
		t.Errorf("warned before sg-edge exists: %q", out.String())
	}

	withLocalAddrs(t, "127.0.0.1", "10.254.254.128") // an older sg-edge
	out.Reset()
	if err := run([]string{"install-units", "-config", cfgPath, "-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	usablePublicListen(cfg, &out)
	if strings.Contains(out.String(), "not an address of this host") {
		t.Errorf("warned for the real gateway: %q", out.String())
	}
}
