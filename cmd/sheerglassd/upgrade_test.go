package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

func TestInstallUnitsWritesTheSocketFromListen(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	if err := os.WriteFile(cfg, []byte("org_default: default\nlisten: \"100.64.0.9:7700\"\nstate_dir: "+filepath.ToSlash(dir)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir}, out); err != nil {
		t.Fatal(err)
	}
	sock, err := os.ReadFile(filepath.Join(dir, "sheerglassd.socket"))
	if err != nil || !strings.Contains(string(sock), "ListenStream=100.64.0.9:7700") {
		t.Fatalf("socket: %v %s", err, sock)
	}
	for _, u := range []string{"sheerglassd.service", "sheerglass-agent.service"} {
		if _, err := os.Stat(filepath.Join(dir, u)); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestVersionSubcommand(t *testing.T) {
	out := &bytes.Buffer{}
	if err := run([]string{"version"}, out); err != nil || strings.TrimSpace(out.String()) != version {
		t.Fatalf("version: %v %q", err, out)
	}
}

func TestUpgradeRefusesConflictingFlags(t *testing.T) {
	if err := run([]string{"upgrade", "--server-only", "--agent-only"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "exclude") {
		t.Fatalf("err = %v", err)
	}
}

func TestReleaseConfigWritesOnlyIfAbsent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "release.yaml")
	out := &bytes.Buffer{}
	if err := run([]string{"release-config", "--path", p}, out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "wrote "+p) {
		t.Fatalf("out = %q", out)
	}
	r, err := config.LoadRelease(p)
	if err != nil {
		t.Fatal(err)
	}
	if r.Repo != release.DefaultRepo || len(r.RootKeys) != len(release.DefaultRootKeys()) {
		t.Fatalf("release.yaml = %+v", r)
	}
	if fi, err := os.Stat(p); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644) {
		t.Fatalf("mode: %v %v", fi.Mode(), err)
	}
	if err := os.WriteFile(p, []byte("repo: me/fork\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"release-config", "--path", p}, out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "repo: me/fork\n" {
		t.Fatalf("overwritten: %s", b)
	}
	if !strings.Contains(out.String(), "left as it is") {
		t.Fatalf("out = %q", out)
	}
	if err := run([]string{"release-config", "--path", filepath.Join(t.TempDir(), "nodir", "release.yaml")}, out); err == nil {
		t.Fatal("a missing directory was not an error")
	}
}

// The server writes the file that the unit watches, and looks for that unit.
func TestTheCheckUnitWatchesTheServersRequest(t *testing.T) {
	all, err := units.All("127.0.0.1:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	p := serverUpdatePaths("/var/lib/sheerglassd")
	if p.CheckUnit != "/etc/systemd/system/sheerglass-update-check.path" || p.Check != "/var/lib/sheerglass-update/check.json" {
		t.Fatalf("%+v", p)
	}
	for _, u := range all {
		if u.Name == units.CheckPath && strings.Contains(u.Content, "\nPathChanged="+p.CheckRequest+"\n") {
			return
		}
	}
	t.Fatalf("no unit watches %s", p.CheckRequest)
}

func TestInstallUnitsWritesTheUpdateUnits(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	if err := os.WriteFile(cfg, []byte("listen: \"100.64.0.9:7700\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"install-units", "-config", cfg, "-dir", dir}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"sheerglass-update.path", "sheerglass-update.service", "sheerglass-update-check.timer", "sheerglass-update-check.service", "sheerglass-update-check.path"} {
		if _, err := os.Stat(filepath.Join(dir, u)); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}
