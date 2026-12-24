package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

func TestServerUpdatePathsOnlyForTheBoxStateDir(t *testing.T) {
	p := serverUpdatePaths("/var/lib/sheerglassd/")
	if p.Request != "/var/lib/sheerglassd/upgrade-request.json" || p.Status != "/var/lib/sheerglass-update/status.json" ||
		p.Latest != "/var/lib/sheerglass-update/latest.json" {
		t.Fatalf("paths = %+v", p)
	}
	if p := serverUpdatePaths("/tmp/state"); p.Request != "" || p.Status != "" || p.Latest != "" {
		t.Fatalf("paths for another dir = %+v", p)
	}
}

type fakeAuto chan string

func (f fakeAuto) AutoUpdate(_ context.Context, org string) (string, error) { f <- org; return "", nil }

func TestAutoUpdateLoopRunsAfterTheFirstDelayAndRepeats(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := make(fakeAuto, 4)
	go runAutoUpdates(ctx, f, "default", 10*time.Millisecond, 10*time.Millisecond)
	for i := 0; i < 2; i++ {
		select {
		case org := <-f:
			if org != "default" {
				t.Fatal(org)
			}
		case <-time.After(testwait.Ceiling):
			t.Fatal("the loop did not run")
		}
	}
}

func TestRecordRollbackWritesStatusOnlyWithTheStateDir(t *testing.T) {
	var out bytes.Buffer
	missing := filepath.Join(t.TempDir(), "absent")
	recordRollback(&out, missing, "v0.4.2", "v0.4.1", "rolled back by sheerglassd rollback")
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("the state dir was created")
	}
	dir := t.TempDir()
	recordRollback(&out, dir, "v0.4.2", "v0.4.1", "rolled back by sheerglassd rollback")
	s, err := upgrade.ReadStatus(filepath.Join(dir, "status.json"))
	if err != nil || s.State != upgrade.StateRolledBack || s.From != "v0.4.2" || s.To != "v0.4.1" ||
		s.Message != "rolled back by sheerglassd rollback" {
		t.Fatalf("status = %+v, %v", s, err)
	}
	if out.Len() != 0 {
		t.Fatalf("output %q", out.String())
	}
}

func TestRecordRollbackWarnsWhenItCannotWrite(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "status.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json", "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	recordRollback(&out, dir, "v0.4.2", "v0.4.1", "rolled back by sheerglassd rollback")
	if !strings.Contains(out.String(), "warning") {
		t.Fatalf("output %q", out.String())
	}
}

func TestRecordRollbackAddsToTheSkipList(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	recordRollback(&out, dir, "v0.4.2", "v0.4.1", "rolled back by sheerglassd rollback")
	set, err := upgrade.SkippedSet(filepath.Join(dir, "skipped.json"))
	if err != nil || !set["v0.4.2"] {
		t.Fatalf("skipped = %v, %v", set, err)
	}
}

func TestRecordRollbackWithAnUnknownVersionWarnsAndWritesNothing(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	recordRollback(&out, dir, "", "v0.4.1", "rolled back by sheerglassd rollback")
	if !strings.Contains(out.String(), "warning") || !strings.Contains(out.String(), "skip list") {
		t.Fatalf("output %q", out.String())
	}
	for _, n := range []string{"status.json", "skipped.json"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s written", n)
		}
	}
}

func TestAFailedOrRolledBackUpgradeJoinsTheSkipList(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		to      string
		outcome upgrade.Outcome
		err     error
		skipped bool
	}{
		{"v0.4.2", upgrade.Outcome{Backup: "/root/sheerglass-backups/a", Server: upgrade.PartRolledBack}, errors.New("health"), true},
		{"v0.4.3", upgrade.Outcome{Backup: "/root/sheerglass-backups/b", Server: upgrade.PartUnchanged}, errors.New("install the release: disk full"), true},
		{"v0.4.4", upgrade.Outcome{Backup: "/root/sheerglass-backups/c", Server: upgrade.PartUpgraded}, nil, false},
	} {
		r := &statusReporter{path: filepath.Join(dir, "status.json"), base: upgrade.Status{From: "v0.4.0", To: c.to}}
		r.start()
		r.finish(c.outcome, c.err)
		set, _ := upgrade.SkippedSet(filepath.Join(dir, "skipped.json"))
		if set[c.to] != c.skipped {
			t.Errorf("%s: skipped = %v", c.to, set[c.to])
		}
	}
}

func TestAnUpgradeThatNeverStartedIsNotSkipped(t *testing.T) {
	dir := t.TempDir()
	r := &statusReporter{path: filepath.Join(dir, "status.json"), base: upgrade.Status{From: "v0.4.0", To: "v0.4.2"}}
	r.finish(upgrade.Outcome{}, errors.New("another upgrade is already running"))
	if s, err := upgrade.ReadStatus(filepath.Join(dir, "status.json")); err != nil || s.State != upgrade.StateFailed {
		t.Fatalf("status = %+v, %v", s, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "skipped.json")); err == nil {
		t.Fatal("a refusal before the upgrade started was skipped")
	}
}

// Run refuses before the box changes (the running release fails its
// health check, a node has not reported): the upgrade started but took no
// backup, so a transient box state does not skip the release for good.
func TestARefusalBeforeTheBoxChangedIsNotSkipped(t *testing.T) {
	dir := t.TempDir()
	r := &statusReporter{path: filepath.Join(dir, "status.json"), base: upgrade.Status{From: "v0.4.0", To: "v0.4.2", Auto: true}}
	r.start()
	r.finish(upgrade.Outcome{}, errors.New("the running release fails its health check"))
	s, err := upgrade.ReadStatus(filepath.Join(dir, "status.json"))
	if err != nil || s.State != upgrade.StateFailed {
		t.Fatalf("status = %+v, %v", s, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "skipped.json")); err == nil {
		t.Fatal("a refusal before the box changed was skipped")
	}
}

// What the upgrade says on its way is in the status file, the release token
// not.
func TestProgressIsInTheStatus(t *testing.T) {
	dir := t.TempDir()
	r := &statusReporter{path: filepath.Join(dir, "status.json"), base: upgrade.Status{From: "v0.4.0", To: "v0.4.2", Auto: true}}
	r.addSecret("tok-123")
	r.progress("The control plane is encrypting its database, 3 of 9 (tok-123). Apps keep running.")
	s, err := upgrade.ReadStatus(filepath.Join(dir, "status.json"))
	if err != nil || s.State != upgrade.StateUpgrading || s.From != "v0.4.0" || s.To != "v0.4.2" || !s.Auto {
		t.Fatalf("status = %+v, %v", s, err)
	}
	if s.Message != "The control plane is encrypting its database, 3 of 9 (***). Apps keep running." {
		t.Errorf("message %q", s.Message)
	}
}
