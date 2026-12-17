package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// The audit log's files beside the database: what each holds in these tests.
const (
	headsBefore = "heads of before the upgrade"
	nextBefore  = "first heads of a run, before the upgrade"
	keyBefore   = "the signing key"
	headsNew    = "heads the new release wrote"
	keyNew      = "the key the new release moved"
)

func (b *box) stateFile(name string) string {
	return filepath.Join(filepath.Dir(b.paths.StateDB), name)
}

// fileOf is the content of the state folder's file name, "" when it isn't there.
func (b *box) fileOf(name string) string {
	got, err := os.ReadFile(b.stateFile(name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	must(b.t, err)
	return string(got)
}

// auditFiles gives the box the files of a signing server.
func (b *box) auditFiles() {
	write(b.t, b.stateFile(audit.HeadsFile), headsBefore)
	write(b.t, b.stateFile(audit.NextHeadsFile), nextBefore)
	write(b.t, b.stateFile(audit.KeyFile), keyBefore)
}

// newReleaseWrites makes the new release's start write its own heads and move
// its key, as one that ran long enough does.
func (b *box) newReleaseWrites() {
	was := b.sd.onStart
	b.sd.onStart = func() {
		if was != nil {
			was()
		}
		if b.runsNew() && StoppedRollback(b.paths.StateDB) == nil {
			write(b.t, b.stateFile(audit.HeadsFile), headsNew)
			must(b.t, os.Remove(b.stateFile(audit.NextHeadsFile)))
			write(b.t, b.stateFile(audit.KeyFile), keyNew)
		}
	}
}

func (b *box) failsHealth() {
	b.chk.server = func() error {
		if b.runsNew() {
			return errors.New("not answering")
		}
		return nil
	}
}

// The upgrade's backup has the heads files as they were before the database was
// copied, and never the signing key. A rollback to a database that signs puts
// the heads back with it and leaves the key where it is.
func TestUpgradeKeepsTheHeadsFile(t *testing.T) {
	b := newBox(t)
	b.auditFiles()
	b.newReleaseWrites()
	b.failsHealth()
	err := b.upgrader(true, false).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	dirs := b.backups()
	if len(dirs) != 1 {
		t.Fatalf("backups %v", dirs)
	}
	for name, want := range map[string]string{audit.HeadsFile: headsBefore, audit.NextHeadsFile: nextBefore, audit.KeyFile: ""} {
		got, err := os.ReadFile(filepath.Join(b.paths.Backups, dirs[0], name))
		if errors.Is(err, os.ErrNotExist) {
			got = nil
		} else {
			must(t, err)
		}
		if string(got) != want {
			t.Errorf("the backup's %s: %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{audit.HeadsFile: headsBefore, audit.NextHeadsFile: nextBefore, audit.KeyFile: keyNew} {
		if got := b.fileOf(name); got != want {
			t.Errorf("after the rollback, %s: %q, want %q", name, got, want)
		}
	}
	went := b.wentBack()
	if went.Cause != "rollback" || went.PutAside != nil {
		t.Errorf("audit.went-back.json: %+v", went)
	}
}

func (b *box) wentBack() wentBack {
	b.t.Helper()
	var w wentBack
	raw := b.fileOf(WentBackFile)
	if raw == "" {
		b.t.Fatal("no " + WentBackFile)
	}
	must(b.t, json.Unmarshal([]byte(raw), &w))
	return w
}

// A rollback to a database without any period (a release before v0.20.0) puts
// the signing key and the heads aside, renamed and never deleted, and names
// them in audit.went-back.json and in its log: the release before signs
// nothing, and the next upgrade begins a new log.
func TestFailedUpgradeLeavesNoFalseFirstSeal(t *testing.T) {
	b := oldBox(t)
	b.sd.onStart = func() {
		b.serve()
		if b.runsNew() && StoppedRollback(b.paths.StateDB) == nil {
			write(t, b.stateFile(audit.KeyFile), keyNew)
			write(t, b.stateFile(audit.HeadsFile), headsNew)
		}
	}
	b.failsHealth()
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	for _, n := range []string{audit.HeadsFile, audit.NextHeadsFile, audit.KeyFile} {
		if b.fileOf(n) != "" {
			t.Errorf("%s is left in place", n)
		}
	}
	went := b.wentBack()
	if len(went.PutAside) != 2 {
		t.Fatalf("put aside %v", went.PutAside)
	}
	for _, n := range went.PutAside {
		if !strings.HasPrefix(n, audit.KeyFile) && !strings.HasPrefix(n, audit.HeadsFile) || !strings.Contains(n, ".aside-") {
			t.Errorf("put aside as %q", n)
		}
		if got := b.fileOf(n); got != keyNew && got != headsNew {
			t.Errorf("%s holds %q", n, got)
		}
		if !strings.Contains(log.String(), n) {
			t.Errorf("the log doesn't name %s:\n%s", n, log.String())
		}
	}
	if got := audit.PutAsideKeys(filepath.Dir(b.paths.StateDB)); len(got) != 1 || !strings.HasPrefix(got[0], audit.KeyFile+".aside-") {
		t.Errorf("the next first seal finds %v put aside", got)
	}
}

// Stopped at every step of a rollback, the next start or rollback brings the
// database and its heads files together: never the backup's database with the
// newer heads, which would read as entries that are gone.
func TestRollbackPutsTheHeadsFileBack(t *testing.T) {
	if os.Getenv("SG_HEADS_KILL_ROOT") != "" {
		killedHeadsRollback(t)
		return
	}
	for _, step := range []string{"backup opened", "new server stopped", "WAL folded", "WAL set aside", "database replaced", "audit files back", "binary back", "WAL marker removed"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			b.auditFiles()
			cmd := exec.Command(os.Args[0], "-test.run=^TestRollbackPutsTheHeadsFileBack$")
			cmd.Env = append(os.Environ(), "SG_HEADS_KILL_ROOT="+filepath.Dir(b.paths.Bin), "SG_HEADS_KILL_AT="+step)
			out, err := cmd.CombinedOutput()
			if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
				t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
			}
			// While the database may be the backup's and the heads the new
			// release's, nothing starts.
			if StoppedRollback(b.paths.StateDB) == nil && b.runsNew() && b.fileOf(audit.HeadsFile) != headsNew {
				t.Error("the new release would start with the heads of before")
			}
			u := b.upgrader(true, false)
			rp, err := u.PlanRollback("", true, false)
			must(t, err)
			must(t, u.Rollback(context.Background(), rp))
			for name, want := range map[string]string{audit.HeadsFile: headsBefore, audit.NextHeadsFile: nextBefore, audit.KeyFile: keyNew} {
				if got := b.fileOf(name); got != want {
					t.Errorf("%s: %q, want %q", name, got, want)
				}
			}
			b.noLeftovers(t)
		})
	}
}

func killedHeadsRollback(t *testing.T) {
	root, at := os.Getenv("SG_HEADS_KILL_ROOT"), os.Getenv("SG_HEADS_KILL_AT")
	b := &box{t: t, paths: Paths{Bin: filepath.Join(root, "bin"), Releases: filepath.Join(root, "releases"), UnitDir: filepath.Join(root, "units"),
		StateDB: filepath.Join(root, "state", "state.db"), MasterKey: filepath.Join(root, "state", "master.key"), Backups: filepath.Join(root, "backups")},
		stage: filepath.Join(root, "stage"), chk: &fakeCheck{server: func() error { return nil }}}
	b.sd = &fakeSystemd{active: map[string]bool{units.Server: true, units.Agent: true}, fail: map[string]error{}}
	b.newReleaseWrites()
	b.failsHealth()
	rolling := false
	stop := func(step string) {
		rolling = rolling || step == "backup opened"
		if rolling && step == at {
			os.Exit(77)
		}
	}
	u := b.upgrader(true, false)
	u.Systemd, u.at = stopAfter{b.sd, stop}, stop
	t.Fatal("not stopped: ", u.Run(context.Background()))
}

// A rollback to a database without periods, stopped at every step of putting
// the key and the heads aside, is finished by the rollback run again: neither is
// left in place, each is kept under one name, and audit.went-back.json names
// them as the first run saw them.
func TestRollbackPutsTheKeyAsideAnywhere(t *testing.T) {
	if os.Getenv("SG_ASIDE_KILL_ROOT") != "" {
		killedAsideRollback(t)
		return
	}
	for _, step := range []string{"database replaced", "went back noted", "audit file put aside", "audit files back", "binary back"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			b := oldBox(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestRollbackPutsTheKeyAsideAnywhere$")
			cmd.Env = append(os.Environ(), "SG_ASIDE_KILL_ROOT="+filepath.Dir(b.paths.Bin), "SG_ASIDE_KILL_AT="+step)
			out, err := cmd.CombinedOutput()
			if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
				t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
			}
			if StoppedRollback(b.paths.StateDB) == nil && b.runsNew() {
				t.Error("the new release would start meanwhile")
			}
			b.sd.onStart = b.serve
			u := b.upgrader(true, false)
			rp, err := u.PlanRollback("", true, false)
			must(t, err)
			must(t, u.Rollback(context.Background(), rp))
			for _, n := range []string{audit.KeyFile, audit.HeadsFile} {
				if b.fileOf(n) != "" {
					t.Errorf("%s is left in place", n)
				}
			}
			went := b.wentBack()
			if len(went.PutAside) != 2 {
				t.Fatalf("put aside %v", went.PutAside)
			}
			for _, n := range went.PutAside {
				if got := b.fileOf(n); got != keyNew && got != headsNew {
					t.Errorf("%s holds %q", n, got)
				}
			}
			b.noLeftovers(t)
		})
	}
}

func killedAsideRollback(t *testing.T) {
	root, at := os.Getenv("SG_ASIDE_KILL_ROOT"), os.Getenv("SG_ASIDE_KILL_AT")
	b := &box{t: t, paths: Paths{Bin: filepath.Join(root, "bin"), Releases: filepath.Join(root, "releases"), UnitDir: filepath.Join(root, "units"),
		StateDB: filepath.Join(root, "state", "state.db"), MasterKey: filepath.Join(root, "state", "master.key"), Backups: filepath.Join(root, "backups")},
		stage: filepath.Join(root, "stage"), chk: &fakeCheck{server: func() error { return nil }}}
	b.sd = &fakeSystemd{active: map[string]bool{units.Server: true, units.Agent: true, units.Socket: true}, fail: map[string]error{}}
	b.sd.onStart = func() {
		b.serve()
		if b.runsNew() && StoppedRollback(b.paths.StateDB) == nil {
			write(t, b.stateFile(audit.KeyFile), keyNew)
			write(t, b.stateFile(audit.HeadsFile), headsNew)
		}
	}
	b.failsHealth()
	rolling := false
	stop := func(step string) {
		rolling = rolling || step == "backup opened"
		if rolling && step == at {
			os.Exit(77)
		}
	}
	u := b.upgrader(true, false)
	u.Systemd, u.at = stopAfter{b.sd, stop}, stop
	t.Fatal("not stopped: ", u.Run(context.Background()))
}
