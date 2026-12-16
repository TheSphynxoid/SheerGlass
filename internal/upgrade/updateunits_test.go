package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

const (
	triggerNames  = units.UpdatePath + " " + units.CheckTimer + " " + units.CheckPath
	enableUpdates = "enable --now " + triggerNames
)

func updateUnits(t *testing.T) []units.Unit {
	t.Helper()
	all, err := units.All(listen, "")
	must(t, err)
	var out []units.Unit
	for _, u := range all {
		for _, n := range units.UpdateNames {
			if u.Name == n {
				out = append(out, u)
			}
		}
	}
	if len(out) != 5 {
		t.Fatalf("update units = %d", len(out))
	}
	return out
}

func (b *box) failNewServer() {
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return errors.New("not answering")
		}
		return nil
	}
}

func (b *box) callsAbout(unit string) []string {
	var out []string
	for _, c := range b.sd.calls {
		if strings.Contains(c, unit) {
			out = append(out, c)
		}
	}
	return out
}

// A box from before the update units gets them with its server upgrade,
// and the path unit and the timer are enabled once the server is healthy.
func TestUpdateUnitsAbsentBeforeAreInstalledAndEnabled(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	for _, u := range updateUnits(t) {
		if string(b.read(filepath.Join(b.paths.UnitDir, u.Name))) != u.Content {
			t.Errorf("%s not installed", u.Name)
		}
	}
	calls := strings.Join(b.sd.calls, "|")
	if !strings.HasSuffix(calls, "enable sheerglassd.socket sheerglassd.service|"+enableUpdates) {
		t.Fatalf("calls = %s", calls)
	}
}

// An agent-only upgrade does not touch the server tier's update units.
func TestAgentOnlyUpgradeLeavesTheUpdateUnits(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(false, true).Run(context.Background()))
	for _, n := range units.UpdateNames {
		if fileExists(filepath.Join(b.paths.UnitDir, n)) {
			t.Errorf("%s written by an agent-only upgrade", n)
		}
	}
	if got := b.callsAbout("sheerglass-update"); len(got) != 0 {
		t.Fatalf("calls = %v", got)
	}
}

// A server that fails its check takes the update units it brought with it:
// disabled, then removed.
func TestRollbackDisablesAndRemovesUpdateUnitsAbsentBefore(t *testing.T) {
	b := newBox(t)
	b.failNewServer()
	err := b.upgrader(true, false).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	for _, n := range units.UpdateNames {
		if fileExists(filepath.Join(b.paths.UnitDir, n)) {
			t.Errorf("%s left behind by the rollback", n)
		}
	}
	calls := strings.Join(b.sd.calls, "|")
	if strings.Contains(calls, enableUpdates) {
		t.Fatalf("an unhealthy server's update units were enabled: %s", calls)
	}
	if !strings.Contains(calls, "disable --now "+triggerNames) {
		t.Fatalf("not disabled: %s", calls)
	}
}

// A rollback after the fact also disables and removes them.
func TestManualRollbackDisablesAndRemovesUpdateUnitsAbsentBefore(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	b.sd.calls = nil
	must(t, u.Rollback(context.Background(), rp))
	for _, n := range units.UpdateNames {
		if fileExists(filepath.Join(b.paths.UnitDir, n)) {
			t.Errorf("%s left behind", n)
		}
	}
	calls := strings.Join(b.sd.calls, "|")
	if !strings.Contains(calls, "disable --now "+triggerNames) {
		t.Fatalf("calls = %s", calls)
	}
	if strings.Index(calls, "disable --now") > strings.LastIndex(calls, "daemon-reload") {
		t.Fatalf("disabled after the reload: %s", calls)
	}
}

// Update units that are already as the release has them are neither
// rewritten, nor enabled again (the owner may have disabled them), nor
// touched by a rollback.
func TestUnchangedUpdateUnitsAreUntouched(t *testing.T) {
	b := newBox(t)
	for _, u := range updateUnits(t) {
		write(t, filepath.Join(b.paths.UnitDir, u.Name), u.Content)
	}
	stamp := func() map[string]os.FileInfo {
		m := map[string]os.FileInfo{}
		for _, n := range units.UpdateNames {
			fi, err := os.Stat(filepath.Join(b.paths.UnitDir, n))
			must(t, err)
			m[n] = fi
		}
		return m
	}
	before := stamp()
	must(t, b.upgrader(true, false).Run(context.Background()))
	if got := b.callsAbout("sheerglass-update"); len(got) != 0 {
		t.Fatalf("calls = %v", got)
	}
	for n, fi := range stamp() {
		if !os.SameFile(fi, before[n]) {
			t.Errorf("%s rewritten", n)
		}
	}

	// And a failed upgrade leaves them as they were.
	b2 := newBox(t)
	for _, u := range updateUnits(t) {
		write(t, filepath.Join(b2.paths.UnitDir, u.Name), u.Content)
	}
	b2.failNewServer()
	if err := b2.upgrader(true, false).Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	for _, u := range updateUnits(t) {
		if string(b2.read(filepath.Join(b2.paths.UnitDir, u.Name))) != u.Content {
			t.Errorf("%s changed by the rollback", u.Name)
		}
	}
	if got := b2.callsAbout("sheerglass-update"); len(got) != 0 {
		t.Fatalf("calls = %v", got)
	}
}

// Changed update units are rewritten and their path unit and timer
// re-armed if they run (try-restart: a disabled one stays off); a rollback
// puts the previous files back.
func TestChangedUpdateUnitsAreRewrittenAndRestored(t *testing.T) {
	b := newBox(t)
	for _, n := range units.UpdateNames {
		write(t, filepath.Join(b.paths.UnitDir, n), "old "+n)
	}
	must(t, b.upgrader(true, false).Run(context.Background()))
	for _, u := range updateUnits(t) {
		if string(b.read(filepath.Join(b.paths.UnitDir, u.Name))) != u.Content {
			t.Errorf("%s not rewritten", u.Name)
		}
	}
	calls := strings.Join(b.sd.calls, "|")
	if strings.Contains(calls, "enable --now") || !strings.Contains(calls, "try-restart "+triggerNames) {
		t.Fatalf("calls = %s", calls)
	}

	b2 := newBox(t)
	for _, n := range units.UpdateNames {
		write(t, filepath.Join(b2.paths.UnitDir, n), "old "+n)
	}
	b2.failNewServer()
	if err := b2.upgrader(true, false).Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	for _, n := range units.UpdateNames {
		if got := string(b2.read(filepath.Join(b2.paths.UnitDir, n))); got != "old "+n {
			t.Errorf("%s = %q after the rollback", n, got)
		}
	}
	if calls := strings.Join(b2.sd.calls, "|"); strings.Contains(calls, "disable --now") {
		t.Fatalf("units present before were disabled: %s", calls)
	}
}

const timerEnabled = "is-enabled --quiet " + units.CheckTimer

// A box from before the check's path unit gets that one, enabled only where
// the check timer is: who turned the others off has decided. A rollback takes
// it away again.
func TestTheCheckPathUnitIsAddedToTheOthers(t *testing.T) {
	old := func(b *box) {
		for _, u := range updateUnits(t) {
			if u.Name != units.CheckPath {
				write(t, filepath.Join(b.paths.UnitDir, u.Name), u.Content)
			}
		}
	}
	b := newBox(t)
	old(b)
	must(t, b.upgrader(true, false).Run(context.Background()))
	if got := b.callsAbout("sheerglass-update"); len(got) != 2 || got[0] != timerEnabled || got[1] != "enable --now "+units.CheckPath {
		t.Fatalf("calls = %v", got)
	}
	// The timer is off.
	b = newBox(t)
	old(b)
	b.sd.fail[timerEnabled] = errors.New("exit status 1")
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	must(t, u.Run(context.Background()))
	if got := b.callsAbout("sheerglass-update"); len(got) != 1 || got[0] != timerEnabled {
		t.Fatalf("calls = %v", got)
	}
	if !fileExists(filepath.Join(b.paths.UnitDir, units.CheckPath)) {
		t.Error("the unit is not installed")
	}
	if !strings.Contains(log.String(), "systemctl enable --now "+units.CheckPath) || strings.Contains(log.String(), "warning") {
		t.Errorf("log: %s", log.String())
	}
	// Once there and off, it stays off, whatever the timer is.
	b.sd.calls = nil
	delete(b.sd.fail, timerEnabled)
	write(t, filepath.Join(b.paths.UnitDir, units.CheckPath), "older")
	u = b.upgrader(true, false)
	u.Now = func() time.Time { return time.Now().Add(time.Hour) } // a backup folder is named by the second
	must(t, u.Run(context.Background()))
	for _, c := range b.callsAbout(units.CheckPath) {
		if strings.HasPrefix(c, "enable") {
			t.Errorf("enabled later: %s", c)
		}
	}
	// The timer's file was deleted, which is no opt-out: it comes back, and
	// nothing is asked about it.
	b = newBox(t)
	old(b)
	must(t, os.Remove(filepath.Join(b.paths.UnitDir, units.CheckTimer)))
	b.sd.fail[timerEnabled] = errors.New("exit status 1")
	must(t, b.upgrader(true, false).Run(context.Background()))
	if got := b.callsAbout("sheerglass-update"); len(got) != 1 || got[0] != "enable --now "+units.CheckTimer+" "+units.CheckPath {
		t.Fatalf("calls = %v", got)
	}
	b = newBox(t)
	old(b)
	b.failNewServer()
	if err := b.upgrader(true, false).Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if got := b.callsAbout("sheerglass-update"); len(got) != 1 || got[0] != "disable --now "+units.CheckPath {
		t.Fatalf("calls = %v", got)
	}
	for _, u := range updateUnits(t) {
		if got := fileExists(filepath.Join(b.paths.UnitDir, u.Name)); got != (u.Name != units.CheckPath) {
			t.Errorf("%s there: %v", u.Name, got)
		}
	}
}

// Failing to enable the update units does not roll back a healthy server:
// the upgrade succeeds, and its log and manifest carry the warning.
func TestEnablingUpdateUnitsFailingIsAWarning(t *testing.T) {
	b := newBox(t)
	b.sd.fail[enableUpdates] = errors.New("unit masked")
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	must(t, u.Run(context.Background()))
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("server not upgraded")
	}
	if !strings.Contains(log.String(), "warning: enabling the update units") || !strings.Contains(log.String(), "unit masked") {
		t.Fatalf("log: %s", log.String())
	}
	bk := b.backups()
	m, err := readManifest(filepath.Join(b.paths.Backups, bk[0]))
	must(t, err)
	if m.Server != PartUpgraded || len(m.Warnings) != 1 || !strings.Contains(m.Warnings[0], "unit masked") {
		t.Fatalf("manifest = %+v", m)
	}
	raw := b.read(filepath.Join(b.paths.Backups, bk[0], "manifest.json"))
	var any map[string]any
	must(t, json.Unmarshal(raw, &any))
	if _, ok := any["warnings"]; !ok {
		t.Fatalf("manifest.json: %s", raw)
	}
	if ev := b.chk.events[len(b.chk.events)-1]; ev.Event != EventCompleted || ev.Error != "" {
		t.Fatalf("events = %+v", b.chk.events)
	}
}

// The upgrade writes release.yaml with the defaults when it is absent, and
// never overwrites one that is there.
func TestUpgradeWritesReleaseConfigOnlyIfAbsent(t *testing.T) {
	b := newBox(t)
	etc := filepath.Join(t.TempDir(), "etc")
	must(t, os.Mkdir(etc, 0o750))
	b.paths.ReleaseConfig = filepath.Join(etc, "release.yaml")
	must(t, b.upgrader(true, true).Run(context.Background()))
	want, err := config.DefaultReleaseYAML()
	must(t, err)
	if got := b.read(b.paths.ReleaseConfig); !bytes.Equal(got, want) {
		t.Fatalf("release.yaml = %s", got)
	}
	if _, err := config.LoadRelease(b.paths.ReleaseConfig); err != nil {
		t.Fatal(err)
	}

	write(t, b.paths.ReleaseConfig, "repo: me/fork\n")
	b2 := newBox(t)
	b2.paths.ReleaseConfig = b.paths.ReleaseConfig
	must(t, b2.upgrader(false, true).Run(context.Background()))
	if got := string(b.read(b.paths.ReleaseConfig)); got != "repo: me/fork\n" {
		t.Fatalf("overwritten: %s", got)
	}
}

// A box without /etc/sheerglass (or any failure to write release.yaml)
// does not fail the upgrade.
func TestUpgradeGoesOnWithoutReleaseConfigDir(t *testing.T) {
	b := newBox(t)
	b.paths.ReleaseConfig = filepath.Join(t.TempDir(), "missing", "release.yaml")
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	must(t, u.Run(context.Background()))
	if !strings.Contains(log.String(), "warning: release.yaml") {
		t.Fatalf("log: %s", log.String())
	}
}

// A failure to put the update units back does not stop the server's
// rollback: the previous server is started again, and the manifest says
// what was left.
func TestServerRollbackGoesOnWhenUpdateUnitsCannotBeRestored(t *testing.T) {
	b := newBox(t)
	for _, n := range units.UpdateNames {
		write(t, filepath.Join(b.paths.UnitDir, n), "old "+n)
	}
	b.failNewServer()
	// Once the new server runs, the backup's copy of one update unit is lost.
	b.sd.onStart = func() {
		if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return
		}
		for _, d := range b.dirs() {
			os.Remove(filepath.Join(d, units.UpdatePath))
		}
	}
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back to the previous release") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("server not rolled back")
	}
	if calls := strings.Join(b.sd.calls, "|"); !strings.HasSuffix(calls, "start sheerglassd.service") {
		t.Fatalf("the previous server was not started: %s", calls)
	}
	if !strings.Contains(log.String(), "warning: restoring the update units") {
		t.Fatalf("log: %s", log.String())
	}
	m, err := readManifest(b.dirs()[0])
	must(t, err)
	if m.Server != PartRolledBack || len(m.Warnings) == 0 || !strings.Contains(m.Warnings[0], "update units") {
		t.Fatalf("manifest = %+v", m)
	}
}
