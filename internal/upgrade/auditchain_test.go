package upgrade

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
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
// its key, as one that ran long enough does. Its audit tables differ from the
// release before's (an index more), so a rollback can't carry its log over and
// puts the heads back instead.
func (b *box) newReleaseWrites() {
	was := b.sd.onStart
	b.sd.onStart = func() {
		if was != nil {
			was()
		}
		if b.runsNew() && StoppedRollback(b.paths.StateDB) == nil {
			onDB(b.t, b.paths.StateDB, func(db *sql.DB) {
				if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS audit_newer ON audit (at)`); err != nil {
					b.t.Fatal(err)
				}
			})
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
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	err := u.Run(context.Background())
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
	if went.Cause != "rollback" || went.PutAside != nil || went.Carried {
		t.Errorf("audit.went-back.json: %+v", went)
	}
	if !strings.Contains(log.String(), "not carried over (the audit log's tables differ") {
		t.Errorf("the log doesn't say why the audit log stayed:\n%s", log.String())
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
			// "went back noted" is before anything changes: the new release may
			// start on its own database then.
			if step != "went back noted" && StoppedRollback(b.paths.StateDB) == nil && b.runsNew() {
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

// rollbackCheck is a Checker whose rollback's own check is told apart.
type rollbackCheck struct {
	*fakeCheck
	after func() error
}

func (c rollbackCheck) AfterRollback() Checker {
	return &fakeCheck{version: c.version, server: c.after, node: c.node}
}

// The server that a rollback started is checked as such (RollbackChecker), so
// that what the database put back explains is never a failed rollback.
func TestRollbackChecksApart(t *testing.T) {
	b := newBox(t)
	b.failsHealth()
	var asked int
	u := b.upgrader(true, false)
	u.Check = rollbackCheck{b.chk, func() error { asked++; return nil }}
	if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "rolled back to the previous release") {
		t.Fatalf("err = %v", err)
	}
	if asked == 0 {
		t.Error("the rollback's own check was not the rollback's")
	}
}

// signingLog is the box's audit log, as a release that signs keeps it.
func (b *box) signingLog(fn func(ctx context.Context, l *audit.Log)) {
	b.t.Helper()
	st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master})
	must(b.t, err)
	defer st.Close()
	l := audit.New(st, audit.WithSigner(audit.FileSigner(filepath.Dir(b.paths.StateDB), storetest.Master)))
	fn(context.Background(), l)
	must(b.t, l.Keep(context.Background()))
}

func (b *box) appendTo(ctx context.Context, l *audit.Log, org string, n int) {
	b.t.Helper()
	for range n {
		_, err := l.Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: "test.done"})
		must(b.t, err)
	}
}

// signingBox is a box whose release signs its log, and whose new release, once
// started, writes more entries (of an organisation the database before doesn't
// have too, under a records key of its own) and moves the key.
func signingBox(t *testing.T) *box {
	b := newBox(t)
	b.signingLog(func(ctx context.Context, l *audit.Log) {
		must(t, l.Start(ctx))
		b.appendTo(ctx, l, "default", 3)
	})
	b.sd.onStart = func() {
		if !b.runsNew() || StoppedRollback(b.paths.StateDB) != nil || b.fileOf("new release ran") != "" {
			return
		}
		write(t, b.stateFile("new release ran"), "yes")
		b.rotateDataKeys()
		b.signingLog(func(ctx context.Context, l *audit.Log) {
			b.appendTo(ctx, l, "default", 2)
			b.appendTo(ctx, l, "neworg", 1)
			must(t, l.MoveKey(ctx))
		})
		if b.differ {
			onDB(t, b.paths.StateDB, func(db *sql.DB) {
				_, err := db.Exec(`CREATE INDEX audit_newer ON audit (at)`)
				must(t, err)
			})
		}
	}
	b.failsHealth()
	return b
}

// A rollback that can't carry the log over says in audit.went-back.json, and in
// its log, which entries of each log it took away: what an alert compares with
// what a node or a computer saw.
func TestRollbackRecordsWhatItTookAway(t *testing.T) {
	b := signingBox(t)
	b.differ = true
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	u.Paths.WentBackCopy = filepath.Join(t.TempDir(), "update", WentBackFile)
	if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	went := b.wentBack()
	want := []audit.LostRange{{Org: "default", From: 4, To: 5}, {Org: "neworg", From: 1, To: 1}}
	if went.Carried || fmt.Sprint(went.Lost) != fmt.Sprint(want) {
		t.Errorf("%s: %+v, want lost %v", WentBackFile, went, want)
	}
	if !strings.Contains(log.String(), "takes entries 4 to 5 of the log of default away") {
		t.Errorf("the log doesn't say what was taken away:\n%s", log.String())
	}
	if !went.Explains("default", 5) || went.Explains("default", 6) || went.Explains("default", 3) {
		t.Errorf("Explains: %+v", went.Lost)
	}
	// Root keeps a copy that the server's user can't change, and it agrees.
	if w, ok, err := audit.ReadWentBackOf(filepath.Dir(b.paths.StateDB), u.Paths.WentBackCopy); err != nil || !ok || w.Word != audit.Confirmed {
		t.Errorf("root's copy: %+v, %v, %v", w, ok, err)
	}
}

// rotateDataKeys is rotate-keys, run to its end by the new release: its
// entries from then on are sealed with keys the database before doesn't have.
func (b *box) rotateDataKeys() {
	b.t.Helper()
	st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master})
	must(b.t, err)
	defer st.Close()
	ctx := context.Background()
	_, err = st.StartRotation(ctx)
	must(b.t, err)
	for {
		left, err := st.RotateStep(ctx, 1000)
		must(b.t, err)
		if left == 0 {
			return
		}
	}
}

// rotatedOut is how many data keys of the database are rotated out: what the
// server takes for a rotation that isn't finished.
func (b *box) rotatedOut() int {
	b.t.Helper()
	n := 0
	onDB(b.t, b.paths.StateDB, func(db *sql.DB) {
		must(b.t, db.QueryRow(`SELECT count(*) FROM data_keys WHERE active=0`).Scan(&n))
	})
	return n
}

// checkedLog is the check of every log of the box, by a process of its own.
func (b *box) checkedLog() audit.BoxResult {
	b.t.Helper()
	var r audit.BoxResult
	b.signingLog(func(ctx context.Context, l *audit.Log) {
		var err error
		r, err = l.CheckAll(ctx, 0)
		must(b.t, err)
	})
	return r
}

// A rollback between two releases that both sign carries the audit log over,
// with the data keys its entries need: the log never goes back, the key that
// moved still fits, and nobody has to accept anything. Entries of what the
// database put back doesn't have stay: they did happen.
func TestRollbackCarriesTheLogOver(t *testing.T) {
	if os.Getenv("SG_CARRY_KILL_ROOT") != "" {
		killedCarry(t)
		return
	}
	check := func(t *testing.T, b *box) {
		t.Helper()
		if r := b.checkedLog(); r.State() != audit.Intact {
			t.Errorf("after the rollback the log is %s: %+v", r.State(), r.Problems)
		}
		var entries, orgs int
		onDB(t, b.paths.StateDB, func(db *sql.DB) {
			must(t, db.QueryRow(`SELECT count(*), count(DISTINCT org_id) FROM audit WHERE org_id IN ('default','neworg')`).Scan(&entries, &orgs))
		})
		if entries < 6 || orgs != 2 {
			t.Errorf("the log has %d entries of %d organisations: it went back", entries, orgs)
		}
		if went := b.wentBack(); !went.Carried {
			t.Errorf("%s: %+v", WentBackFile, went)
		}
		// The keys that came with the log were folded into the database's
		// own: nothing looks like a rotation that nobody ran.
		if n := b.rotatedOut(); n != 0 {
			t.Errorf("%d data keys look rotated out", n)
		}
		b.noLeftovers(t)
	}
	t.Run("whole", func(t *testing.T) {
		b := signingBox(t)
		var log bytes.Buffer
		u := b.upgrader(true, false)
		u.Log = &log
		if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("err = %v", err)
		}
		if b.fileOf("new release ran") == "" {
			t.Fatal("the new release never ran")
		}
		check(t, b)
		if !strings.Contains(log.String(), "carried over") {
			t.Errorf("the log doesn't say so:\n%s", log.String())
		}
	})
	for _, step := range []string{"backup opened", "new server stopped", "log carried over", "WAL folded", "WAL set aside", "database replaced", "audit files back", "binary back", "WAL marker removed"} {
		t.Run("stopped at "+step, func(t *testing.T) {
			t.Parallel()
			b := signingBox(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestRollbackCarriesTheLogOver$")
			cmd.Env = append(os.Environ(), "SG_CARRY_KILL_ROOT="+filepath.Dir(b.paths.Bin), "SG_CARRY_KILL_AT="+step)
			out, err := cmd.CombinedOutput()
			if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
				t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
			}
			if StoppedRollback(b.paths.StateDB) == nil && b.runsNew() {
				if r := b.checkedLog(); r.State() != audit.Intact {
					t.Errorf("the new release would start on a log that is %s: %+v", r.State(), r.Problems)
				}
			}
			u := b.upgrader(true, false)
			rp, err := u.PlanRollback("", true, false)
			must(t, err)
			must(t, u.Rollback(context.Background(), rp))
			check(t, b)
		})
	}
}

func killedCarry(t *testing.T) {
	root, at := os.Getenv("SG_CARRY_KILL_ROOT"), os.Getenv("SG_CARRY_KILL_AT")
	b := &box{t: t, paths: Paths{Bin: filepath.Join(root, "bin"), Releases: filepath.Join(root, "releases"), UnitDir: filepath.Join(root, "units"),
		StateDB: filepath.Join(root, "state", "state.db"), MasterKey: filepath.Join(root, "state", "master.key"), Backups: filepath.Join(root, "backups")},
		stage: filepath.Join(root, "stage"), chk: &fakeCheck{server: func() error { return nil }}}
	b.sd = &fakeSystemd{active: map[string]bool{units.Server: true, units.Agent: true}, fail: map[string]error{}}
	b.sd.onStart = func() {
		if !b.runsNew() || StoppedRollback(b.paths.StateDB) != nil || b.fileOf("new release ran") != "" {
			return
		}
		write(t, b.stateFile("new release ran"), "yes")
		b.rotateDataKeys()
		b.signingLog(func(ctx context.Context, l *audit.Log) {
			b.appendTo(ctx, l, "default", 2)
			b.appendTo(ctx, l, "neworg", 1)
			must(t, l.MoveKey(ctx))
		})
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

// The signing key is in no backup the upgrade makes, and the rehearsal's copy
// has none either; the rehearsal leaves the real one alone. (The state backup:
// cmd/sheerglassd.)
func TestSigningKeyInNoBackup(t *testing.T) {
	b := oldBox(t)
	b.auditFiles()
	key := b.fileOf(audit.KeyFile)
	keyInfo, err := os.Stat(b.stateFile(audit.KeyFile))
	must(t, err)
	u := b.upgrader(true, false)
	sawCopy := false
	u.at = func(step string) {
		switch step {
		case "rehearsal copied":
			sawCopy = true
			ents, err := os.ReadDir(filepath.Join(u.work, "rehearsal"))
			must(t, err)
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), "audit.") {
					t.Errorf("the rehearsal's copy has %s", e.Name())
				}
			}
		case "release installed":
			now, err := os.Stat(b.stateFile(audit.KeyFile))
			must(t, err)
			if b.fileOf(audit.KeyFile) != key || !now.ModTime().Equal(keyInfo.ModTime()) {
				t.Error("the rehearsal touched the signing key")
			}
		}
	}
	must(t, u.Run(context.Background()))
	if !sawCopy {
		t.Fatal("no rehearsal, so this proves nothing")
	}
	for _, d := range b.backups() {
		must(t, filepath.WalkDir(filepath.Join(b.paths.Backups, d), func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			if raw := b.read(p); strings.HasPrefix(e.Name(), audit.KeyFile) || bytes.Contains(raw, []byte(keyBefore)) {
				t.Errorf("the upgrade's backup has the signing key in %s", p)
			}
			return nil
		}))
	}
}
