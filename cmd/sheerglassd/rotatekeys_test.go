package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// madeUpNextMaster is the master key every test rotation makes.
var madeUpNextMaster = bytes.Repeat([]byte{0x6b}, atrest.KeySize)

// fakeRestarts records rotate-keys' systemctl calls. A try-restart runs
// onRestart, which is a server that starts (nil: it doesn't); with inactive, no
// server runs (serverHoldsState).
type fakeRestarts struct {
	mu        sync.Mutex
	calls     []string
	onRestart func() error
	inactive  bool
}

func (f *fakeRestarts) Systemctl(_ context.Context, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	switch {
	case args[0] == "try-restart" && f.onRestart != nil && !f.inactive:
		return f.onRestart()
	}
	return nil
}

// serverStarts is a restart of the server of the state folder: it notes the key
// it seals with, as sheerglassd does at its start.
func serverStarts(state string) func() error {
	return func() error {
		keys, err := loadMasters(state)
		if err != nil {
			return err
		}
		return noteSealingKey(state, keys.current, keys.next)
	}
}

// rotBox is a box with three upgrade backups, each with a copy of its
// database, and rotate-keys' use of the box replaced.
type rotBox struct {
	*box
	state, backups, lock string
	old                  []byte
	restarts             *fakeRestarts
	flags                []string // rotate-keys --master's others
}

func newRotBox(t *testing.T) *rotBox {
	t.Helper()
	b := &rotBox{box: newBox(t), backups: filepath.Join(t.TempDir(), "backups"), lock: filepath.Join(t.TempDir(), "upgrade.lock")}
	b.state = filepath.Join(b.dir, "state")
	var err error
	if b.old, err = secrets.ReadMasterKey(filepath.Join(b.state, masterKeyFile)); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		copy := filepath.Join(t.TempDir(), "copy.db")
		if err := b.st.Backup(context.Background(), copy); err != nil {
			t.Fatal(err)
		}
		db, err := os.ReadFile(copy)
		if err != nil {
			t.Fatal(err)
		}
		dbBackupFolder(t, filepath.Join(b.backups, fmt.Sprintf("2026120%dT000000Z", i+1)), db, b.old, i)
	}
	b.restarts = &fakeRestarts{onRestart: serverStarts(b.state)}
	b.replace(t)
	return b
}

// dbBackupFolder is backupFolder with a database in it.
func dbBackupFolder(t *testing.T, dir string, db, master []byte, n int) {
	t.Helper()
	key, err := atrest.MasterKey(master)
	if err != nil {
		t.Fatal(err)
	}
	label := fmt.Sprintf("upgrade-backup/012345678%07x", n)
	var enc bytes.Buffer
	if err := atrest.EncryptFile(&enc, bytes.NewReader(db), master, label+"/state.db.enc"); err != nil {
		t.Fatal(err)
	}
	m, _ := json.Marshal(map[string]any{"format": 2, "key_id": key.ID().String(), "label": label, "db": true, "from": "v0.20.0",
		"time": "2026-12-16T10:00:00Z", "db_time": "2026-12-16T10:00:00Z"})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string][]byte{"state.db.enc": enc.Bytes(), "manifest.v2.json": m} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// replace puts the test's own lock, systemctl and key in rotate-keys' way.
func (b *rotBox) replace(t *testing.T) {
	oldLock, oldSD, oldRoot, oldNew, oldIn, oldOut, oldAt, oldHolds, oldNote := rotateLockFile, rotateSystemd, rotateAsRoot, newMasterKey, stdin, promptOut, rotateAt, serverHoldsState, recoveryKeyNote
	t.Cleanup(func() {
		rotateLockFile, rotateSystemd, rotateAsRoot, newMasterKey, stdin, promptOut, rotateAt, serverHoldsState, recoveryKeyNote = oldLock, oldSD, oldRoot, oldNew, oldIn, oldOut, oldAt, oldHolds, oldNote
	})
	recoveryKeyNote = filepath.Join(t.TempDir(), upgrade.RecoveryKeyNoteName)
	// A server runs unless the test says none does (serve.lock: rotatekeys_linux_test.go).
	serverHoldsState = func(string) bool { return !b.restarts.inactive }
	rotateLockFile, rotateSystemd, promptOut = b.lock, b.restarts, io.Discard
	rotateAsRoot = func() bool { return true }
	newMasterKey = func() ([]byte, string, error) {
		return bytes.Clone(madeUpNextMaster), secrets.RecoveryKey(madeUpNextMaster), nil
	}
}

// rotate runs rotate-keys --master, with typed as what the person types.
func (b *rotBox) rotate(typed string) (string, error) {
	stdin = strings.NewReader(typed)
	var out bytes.Buffer
	err := run(append([]string{"rotate-keys", "--master", "-config", b.cfg, "--backups", b.backups}, b.flags...), &out)
	return out.String(), err
}

func answers(key []byte) string { return "yes\n" + secrets.RecoveryKey(key) + "\n" }

// starts reports whether the server would start: its keys open the database.
func (b *rotBox) starts(t *testing.T) error {
	t.Helper()
	keys, err := loadMasters(b.state)
	if err != nil {
		return err
	}
	st, err := store.OpenCurrent(context.Background(), filepath.Join(b.state, stateDB), keys.options())
	if err != nil {
		return err
	}
	return st.Close()
}

// backupsOpen reports whether every backup decrypts, with one of the box's
// keys, to a database that opens with that key.
func (b *rotBox) backupsOpen(t *testing.T, masters [][]byte) error {
	t.Helper()
	ents, err := os.ReadDir(b.backups)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		var errs []error
		ok := false
		for i, m := range masters {
			out := filepath.Join(t.TempDir(), fmt.Sprintf("db-%d", i))
			_, err := upgrade.DecryptBackup(filepath.Join(b.backups, e.Name()), out, m)
			if err == nil {
				err = store.CheckKey(context.Background(), out, store.Options{Master: m})
			}
			if err == nil {
				ok = true
				break
			}
			errs = append(errs, err)
		}
		if !ok {
			return fmt.Errorf("%s: %w", e.Name(), errors.Join(errs...))
		}
	}
	return nil
}

// finished checks the box after a whole rotation.
func (b *rotBox) finished(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(b.state, masterKeyFile))
	if err != nil || !bytes.Equal(got, madeUpNextMaster) {
		t.Errorf("master.key is not the new key: %v", err)
	}
	for _, n := range []string{secrets.NextMasterKeyFile, secrets.OldMasterKeyFile, secrets.NextMasterKeyFile + ".tmp"} {
		if _, err := os.Stat(filepath.Join(b.state, n)); err == nil {
			t.Errorf("%s is left", n)
		}
	}
	if err := store.CheckKey(context.Background(), filepath.Join(b.state, stateDB), store.Options{Master: madeUpNextMaster}); err != nil {
		t.Errorf("the database doesn't open with the new key: %v", err)
	}
	if err := store.CheckKey(context.Background(), filepath.Join(b.state, stateDB), store.Options{Master: b.old}); !errors.Is(err, store.ErrWrongMasterKey) {
		t.Errorf("the database opens with the old key: %v", err)
	}
	if err := b.backupsOpen(t, [][]byte{madeUpNextMaster}); err != nil {
		t.Errorf("a backup doesn't open with the new key alone: %v", err)
	}
	if err := b.starts(t); err != nil {
		t.Errorf("the server wouldn't start: %v", err)
	}
	b.renewed(t)
	if files, err := backup.RetiredFiles(b.state); err != nil || len(files) != 1 {
		t.Errorf("the old recovery key isn't retired once: %v, %v", files, err)
	}
}

// renewed checks that the hash key and the data keys were replaced too, and
// every value sealed again: the old hash key is kept, inactive.
func (b *rotBox) renewed(t *testing.T) {
	t.Helper()
	st, err := store.Open(filepath.Join(b.state, stateDB), store.Options{Master: madeUpNextMaster})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ks, err := st.HashKeys(context.Background())
	if err != nil || len(ks) != 2 {
		t.Errorf("hash keys %d, %v: the hash key wasn't replaced", len(ks), err)
	}
	if left, err := st.RotationLeft(context.Background()); err != nil || left != 0 {
		t.Errorf("%d values aren't under the new data keys, %v", left, err)
	}
}

// masterRotationSteps are rotate-keys --master's stop points, in order.
var masterRotationSteps = []string{"next written", "server knows both keys", "data keys rewrapped", "old key kept", "old recovery key retired", "audit key moved", "new key in place",
	"server restarted", "backups rewrapped", "old key removed"}

// Stopped at every step, the server starts with the keys there (the data keys
// open), every backup opens with one of them, and the next run finishes.
func TestMasterRotationInterruptedAnywhere(t *testing.T) {
	if root := os.Getenv("SG_ROTATE_KILL_CFG"); root != "" {
		killedRotation(t)
		return
	}
	for _, step := range masterRotationSteps {
		t.Run(step, func(t *testing.T) {
			b := newRotBox(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestMasterRotationInterruptedAnywhere$")
			cmd.Env = append(os.Environ(), "SG_ROTATE_KILL_CFG="+b.cfg, "SG_ROTATE_KILL_AT="+step,
				"SG_ROTATE_KILL_BACKUPS="+b.backups, "SG_ROTATE_KILL_LOCK="+b.lock)
			out, err := cmd.CombinedOutput()
			if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
				t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
			}
			if err := b.starts(t); err != nil {
				t.Fatalf("the server wouldn't start: %v", err)
			}
			masters, err := upgrade.BoxMasters(filepath.Join(b.state, masterKeyFile))
			if err != nil {
				t.Fatal(err)
			}
			if err := b.backupsOpen(t, masters); err != nil {
				t.Fatalf("a backup doesn't open: %v", err)
			}
			// The server, started with the keys there, signs on.
			if r := b.auditOf(t); len(r.Problems) != 0 {
				t.Fatalf("the audit log after the stop: %+v", r.Problems)
			}
			said, err := b.rotate(answers(madeUpNextMaster))
			if err != nil {
				t.Fatalf("the next run: %v\n%s", err, said)
			}
			if step != masterRotationSteps[len(masterRotationSteps)-1] && !strings.Contains(said, "unfinished") {
				t.Errorf("the next run didn't say that one was unfinished:\n%s", said)
			}
			b.finished(t)
			if r := b.auditOf(t); len(r.Problems) != 0 {
				t.Errorf("the audit log after the rotation: %+v", r.Problems)
			}
		})
	}
}

// killedRotation is the process TestMasterRotationInterruptedAnywhere stops.
func killedRotation(t *testing.T) {
	b := &rotBox{box: &box{cfg: os.Getenv("SG_ROTATE_KILL_CFG")}, backups: os.Getenv("SG_ROTATE_KILL_BACKUPS"),
		lock: os.Getenv("SG_ROTATE_KILL_LOCK"), restarts: &fakeRestarts{}}
	b.restarts.onRestart = serverStarts(filepath.Join(filepath.Dir(b.cfg), "state"))
	b.replace(t)
	if etc := os.Getenv("SG_ROTATE_BOUND"); etc != "" {
		bindRotBox(t, b, etc)
	}
	at := os.Getenv("SG_ROTATE_KILL_AT")
	rotateAt = func(step string) {
		if step == at {
			os.Exit(77)
		}
	}
	said, err := b.rotate(answers(madeUpNextMaster))
	t.Fatalf("not stopped: %v\n%s", err, said)
}

// --keep-old-recovery keeps the old recovery key's restic key: nothing is
// retired, and the rotation is the same otherwise.
func TestMasterRotationKeepsOldRecoveryOnRequest(t *testing.T) {
	b := newRotBox(t)
	b.flags = []string{"--keep-old-recovery"}
	if said, err := b.rotate(answers(madeUpNextMaster)); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if files, err := backup.RetiredFiles(b.state); err != nil || len(files) != 0 {
		t.Errorf("retired: %v, %v", files, err)
	}
	b.renewed(t)
	var out bytes.Buffer
	if err := run([]string{"rotate-keys", "--keep-old-recovery", "-config", b.cfg}, &out); err == nil {
		t.Error("--keep-old-recovery without --master was taken")
	}
}

// A recovery key an earlier rotation retired whose file is damaged doesn't
// stop a rotation of the master key (nor, through it, an upgrade): it is set
// aside, said plainly and audited, and the rotation finishes.
func TestMasterRotationSetsADamagedRetiredFileAside(t *testing.T) {
	b := newRotBox(t)
	earlier := bytes.Repeat([]byte{0x5a}, atrest.KeySize)
	if err := backup.RetireRecoveryKey(b.state, earlier, b.old, func(p string, c []byte) error { return os.WriteFile(p, c, 0o600) }); err != nil {
		t.Fatal(err)
	}
	files, err := backup.RetiredFiles(b.state)
	if err != nil || len(files) != 1 {
		t.Fatalf("%v, %v", files, err)
	}
	damaged := files[0]
	c, err := os.ReadFile(damaged)
	if err != nil {
		t.Fatal(err)
	}
	c[len(c)-1] ^= 1
	if err := os.WriteFile(damaged, c, 0o600); err != nil {
		t.Fatal(err)
	}
	said, err := b.rotate(answers(madeUpNextMaster))
	if err != nil {
		t.Fatalf("a damaged retired file stops the rotation: %v\n%s", err, said)
	}
	if !strings.Contains(said, "set aside") || !strings.Contains(said, filepath.Base(damaged)) {
		t.Errorf("not said:\n%s", said)
	}
	if _, err := os.Stat(damaged + backup.DamagedSuffix); err != nil {
		t.Errorf("not kept aside: %v", err)
	}
	b.finished(t)
	if n := countAudit(t, b.state, madeUpNextMaster, "keys.retired_recovery_set_aside"); n != 1 {
		t.Errorf("audited %d times", n)
	}
}

// A whole run: the person confirms, sees the new recovery key once, types it
// back; the server restarts before anything is under the new key and after;
// it is audited without key material.
func TestRecoveryKeyShownOnce(t *testing.T) {
	b := newRotBox(t)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	recovery := secrets.RecoveryKey(madeUpNextMaster)
	said, err := b.rotate(answers(madeUpNextMaster))
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if n := strings.Count(said, recovery); n != 1 {
		t.Errorf("the recovery key is shown %d times", n)
	}
	if strings.Contains(said, secrets.RecoveryKey(b.old)) {
		t.Error("the old recovery key is shown")
	}
	b.finished(t)
	if want := []string{"try-restart sheerglassd.service", "try-restart sheerglassd.service"}; !slices.Equal(b.restarts.calls, want) {
		t.Errorf("systemctl %q", b.restarts.calls)
	}
	st, err := store.Open(filepath.Join(b.state, stateDB), store.Options{Master: madeUpNextMaster})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	es, err := audit.New(st).List(context.Background(), st.For(store.NewScope(platformAuditOrg, store.AppSet{All: true})), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range es {
		found = found || e.Action == "keys.master_rotated"
		text := fmt.Sprintf("%v %v", e.Data, e.Target)
		for _, secret := range []string{recovery, strings.ReplaceAll(recovery, "-", ""), string(madeUpNextMaster), string(b.old), secrets.RecoveryKey(b.old)} {
			if strings.Contains(text, secret) {
				t.Errorf("key material in the audit entry %s", e.Action)
			}
		}
	}
	if !found {
		t.Error("not audited")
	}
	for _, secret := range []string{recovery, strings.ReplaceAll(recovery, "-", "")} {
		if strings.Contains(logged.String(), secret) {
			t.Error("the recovery key is in the log")
		}
	}
}

// A wrong recovery key typed back, or none, changes nothing that the old key
// alone can't open; the new key is shown again by the next run.
func TestMasterRotationNeedsTheNewRecoveryKey(t *testing.T) {
	b := newRotBox(t)
	for _, typed := range []string{"yes\n" + secrets.RecoveryKey(b.old) + "\n", "yes\n", "no\n", ""} {
		said, err := b.rotate(typed)
		if err == nil {
			t.Fatalf("%q: no error\n%s", typed, said)
		}
		if strings.Contains(err.Error(), secrets.RecoveryKey(madeUpNextMaster)) || strings.Contains(err.Error(), secrets.RecoveryKey(b.old)) {
			t.Error("a recovery key is in the error")
		}
		if err := store.CheckKey(context.Background(), filepath.Join(b.state, stateDB), store.Options{Master: b.old}); err != nil {
			t.Errorf("%q: the old key alone doesn't open the database any more: %v", typed, err)
		}
		if err := b.backupsOpen(t, [][]byte{b.old}); err != nil {
			t.Errorf("%q: %v", typed, err)
		}
	}
	if said, err := b.rotate(answers(madeUpNextMaster)); err != nil || !strings.Contains(said, secrets.RecoveryKey(madeUpNextMaster)) {
		t.Fatalf("%v\n%s", err, said)
	}
	b.finished(t)
}

// While one rotation (or an upgrade) holds the lock, another is refused and
// changes nothing.
func TestOneRotationAtATime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the upgrade's lock is Linux's")
	}
	b := newRotBox(t)
	release, err := upgrade.TryLock(b.lock)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	before := dirFiles(t, b.state)
	if _, err := b.rotate(answers(madeUpNextMaster)); err == nil || !strings.Contains(err.Error(), "is running") {
		t.Errorf("err = %v", err)
	}
	if !mapsEqual(dirFiles(t, b.state), before) {
		t.Error("something changed")
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// rotate-keys --master is root's; the data keys' rotation is the server
// user's too, and finishes while the server's own store is open.
func TestRotateKeysCommand(t *testing.T) {
	b := newRotBox(t)
	rotateAsRoot = func() bool { return false }
	if _, err := b.rotate(answers(madeUpNextMaster)); err == nil || !strings.Contains(err.Error(), "as root") {
		t.Errorf("--master as another user: %v", err)
	}
	var out bytes.Buffer
	if err := run([]string{"rotate-keys", "-config", b.cfg}, &out); err != nil || !strings.Contains(out.String(), "Done") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	st, err := openBoxState(t, b.state)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if s, err := st.RotationState(context.Background()); err != nil || s.Rotated != 0 {
		t.Errorf("%+v, %v", s, err)
	}
	es, err := audit.New(st).List(context.Background(), st.For(store.NewScope(platformAuditOrg, store.AppSet{All: true})), audit.Filter{Action: "keys.rotated"})
	if err != nil || len(es) != 1 {
		t.Errorf("audited %d times, %v", len(es), err)
	}
	// The server's own store still reads and writes.
	if _, err := b.st.EnsureOrg(context.Background(), "neworg"); err != nil {
		t.Error(err)
	}
}

// The server finishes a rotation that rotate-keys left.
func TestServerFinishesARotation(t *testing.T) {
	b := newRotBox(t)
	if _, err := b.st.StartRotation(context.Background()); err != nil {
		t.Fatal(err)
	}
	var logw bytes.Buffer
	if stuck := finishRotationNow(context.Background(), b.st, audit.New(b.st), &logw); stuck {
		t.Fatal(logw.String())
	}
	if s, err := b.st.RotationState(context.Background()); err != nil || s.Rotated != 0 || !strings.Contains(logw.String(), "finished") {
		t.Errorf("%+v, %v\n%s", s, err, logw.String())
	}
	// The run that started it was never audited: the server writes it, once.
	if n := countAudit(t, b.state, b.old, "keys.rotated"); n != 1 {
		t.Errorf("keys.rotated %d times", n)
	}
}

// A key file that can't be given the server's user stops the rotation: it is
// an error, never dropped, and nothing is wrapped with the new key.
func TestMasterRotationChownFailureStops(t *testing.T) {
	b := newRotBox(t)
	old := rotateChown
	t.Cleanup(func() { rotateChown = old })
	rotateChown = func(ref string, paths ...string) error { return errors.New("chown refused") }
	if _, err := b.rotate(answers(madeUpNextMaster)); err == nil || !strings.Contains(err.Error(), "chown refused") {
		t.Fatalf("err = %v", err)
	}
	if err := store.CheckKey(context.Background(), filepath.Join(b.state, stateDB), store.Options{Master: b.old}); err != nil {
		t.Errorf("something is under the new key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.state, secrets.NextMasterKeyFile)); err == nil {
		t.Error("master.key.next is there although it couldn't be given its owner")
	}
}

// A rollback of the server is refused while a rotation of the master key is
// unfinished, and names the command that finishes it; then it goes.
func TestRollbackRefusedDuringARotation(t *testing.T) {
	if os.Getenv("SG_ROTATE_KILL_CFG") != "" {
		killedRotation(t)
		return
	}
	for _, step := range []string{"next written", "data keys rewrapped", "new key in place"} {
		t.Run(step, func(t *testing.T) {
			b := newRotBox(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestRollbackRefusedDuringARotation$")
			cmd.Env = append(os.Environ(), "SG_ROTATE_KILL_CFG="+b.cfg, "SG_ROTATE_KILL_AT="+step,
				"SG_ROTATE_KILL_BACKUPS="+b.backups, "SG_ROTATE_KILL_LOCK="+b.lock)
			if out, err := cmd.CombinedOutput(); !strings.Contains(fmt.Sprint(err), "77") {
				t.Fatalf("not stopped: %v\n%s", err, out)
			}
			u := &upgrade.Upgrader{Paths: upgrade.Paths{Backups: b.backups, MasterKey: filepath.Join(b.state, masterKeyFile),
				StateDB: filepath.Join(b.state, stateDB)}, Log: io.Discard, DBOptions: dbOptions}
			before := dirFiles(t, b.state)
			if _, err := u.PlanRollback("", true, false); !errors.Is(err, upgrade.ErrRotationUnfinished) || !strings.Contains(err.Error(), "rotate-keys --master") {
				t.Errorf("plan: %v", err)
			}
			if err := u.Rollback(context.Background(), &upgrade.RollbackPlan{Dir: filepath.Join(b.backups, "20261203T000000Z"), Server: true}); !errors.Is(err, upgrade.ErrRotationUnfinished) {
				t.Errorf("rollback: %v", err)
			}
			if !mapsEqual(dirFiles(t, b.state), before) {
				t.Error("the state folder changed")
			}
			if _, err := b.rotate(answers(madeUpNextMaster)); err != nil {
				t.Fatal(err)
			}
			if _, err := u.PlanRollback("", true, false); errors.Is(err, upgrade.ErrRotationUnfinished) {
				t.Errorf("still refused once finished: %v", err)
			}
		})
	}
}

// countAudit is how many entries of action the box's audit log has.
func countAudit(t *testing.T, state string, master []byte, action string) int {
	t.Helper()
	st, err := store.Open(filepath.Join(state, stateDB), store.Options{Master: master})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	es, err := audit.New(st).List(context.Background(), st.For(store.NewScope(platformAuditOrg, store.AppSet{All: true})), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

// A run killed before its audit entry: the next run writes it, once.
func TestRotationAuditedOnceAfterAKill(t *testing.T) {
	if os.Getenv("SG_ROTATE_KILL_CFG") != "" {
		killedRotation(t)
		return
	}
	b := newRotBox(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRotationAuditedOnceAfterAKill$")
	cmd.Env = append(os.Environ(), "SG_ROTATE_KILL_CFG="+b.cfg, "SG_ROTATE_KILL_AT=data keys rewrapped",
		"SG_ROTATE_KILL_BACKUPS="+b.backups, "SG_ROTATE_KILL_LOCK="+b.lock)
	if out, err := cmd.CombinedOutput(); !strings.Contains(fmt.Sprint(err), "77") {
		t.Fatalf("not stopped: %v\n%s", err, out)
	}
	if _, err := b.rotate(answers(madeUpNextMaster)); err != nil {
		t.Fatal(err)
	}
	if n := countAudit(t, b.state, madeUpNextMaster, "keys.master_rotated"); n != 1 {
		t.Errorf("keys.master_rotated %d times", n)
	}
	// The data keys: a rotation started by a run killed before its entry.
	st, err := store.Open(filepath.Join(b.state, stateDB), store.Options{Master: madeUpNextMaster})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartRotation(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	b.st.Close()
	rotateAsRoot = func() bool { return false }
	if err := run([]string{"rotate-keys", "-config", b.cfg}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if n := countAudit(t, b.state, madeUpNextMaster, "keys.rotated"); n != 1 {
		t.Errorf("keys.rotated %d times", n)
	}
}

// bindRotBox binds b's key to a made-up TPM whose files are in etc: the
// credential, the drop-in and the marker; master.key goes (when it is there).
func bindRotBox(t *testing.T, b *rotBox, etc string) {
	t.Helper()
	creds := &tpmCreds{version: 257}
	oldEnv, oldUEnv, oldCred, oldDrop := keyEnv, upgrade.KeyEnv, masterkey.CredPath, masterkey.DropInDir
	t.Cleanup(func() {
		keyEnv, upgrade.KeyEnv, masterkey.CredPath, masterkey.DropInDir = oldEnv, oldUEnv, oldCred, oldDrop
	})
	keyEnv = func() masterkey.Env { return masterkey.Env{Root: true, Creds: creds} }
	upgrade.KeyEnv = keyEnv
	masterkey.CredPath, masterkey.DropInDir = filepath.Join(etc, "master.cred"), filepath.Join(etc, "sheerglassd.service.d")
	state := filepath.Join(filepath.Dir(b.cfg), "state")
	if _, err := os.Stat(masterkey.CredPath); err == nil {
		return // the parent bound it
	}
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := secrets.ReadMasterKey(filepath.Join(state, masterKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := creds.Encrypt(context.Background(), masterkey.CredName, key, masterkey.CredPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, masterkey.BoundFile), []byte("bound\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(state, masterKeyFile)); err != nil {
		t.Fatal(err)
	}
}

// A rotation of a key bound to the TPM, stopped at every step, also between
// putting the new key into the credential and removing master.key.next, and
// inside that removal: the server starts, every backup opens with the box's
// keys, the old key is never lost, and the next run finishes.
func TestBoundMasterRotationInterruptedAnywhere(t *testing.T) {
	if os.Getenv("SG_ROTATE_KILL_CFG") != "" {
		killedRotation(t)
		return
	}
	steps := []string{"next written", "data keys rewrapped", "old key kept", "old recovery key retired", "credential replaced", "key file aside", "key file zeroed",
		"new key in place", "server restarted", "backups rewrapped"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			b := newRotBox(t)
			etc := filepath.Join(t.TempDir(), "etc")
			bindRotBox(t, b, etc)
			cmd := exec.Command(os.Args[0], "-test.run=^TestBoundMasterRotationInterruptedAnywhere$")
			cmd.Env = append(os.Environ(), "SG_ROTATE_KILL_CFG="+b.cfg, "SG_ROTATE_KILL_AT="+step, "SG_ROTATE_BOUND="+etc,
				"SG_ROTATE_KILL_BACKUPS="+b.backups, "SG_ROTATE_KILL_LOCK="+b.lock)
			if out, err := cmd.CombinedOutput(); !strings.Contains(fmt.Sprint(err), "77") {
				t.Fatalf("not stopped: %v\n%s", err, out)
			}
			if err := b.starts(t); err != nil {
				t.Fatalf("the server wouldn't start: %v", err)
			}
			masters, err := upgrade.BoxMasters(filepath.Join(b.state, masterKeyFile))
			if err != nil {
				t.Fatal(err)
			}
			if err := b.backupsOpen(t, masters); err != nil {
				t.Fatalf("a backup doesn't open: %v", err)
			}
			if said, err := b.rotate(answers(madeUpNextMaster)); err != nil {
				t.Fatalf("the next run: %v\n%s", err, said)
			}
			keys, err := loadMasters(b.state)
			if err != nil || !bytes.Equal(keys.current, madeUpNextMaster) || keys.from != masterkey.FromTPM {
				t.Fatalf("after: %v", err)
			}
			for _, n := range []string{masterKeyFile, secrets.NextMasterKeyFile, secrets.OldMasterKeyFile} {
				if _, err := os.Stat(filepath.Join(b.state, n)); err == nil {
					t.Errorf("%s is left", n)
				}
			}
			noAside(t, b.state)
			if err := b.backupsOpen(t, [][]byte{madeUpNextMaster}); err != nil {
				t.Errorf("a backup doesn't open with the new key: %v", err)
			}
		})
	}
}

// auditOf is what the audit check finds on b's state, opened as the server
// opens it, with the keys on disk.
func (b *rotBox) auditOf(t *testing.T) audit.BoxResult {
	t.Helper()
	_, st, log, err := openState(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := log.Append(ctx, audit.Entry{OrgID: "default", Actor: "test", Action: "test.entry"}); err != nil {
		t.Fatal(err)
	}
	r, err := log.CheckAll(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A rotation of the master key moves the audit log's signing key to the new
// master key too (audit.key and audit.key.next): the log goes on under the
// same log id, intact, and the old master key opens the files no more. Task 14
// left this for the merge of the audit log.
func TestMasterRotationKeepsTheLogID(t *testing.T) {
	b := newRotBox(t)
	before := b.auditOf(t)
	if len(before.Problems) != 0 || before.LogID == "" {
		t.Fatalf("before: %+v", before)
	}
	if said, err := b.rotate(answers(madeUpNextMaster)); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	b.finished(t)
	after := b.auditOf(t)
	if len(after.Problems) != 0 || after.LogID != before.LogID {
		t.Errorf("after: %+v, log id %s, want %s", after.Problems, after.LogID, before.LogID)
	}
	if err := audit.RewrapKeyFiles(context.Background(), b.st, b.state, b.old); !errors.Is(err, audit.ErrKeyFileUnopened) {
		t.Errorf("the old master key still opens audit.key: %v", err)
	}
}

// After a rotation of a key bound to the TPM, the closing line names the
// credential that holds the key, not a master.key that isn't there.
func TestBoundRotationNamesTheCredential(t *testing.T) {
	b := newRotBox(t)
	bindRotBox(t, b, filepath.Join(t.TempDir(), "etc"))
	said, err := b.rotate(answers(madeUpNextMaster))
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if !strings.Contains(said, "Only "+masterkey.CredPath) || strings.Contains(said, "Only "+filepath.Join(b.state, masterKeyFile)) {
		t.Errorf("said:\n%s", said)
	}
}

// A bind-key stopped after it installed the credential and before it
// removed master.key leaves both: a rotation of the master key then refuses,
// changes nothing, and says to finish the binding (or undo it) first.
func TestMasterRotationWaitsForAHalfDoneBinding(t *testing.T) {
	b := newRotBox(t)
	keyPath := filepath.Join(b.state, masterKeyFile)
	plain, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	bindRotBox(t, b, filepath.Join(t.TempDir(), "etc"))
	if err := os.WriteFile(keyPath, plain, 0o600); err != nil { // as a stopped bind-key leaves it
		t.Fatal(err)
	}
	cred, err := os.ReadFile(masterkey.CredPath)
	if err != nil {
		t.Fatal(err)
	}
	said, err := b.rotate(answers(madeUpNextMaster))
	if err == nil || !strings.Contains(err.Error(), "bind-key") {
		t.Fatalf("rotation over a half-done binding: %v\n%s", err, said)
	}
	if got, _ := os.ReadFile(keyPath); !bytes.Equal(got, plain) {
		t.Error("master.key changed")
	}
	if got, _ := os.ReadFile(masterkey.CredPath); !bytes.Equal(got, cred) {
		t.Error("the credential changed")
	}
	for _, n := range []string{secrets.NextMasterKeyFile, secrets.OldMasterKeyFile} {
		if _, err := os.Stat(filepath.Join(b.state, n)); err == nil {
			t.Errorf("%s was made", n)
		}
	}
	if err := b.starts(t); err != nil {
		t.Errorf("the server wouldn't start: %v", err)
	}
}

// A master.key.next that root did not put there (the server's user owns the
// folder) is not taken for an unfinished rotation: the rotation refuses and
// changes nothing, also when the data keys are wrapped with that key
// already. --adopt-next goes on with it only once its recovery key was shown
// and typed back.
func TestRotationGoesOnOnlyWithTheKeyRootStarted(t *testing.T) {
	planted := bytes.Repeat([]byte{0x5a}, atrest.KeySize)
	for _, wrapped := range []bool{false, true} {
		t.Run(fmt.Sprint("wrapped=", wrapped), func(t *testing.T) {
			b := newRotBox(t)
			if err := os.WriteFile(filepath.Join(b.state, secrets.NextMasterKeyFile), planted, 0o600); err != nil {
				t.Fatal(err)
			}
			if wrapped {
				if err := b.st.RenewKeys(context.Background(), planted); err != nil {
					t.Fatal(err)
				}
			}
			said, err := b.rotate("yes\n")
			if err == nil || !strings.Contains(err.Error(), "no record") || !strings.Contains(err.Error(), "--adopt-next") {
				t.Fatalf("a rotation root did not start: %v\n%s", err, said)
			}
			if got, _ := os.ReadFile(filepath.Join(b.state, masterKeyFile)); !bytes.Equal(got, b.old) {
				t.Error("master.key changed")
			}
			if _, err := os.Stat(filepath.Join(b.state, secrets.OldMasterKeyFile)); err == nil {
				t.Error("master.key.old.enc was written")
			}

			// Adopted: its recovery key is asked for first, whatever was done.
			b.flags = []string{"--adopt-next"}
			if said, err := b.rotate("yes\n" + secrets.RecoveryKey(madeUpNextMaster) + "\n"); err == nil {
				t.Fatalf("adopted with another recovery key typed back:\n%s", said)
			}
			said, err = b.rotate("yes\n" + secrets.RecoveryKey(planted) + "\n" + secrets.RecoveryKey(planted) + "\n")
			if err != nil {
				t.Fatalf("adopted: %v\n%s", err, said)
			}
			if !strings.Contains(said, secrets.RecoveryKey(planted)) {
				t.Errorf("the adopted key's recovery key was not shown:\n%s", said)
			}
			if got, _ := os.ReadFile(filepath.Join(b.state, masterKeyFile)); !bytes.Equal(got, planted) {
				t.Error("master.key is not the adopted key")
			}
		})
	}
}

// The server's start says when its master key is not the one whose recovery
// key root last saw shown, except while a rotation is under way with it.
func TestStartSaysWhenTheKeyIsNotTheRecoveryKeys(t *testing.T) {
	note := filepath.Join(t.TempDir(), upgrade.RecoveryKeyNoteName)
	master := bytes.Repeat([]byte{1}, atrest.KeySize)
	other := bytes.Repeat([]byte{2}, atrest.KeySize)
	id := func(k []byte) string {
		s, err := upgrade.KeyID(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, c := range []struct {
		noted      string
		next       []byte
		wantWarned bool
	}{
		{"", nil, false},
		{id(master), nil, false},
		{id(other), nil, true},
		{id(other), other, false}, // a rotation to other: its recovery key was typed back
	} {
		os.Remove(note)
		if c.noted != "" {
			if err := os.WriteFile(note, []byte(`{"key_id":"`+c.noted+`"}`), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var log bytes.Buffer
		warnNotRecoveryKeys(note, master, c.next, &log)
		if got := strings.Contains(log.String(), "WARNING") && strings.Contains(log.String(), "check-recovery-key"); got != c.wantWarned {
			t.Errorf("noted %q, next %v: warned %v, want %v:\n%s", c.noted, c.next != nil, got, c.wantWarned, log.String())
		}
	}
}

// A rotation whose new key is in place, with only the upgrade backups left to
// move, goes on only with a key root started the rotation with: the key in
// place and master.key.old.enc are both the server's user's to write. Root
// records no key as the recovery key's whose recovery key nobody typed back.
func TestFinishingTheBackupsNeedsTheKeyRootStarted(t *testing.T) {
	planted := bytes.Repeat([]byte{0x5b}, atrest.KeySize)
	b := newRotBox(t)
	if err := b.st.RenewKeys(context.Background(), planted); err != nil {
		t.Fatal(err)
	}
	sealed, err := upgrade.SealOldMasterKey(b.old, planted)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{masterKeyFile: planted, secrets.OldMasterKeyFile: sealed} {
		if err := os.WriteFile(filepath.Join(b.state, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := noteSealingKey(b.state, planted); err != nil { // the server restarted with it
		t.Fatal(err)
	}
	backupsBefore := snapshotFiles(t, b.backups)
	said, err := b.rotate("yes\n")
	if err == nil || !strings.Contains(err.Error(), "no record") || !strings.Contains(err.Error(), "--adopt-next") {
		t.Fatalf("finishing a rotation root did not start: %v\n%s", err, said)
	}
	if after := snapshotFiles(t, b.backups); !maps.Equal(after, backupsBefore) {
		t.Error("the upgrade backups changed")
	}
	if note, _ := upgrade.ReadRecoveryKeyNote(recoveryKeyNote); note.KeyID != "" {
		t.Errorf("a key was noted as the recovery key's: %+v", note)
	}

	// Adopted: its recovery key is shown and typed back first.
	b.flags = []string{"--adopt-next"}
	if said, err := b.rotate("yes\n" + secrets.RecoveryKey(madeUpNextMaster) + "\n"); err == nil {
		t.Fatalf("adopted with another recovery key typed back:\n%s", said)
	}
	if note, _ := upgrade.ReadRecoveryKeyNote(recoveryKeyNote); note.KeyID != "" {
		t.Error("a refused adoption noted a key")
	}
	said, err = b.rotate("yes\n" + secrets.RecoveryKey(planted) + "\n")
	if err != nil {
		t.Fatalf("adopted: %v\n%s", err, said)
	}
	if !strings.Contains(said, secrets.RecoveryKey(planted)) {
		t.Errorf("the adopted key's recovery key was not shown:\n%s", said)
	}
	want, _ := upgrade.KeyID(planted)
	if note, err := upgrade.ReadRecoveryKeyNote(recoveryKeyNote); err != nil || note.KeyID != want {
		t.Errorf("the noted key: %+v, %v; want %s", note, err, want)
	}
}

// snapshotFiles maps every file under dir to its content.
func snapshotFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		m[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A rotation taken up again whose data keys are under the new key already
// (wrapped by somebody else after root wrote the key and stopped) shows the
// new key's recovery key and has it typed back, unless root recorded that it
// was: root notes no key as the recovery key's that nobody typed back.
func TestResumedRotationTypesTheRecoveryKeyBackFirst(t *testing.T) {
	b := newRotBox(t)
	// What root left before the recovery key was typed back.
	if err := upgrade.NoteRotationStarted(b.backups, madeUpNextMaster); err != nil {
		t.Fatal(err)
	}
	if err := secrets.WriteNextMasterKey(b.state, madeUpNextMaster, nil); err != nil {
		t.Fatal(err)
	}
	// The server's user wraps the data keys with it.
	if err := b.st.RenewKeys(context.Background(), madeUpNextMaster); err != nil {
		t.Fatal(err)
	}
	if said, err := b.rotate("yes\n" + secrets.RecoveryKey(bytes.Repeat([]byte{9}, atrest.KeySize)) + "\n"); err == nil {
		t.Fatalf("went on with another recovery key typed back:\n%s", said)
	}
	if note, _ := upgrade.ReadRecoveryKeyNote(recoveryKeyNote); note.KeyID != "" {
		t.Errorf("a key nobody typed back was noted: %+v", note)
	}
	said, err := b.rotate(answers(madeUpNextMaster))
	if err != nil {
		t.Fatalf("with the recovery key typed back: %v\n%s", err, said)
	}
	if !strings.Contains(said, secrets.RecoveryKey(madeUpNextMaster)) {
		t.Errorf("the recovery key was not shown:\n%s", said)
	}
	want, _ := upgrade.KeyID(madeUpNextMaster)
	if note, _ := upgrade.ReadRecoveryKeyNote(recoveryKeyNote); note.KeyID != want {
		t.Errorf("noted %+v, want %s", note, want)
	}
}
