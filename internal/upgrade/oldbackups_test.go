package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// olderBackup makes the backup that an upgrade before v0.20.0 left, with the
// box's database, its key, and the old binaries. The box's recovery key counts
// as checked (recoveryShown).
func (b *box) olderBackup(name string) string {
	b.t.Helper()
	b.recoveryShown()
	dir := filepath.Join(b.paths.Backups, name)
	must(b.t, os.MkdirAll(dir, 0o700))
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	m := &manifest{Time: at, From: "v0.17.4", To: "v0.18.0", Units: []string{units.Server, units.Socket}, Bins: []string{ServerBin, AgentBin},
		DB: true, DBTime: at, Socket: true, Server: PartUpgraded, Agent: PartUnchanged}
	must(b.t, writeManifest(dir, m))
	for f, body := range map[string][]byte{plainDB: b.read(b.paths.StateDB), keyCopy: b.read(b.paths.MasterKey), ServerBin: oldServer, AgentBin: oldAgent,
		units.Server: []byte("old server unit"), units.Socket: b.read(filepath.Join(b.paths.UnitDir, units.Socket))} {
		must(b.t, os.WriteFile(filepath.Join(dir, f), body, 0o600))
	}
	return dir
}

// wantEncrypted checks that nothing of a backup's old form is left.
func wantEncrypted(t *testing.T, dir string) {
	t.Helper()
	for _, f := range oldFiles {
		if fileExists(filepath.Join(dir, f)) {
			t.Errorf("%s still has %s", dir, f)
		}
	}
	m, err := readManifest(dir)
	must(t, err)
	if m.Format != formatV2 || m.OldFiles || m.From != "v0.17.4" || m.Server != PartUpgraded {
		t.Errorf("manifest %+v", m)
	}
}

func TestOldBackupsEncrypted(t *testing.T) {
	b := oldBox(t)
	before := rows(t, b.paths.StateDB)
	plain := markers(t, b.paths.StateDB)
	dirs := []string{b.olderBackup("20261101T000000Z"), b.olderBackup("20261102T000000Z"), b.olderBackup("20261103T000000Z"), b.olderBackup("20261104T000000Z")}
	// Without the key, as if somebody had removed it; stopped while the
	// database was copied; and stopped before that.
	must(t, os.Remove(filepath.Join(dirs[1], keyCopy)))
	for _, d := range dirs[2:] {
		m, err := readManifest(d)
		must(t, err)
		m.DB = false
		must(t, writeManifest(d, m))
	}
	must(t, os.Truncate(filepath.Join(dirs[2], plainDB), 50_000))
	must(t, os.Remove(filepath.Join(dirs[3], plainDB)))

	u := b.upgrader(true, true)
	must(t, u.Run(context.Background()))
	for _, d := range dirs {
		wantEncrypted(t, d)
	}
	must(t, filepath.WalkDir(b.paths.Backups, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		for _, bad := range append(plain, fixtureMaster, []byte("SQLite format 3")) {
			if bytes.Contains(b.read(p), bad) {
				t.Errorf("%s holds %q", p, bad)
			}
		}
		return nil
	}))
	if m := b.lastManifest(t); len(m.Warnings) > 0 {
		t.Errorf("warnings %q", m.Warnings)
	}
	for _, d := range dirs[:2] {
		rp, err := u.PlanRollback(d, true, false)
		must(t, err)
		must(t, u.Rollback(context.Background(), rp))
		if rows(t, b.paths.StateDB) != before {
			t.Errorf("%s brought back another database", d)
		}
	}
}

// recoveryShown is check-recovery-key with the right key, without its work.
func (b *box) recoveryShown() {
	b.t.Helper()
	id, err := keyID(fixtureMaster)
	must(b.t, err)
	must(b.t, os.MkdirAll(b.paths.Backups, 0o700))
	write(b.t, filepath.Join(b.paths.Backups, recoveryCheckedFile), id+"\n")
}

// Until the recovery key has been shown no copy of the master key goes, and the
// upgrade says so; once it has, everything goes in one step.
func TestOldBackupsWaitForTheRecoveryKey(t *testing.T) {
	b := oldBox(t)
	d := b.olderBackup("20261101T000000Z")
	before := b.read(filepath.Join(d, keyCopy))
	for name, marker := range map[string]string{"never": "", "for another key": "another key's id\n"} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(b.paths.Backups, recoveryCheckedFile)
			os.Remove(p)
			if marker != "" {
				write(t, p, marker)
			}
			var log bytes.Buffer
			u := b.upgrader(true, false)
			u.Log = &log
			must(t, u.Run(context.Background()))
			if !fileExists(filepath.Join(d, plainDB)) || !bytes.Equal(b.read(filepath.Join(d, keyCopy)), before) || fileExists(filepath.Join(d, encryptedDB)) {
				t.Error("the older backup changed")
			}
			if w := b.lastManifest(t).Warnings; len(w) != 1 || !strings.Contains(w[0], "sudo sheerglassd check-recovery-key") ||
				!strings.Contains(log.String(), "only "+b.paths.MasterKey+" and the recovery key open") {
				t.Errorf("warnings %q\n%s", w, log.String())
			}
			// The run's last words say what stays in plain text, and until when.
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if last := lines[len(lines)-1]; !strings.Contains(last, "Not done yet: 1 older backups") || !strings.Contains(last, "sudo sheerglassd check-recovery-key") {
				t.Errorf("the closing line doesn't say it: %q", last)
			}
		})
	}
	note := filepath.Join(t.TempDir(), OldBackupsNoteName)
	b.paths.OldBackupsNote = note
	must(t, b.upgrader(true, false).Run(context.Background()))
	if n, err := ReadOldBackupsNote(note); err != nil || n.Waiting != 1 {
		t.Errorf("note %+v, %v", n, err)
	}
	// The key that was compared is marked, not what master.key holds by then.
	must(t, os.WriteFile(b.paths.MasterKey, bytes.Repeat([]byte{7}, 32), 0o600))
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	// What the plain files' blocks hold once they are gone: read through
	// descriptors opened before (off Windows, which can't remove an open file).
	var held []*os.File
	for _, n := range []string{plainDB, keyCopy} {
		if runtime.GOOS == "windows" {
			break
		}
		f, err := os.Open(filepath.Join(d, n))
		must(t, err)
		defer f.Close()
		held = append(held, f)
	}
	must(t, u.RecoveryKeyChecked(context.Background(), fixtureMaster))
	wantEncrypted(t, d)
	for _, f := range held {
		b, err := io.ReadAll(f)
		must(t, err)
		if len(b) == 0 || len(bytes.Trim(b, "\x00")) != 0 {
			t.Errorf("%s was unlinked, not overwritten first", f.Name())
		}
	}
	if ok, err := u.recoveryChecked(fixtureMaster); err != nil || !ok {
		t.Errorf("the compared key isn't marked: %v", err)
	}
	if n, err := ReadOldBackupsNote(note); err != nil || n.Waiting != 0 {
		t.Errorf("note %+v, %v", n, err)
	}
	if !strings.Contains(log.String(), "From now on only "+b.paths.MasterKey+" and your recovery key open") {
		t.Errorf("log:\n%s", log.String())
	}
	if bytes.Contains(log.Bytes(), fixtureMaster) {
		t.Error("the key is in the log")
	}
}

// An upgrade that has nothing to install does it too.
func TestOldBackupsEncryptedWhenUpToDate(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	d := b.olderBackup("20261101T000000Z")
	b.sd.calls = nil
	must(t, b.upgrader(true, false).Run(context.Background()))
	wantEncrypted(t, d)
	if len(b.sd.calls) != 0 {
		t.Errorf("calls %v", b.sd.calls)
	}
}

// Without the space it stays whole, and the next upgrade does it.
func TestOldBackupWithoutSpace(t *testing.T) {
	b := oldBox(t)
	d := b.olderBackup("20261101T000000Z")
	u := b.upgrader(true, false)
	size := int64(len(b.read(filepath.Join(d, plainDB))))
	free := 2*size - 1
	u.diskFree = func(string) (int64, bool) { return free, true }
	errs := u.encryptOldBackups(context.Background(), fixtureMaster)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "not enough free space") {
		t.Errorf("told %v", errs)
	}
	if !fileExists(filepath.Join(d, plainDB)) || !fileExists(filepath.Join(d, keyCopy)) || fileExists(filepath.Join(d, encryptedDB)) {
		t.Error("it changed")
	}
	free++
	if errs := u.encryptOldBackups(context.Background(), fixtureMaster); len(errs) > 0 {
		t.Error(errs)
	}
	wantEncrypted(t, d)
}

// What such an upgrade may not have made stays whole, and is named.
func TestForeignKeyKept(t *testing.T) {
	for name, change := range map[string]func(b *box, dir string) string{
		"another key": func(b *box, dir string) string {
			must(b.t, os.WriteFile(filepath.Join(dir, keyCopy), bytes.Repeat([]byte{9}, 32), 0o600))
			return dir
		},
		"another key's database": func(b *box, dir string) string {
			other := newBox(b.t)
			must(b.t, os.Remove(filepath.Join(dir, keyCopy)))
			must(b.t, os.WriteFile(filepath.Join(dir, plainDB), other.read(other.paths.StateDB), 0o600))
			return dir
		},
		"no manifest": func(b *box, dir string) string {
			must(b.t, os.Remove(filepath.Join(dir, manifestV1)))
			return dir
		},
		"a name of one's own": func(b *box, dir string) string {
			must(b.t, os.Rename(dir, filepath.Join(b.paths.Backups, "before the move")))
			return filepath.Join(b.paths.Backups, "before the move")
		},
		"a changed database": func(b *box, dir string) string {
			write(b.t, filepath.Join(dir, plainDB+"-wal"), "something")
			return dir
		},
		"a database put into an encrypted backup": func(b *box, dir string) string {
			m, err := readManifest(dir)
			must(b.t, err)
			must(b.t, os.Remove(filepath.Join(dir, manifestV1)))
			m.Format, m.Label = formatV2, newLabel()
			must(b.t, writeManifest(dir, m))
			return dir
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := oldBox(t)
			must(t, b.upgrader(true, false).Run(context.Background()))
			must(t, os.WriteFile(b.paths.StateDB, b.read(b.paths.StateDB), 0o600))
			dir := change(b, b.olderBackup("20261101T000000Z"))
			files := func() (out []string) {
				must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
					if err == nil && !d.IsDir() {
						out = append(out, p+string(b.read(p)))
					}
					return err
				}))
				return out
			}
			before := files()
			errs := b.upgrader(true, false).encryptOldBackups(context.Background(), fixtureMaster)
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), dir+" was left alone") {
				t.Errorf("told %v", errs)
			}
			if bytes.Contains([]byte(errors.Join(errs...).Error()), bytes.Repeat([]byte{9}, 32)) {
				t.Error("a key is in the message")
			}
			if !slices.Equal(files(), before) {
				t.Error("something in it changed")
			}
		})
	}
}

// Stopped after any step, the folder can be rolled back to, and the next run
// finishes it.
func TestOldBackupStoppedAnywhere(t *testing.T) {
	if dir := os.Getenv("SG_KILL_ROOT"); dir != "" {
		b := &box{t: t, paths: Paths{Backups: filepath.Join(dir, "backups")}}
		u := &Upgrader{Paths: b.paths, at: func(step string) {
			if step == os.Getenv("SG_KILL_AT") {
				os.Exit(77)
			}
		}}
		t.Fatal("not stopped: ", u.encryptOldBackups(context.Background(), fixtureMaster))
	}
	steps := []string{"old backup encrypted", "old backup's manifest written"}
	for _, f := range oldFiles {
		steps = append(steps, "removed "+f)
	}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			b := oldBox(t)
			before := rows(t, b.paths.StateDB)
			dir := b.olderBackup("20261101T000000Z")
			b.serveNew(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestOldBackupStoppedAnywhere$")
			cmd.Env = append(os.Environ(), "SG_KILL_ROOT="+filepath.Dir(b.paths.Bin), "SG_KILL_AT="+step)
			out, err := cmd.CombinedOutput()
			if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
				t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
			}
			u := b.upgrader(true, false)
			rp, err := u.PlanRollback(dir, true, false)
			must(t, err)
			must(t, u.Rollback(context.Background(), rp))
			if rows(t, b.paths.StateDB) != before {
				t.Error("a rollback brought back another database")
			}
			m, err := readManifest(dir)
			must(t, err)
			m.Server = PartUpgraded // as before that rollback
			must(t, writeManifest(dir, m))
			if errs := u.encryptOldBackups(context.Background(), fixtureMaster); len(errs) > 0 {
				t.Error(errs)
			}
			wantEncrypted(t, dir)
		})
	}
}

// serveNew puts the new server's binary in place and starts it.
func (b *box) serveNew(t *testing.T) {
	t.Helper()
	write(t, filepath.Join(b.paths.Bin, ServerBin), string(newServer))
	b.serve()
}

// A folder that a run under a checked key left halfway keeps the rest of its
// old files while the check isn't there, for this key.
func TestHalfDoneBackupWaitsForTheRecoveryKey(t *testing.T) {
	b := oldBox(t)
	d := b.olderBackup("20261101T000000Z")
	u := b.upgrader(true, false)
	u.at = func(step string) {
		if step == "old backup's manifest written" {
			panic(step)
		}
	}
	func() {
		defer func() { recover() }()
		u.encryptOldBackups(context.Background(), fixtureMaster)
	}()
	m, err := readManifest(d)
	must(t, err)
	if !m.OldFiles {
		t.Fatal("not stopped halfway")
	}
	write(t, filepath.Join(b.paths.Backups, recoveryCheckedFile), "another key's id\n")
	if errs := b.upgrader(true, false).encryptOldBackups(context.Background(), fixtureMaster); len(errs) != 1 {
		t.Errorf("told %v", errs)
	}
	if !fileExists(filepath.Join(d, keyCopy)) {
		t.Error("the copy of the key went")
	}
	b.recoveryShown()
	if errs := b.upgrader(true, false).encryptOldBackups(context.Background(), fixtureMaster); len(errs) > 0 {
		t.Error(errs)
	}
	wantEncrypted(t, d)
}
