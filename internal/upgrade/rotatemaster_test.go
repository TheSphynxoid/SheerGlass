package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

var rotatedMaster = bytes.Repeat([]byte{0x5a}, atrest.KeySize)

// rotateLive does to the box what rotate-keys --master does before it turns
// to the backups: the live database's keys under next, next in master.key,
// and the old key kept under it.
func (b *box) rotateLive(t *testing.T, old, next []byte, keepOld bool) {
	t.Helper()
	must(t, store.RewrapDatabase(context.Background(), b.paths.StateDB, old, next))
	must(t, os.WriteFile(b.paths.MasterKey, next, 0o600))
	if keepOld {
		enc, err := SealOldMasterKey(old, next)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(filepath.Dir(b.paths.MasterKey), secrets.OldMasterKeyFile), enc, 0o600))
	}
}

// opens reports whether the backup in dir rolls back: its database decrypts
// with one of the box's keys, and then opens with master.key.
func (b *box) opens(t *testing.T, dir string) error {
	t.Helper()
	m, err := readManifest(dir)
	must(t, err)
	u := b.upgrader(true, false)
	p, err := u.openBackupDB(dir, m)
	if err != nil {
		return err
	}
	defer os.Remove(p)
	return store.CheckKey(context.Background(), p, store.Options{Master: b.read(b.paths.MasterKey)})
}

// An upgrade backup from before a rotation of the master key still rolls
// back once its files are rewrapped, and the box keeps its new key; before,
// while the rotation is unfinished, a rollback is refused.
func TestMasterRotationKeepsRollbacks(t *testing.T) {
	for _, rewrapped := range []bool{false, true} {
		t.Run(fmt.Sprint("rewrapped ", rewrapped), func(t *testing.T) {
			b := oldBox(t)
			before := rows(t, b.paths.StateDB)
			must(t, b.upgrader(true, false).Run(context.Background()))
			dir := b.dirs()[0]
			b.rotateLive(t, fixtureMaster, rotatedMaster, !rewrapped)
			if rewrapped {
				must(t, b.upgrader(true, false).RewrapBackups(context.Background(), fixtureMaster, rotatedMaster))
				m, err := readManifest(dir)
				must(t, err)
				if id, _ := keyID(rotatedMaster); m.KeyID != id {
					t.Error("the manifest doesn't name the new key")
				}
			}
			u := b.upgrader(true, false)
			if !rewrapped {
				// Unfinished: refused until rotate-keys --master is done.
				if _, err := u.PlanRollback("", false, false); !errors.Is(err, ErrRotationUnfinished) {
					t.Fatalf("a rollback during the rotation: %v", err)
				}
				return
			}
			rp, err := u.PlanRollback("", false, false)
			must(t, err)
			must(t, u.Rollback(context.Background(), rp))
			if !bytes.Equal(b.read(b.paths.MasterKey), rotatedMaster) {
				t.Error("the box's key was replaced")
			}
			if err := store.CheckKey(context.Background(), b.paths.StateDB, store.Options{Master: rotatedMaster}); err != nil {
				t.Fatalf("the restored database doesn't open with the box's key: %v", err)
			}
			if rows(t, b.paths.StateDB) == before {
				t.Error("the vault keys were not wrapped again") // they hold the same keys, under the new one
			}
		})
	}
}

// RewrapFile fails at each of its steps for the second of three backups, and
// a power loss undoes a rename that wasn't flushed: every backup still opens
// with one of the two keys, and the next run finishes.
func TestOldMasterKeyKeptUntilOnDisk(t *testing.T) {
	for _, fail := range []string{"write", "flush", "rename", "folder flush"} {
		t.Run(fail, func(t *testing.T) {
			b := oldBox(t)
			for i := range 3 {
				b.upgradeTo(fmt.Sprintf("v0.20.%d", i), fmt.Sprintf("\x7fELF v0.20.%d", i))
			}
			dirs := b.dirs()
			if len(dirs) < 3 {
				t.Fatalf("%d backups", len(dirs))
			}
			b.rotateLive(t, fixtureMaster, rotatedMaster, true)
			second := filepath.Join(dirs[1], encryptedDB)
			old := rewrapFile
			t.Cleanup(func() { rewrapFile = old })
			rewrapFile = func(path string, o, n []byte, label string) error {
				if path != second {
					return old(path, o, n, label)
				}
				before := readFile(t, path)
				switch fail {
				case "write", "flush":
					return errors.New(fail + " failed")
				case "rename":
					return errors.New("rename failed")
				}
				// The rename is done, but the folder isn't flushed: the power
				// goes, and the old file is back.
				must(t, old(path, o, n, label))
				must(t, os.WriteFile(path, before, 0o600))
				return errors.New("flush of the folder failed")
			}
			err := b.upgrader(true, false).RewrapBackups(context.Background(), fixtureMaster, rotatedMaster)
			if err == nil || !strings.Contains(err.Error(), dirs[1]) {
				t.Fatalf("err = %v", err)
			}
			for _, d := range dirs {
				if err := b.opens(t, d); err != nil {
					t.Errorf("%s doesn't open: %v", d, err)
				}
			}
			rewrapFile = old
			must(t, b.upgrader(true, false).RewrapBackups(context.Background(), fixtureMaster, rotatedMaster))
			// Without the old key, every one still opens.
			must(t, os.Remove(filepath.Join(filepath.Dir(b.paths.MasterKey), secrets.OldMasterKeyFile)))
			for _, d := range dirs {
				if err := b.opens(t, d); err != nil {
					t.Errorf("after the second run %s doesn't open: %v", d, err)
				}
			}
		})
	}
}

// An upgrade is refused while a rotation of the master key is unfinished, and
// changes nothing.
func TestUpgradeRefusedDuringARotation(t *testing.T) {
	for _, name := range []string{secrets.NextMasterKeyFile, secrets.OldMasterKeyFile} {
		t.Run(name, func(t *testing.T) {
			b := oldBox(t)
			write(t, filepath.Join(filepath.Dir(b.paths.MasterKey), name), "x")
			before := b.state()
			err := b.upgrader(true, false).Run(context.Background())
			if !errors.Is(err, ErrRotationUnfinished) || !strings.Contains(err.Error(), "rotate-keys --master") {
				t.Errorf("err = %v", err)
			}
			if b.state() != before || len(b.dirs()) != 0 {
				t.Error("something changed")
			}
		})
	}
}

// decrypt-backup: a backup from before a rotation opens with the new key
// alone, as a database that opens with it; the old key alone is refused and
// told why.
func TestDecryptBackupAfterARotation(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	b.rotateLive(t, fixtureMaster, rotatedMaster, true)
	must(t, b.upgrader(true, false).RewrapBackups(context.Background(), fixtureMaster, rotatedMaster))
	out := filepath.Join(t.TempDir(), "state.db")
	if _, err := DecryptBackup(dir, out, rotatedMaster); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckKey(context.Background(), out, store.Options{Master: rotatedMaster}); err != nil {
		t.Errorf("it doesn't open with the key given: %v", err)
	}
	other := filepath.Join(t.TempDir(), "state.db")
	if _, err := DecryptBackup(dir, other, fixtureMaster); err == nil || !strings.Contains(err.Error(), "rotate-keys --master") {
		t.Errorf("the old key: %v", err)
	}
}

// A backup under a third key keeps the rotation unfinished: the error names
// the folder and says to move it out, after which the run finishes.
func TestRewrapBackupsNamesAForeignBackup(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	foreign := filepath.Join(b.paths.Backups, "20200101T000000Z")
	must(t, os.MkdirAll(foreign, 0o700))
	other := bytes.Repeat([]byte{0x33}, atrest.KeySize)
	must(t, encryptDB(b.paths.StateDB, filepath.Join(foreign, encryptedDB), other, "upgrade-backup/00000000000000aa"))
	id, err := keyID(other)
	must(t, err)
	must(t, writeManifest(foreign, &manifest{Format: formatV2, DB: true, KeyID: id, Label: "upgrade-backup/00000000000000aa"}))
	b.rotateLive(t, fixtureMaster, rotatedMaster, true)
	err = b.upgrader(true, false).RewrapBackups(context.Background(), fixtureMaster, rotatedMaster)
	if err == nil || !strings.Contains(err.Error(), foreign) || !strings.Contains(err.Error(), "move the folder out") {
		t.Fatalf("err = %v", err)
	}
	must(t, os.Rename(foreign, filepath.Join(t.TempDir(), "moved")))
	must(t, b.upgrader(true, false).RewrapBackups(context.Background(), fixtureMaster, rotatedMaster))
}

// A rollback to a backup of before v0.20.0 over a damaged master.key says to
// remove it; then the backup's own copy is put back.
func TestOlderRollbackOverADamagedKey(t *testing.T) {
	b := oldBox(t)
	old := b.read(b.paths.StateDB)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	m, err := readManifest(dir)
	must(t, err)
	must(t, os.Remove(filepath.Join(dir, manifestV2)))
	must(t, os.Remove(filepath.Join(dir, encryptedDB)))
	m.Format, m.KeyID, m.Label, m.Schema = 0, "", "", 0
	must(t, writeManifest(dir, m))
	must(t, os.WriteFile(filepath.Join(dir, plainDB), old, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, keyCopy), fixtureMaster, 0o600))
	must(t, os.WriteFile(b.paths.MasterKey, []byte("damaged"), 0o600))
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	if err := u.Rollback(context.Background(), rp); err == nil || !strings.Contains(err.Error(), "remove it") {
		t.Fatalf("err = %v", err)
	}
	must(t, os.Remove(b.paths.MasterKey))
	u = b.upgrader(true, false)
	rp, err = u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	if !bytes.Equal(b.read(b.paths.MasterKey), fixtureMaster) {
		t.Error("the backup's copy wasn't put back")
	}
}
