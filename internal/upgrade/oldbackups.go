package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// encryptOldBackups brings the backups of upgrades before v0.20.0, which hold
// the database as plain text and the master key beside it, into the form of
// backupDB. Each can be rolled back to at every moment. It changes only what
// such an upgrade certainly made; the errors name what it left, and why.
//
// It removes the copies of the master key from them, so it does so only once a
// person has shown the recovery key of this very key (RecoveryKeyChecked).
// Until then it changes nothing, and says so.
func (u *Upgrader) encryptOldBackups(ctx context.Context, master []byte) []error {
	u.defaults()
	ents, err := os.ReadDir(u.Paths.Backups)
	if err != nil {
		return []error{err}
	}
	checked, err := u.recoveryChecked(master)
	if err != nil {
		return []error{err}
	}
	u.syncRecoveryKeyNote(master)
	var errs []error
	waiting, done := 0, 0
	for _, e := range ents {
		dir := filepath.Join(u.Paths.Backups, e.Name())
		if !e.IsDir() {
			continue
		}
		if ctx.Err() != nil {
			return append(errs, ctx.Err())
		}
		did, err := u.encryptOldBackup(ctx, dir, backupDirRe.MatchString(e.Name()), master, checked)
		switch {
		case errors.Is(err, errNotChecked):
			waiting++
		case err != nil:
			errs = append(errs, err)
		case did:
			done++
			u.logf("encrypted the older backup %s, and removed the copy of the master key from it", dir)
		}
	}
	if done > 0 {
		u.logf("From now on only %s and your recovery key open the state database and its backups: "+
			"no backup on this box holds a copy of the key any more. Keep the recovery key safe, off this box", u.Paths.MasterKey)
	}
	u.plainWaiting = waiting
	if err := WriteOldBackupsNote(u.Paths.OldBackupsNote, waiting); err != nil {
		u.logf("warning: %v", err)
	}
	if waiting > 0 {
		errs = append(errs, fmt.Errorf("%d older backups in %s still hold the state database as plain text, with a copy of the master key. "+
			"They stay as they are until you have shown that you have the recovery key: run `sudo sheerglassd check-recovery-key`, "+
			"which encrypts them and removes those copies. After that only %s and the recovery key open the database and its backups",
			waiting, u.Paths.Backups, u.Paths.MasterKey))
	}
	return errs
}

// sayPlainCopies ends the run's text with what is left in plain text: the
// older backups that keep the state database and a copy of the master key
// until the recovery key is checked. They are kept on purpose, as a way back.
func (u *Upgrader) sayPlainCopies() {
	if u.plainWaiting == 0 {
		return
	}
	u.logf("Not done yet: %d older backups in %s still hold the state database as plain text, with a copy of the master key, "+
		"and they stay so until you run `sudo sheerglassd check-recovery-key` with the recovery key at hand. "+
		"Until then a copy of that folder opens everything; status and the Overview say so, and the operators are told once",
		u.plainWaiting, u.Paths.Backups)
}

// recoveryCheckedFile, in Paths.Backups, holds the id of the master key whose
// recovery key a person has typed in (RecoveryKeyChecked). The folder is
// root's alone.
const recoveryCheckedFile = "recovery-key-checked"

// errNotChecked is the refusal to remove a copy of the master key before the
// recovery key has been checked.
var errNotChecked = errors.New("the recovery key has not been checked")

// recoveryChecked reports whether the recovery key of master has been checked.
func (u *Upgrader) recoveryChecked(master []byte) (bool, error) {
	b, err := os.ReadFile(filepath.Join(u.Paths.Backups, recoveryCheckedFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	id, err := keyID(master)
	return err == nil && string(bytes.TrimSpace(b)) == id, err
}

// RecoveryKeyChecked records that a person has shown the recovery key of the
// box's master key, and then encrypts the older backups (encryptOldBackups).
// master is the key that the caller compared with the recovery key; the caller
// holds the upgrade lock. The errors name what was left as it is.
func (u *Upgrader) RecoveryKeyChecked(ctx context.Context, master []byte) error {
	u.defaults()
	id, err := keyID(master)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(u.Paths.Backups, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(u.Paths.Backups, recoveryCheckedFile), []byte(id+"\n"), 0o600); err != nil {
		return err
	}
	return errors.Join(u.encryptOldBackups(ctx, master)...)
}

// oldFiles are what an older backup has and an encrypted one hasn't, in the
// order in which they go: without manifestV1 an older release doesn't take the
// folder for a backup, and it can't restore one without the rest.
var oldFiles = []string{manifestV1, plainDB, plainDB + "-journal", plainDB + "-wal", plainDB + "-shm", keyCopy}

// encryptOldBackup is encryptOldBackups for one folder; did says that it
// changed something.
func (u *Upgrader) encryptOldBackup(ctx context.Context, dir string, named bool, master []byte, checked bool) (did bool, err error) {
	has := map[string]os.FileInfo{}
	for _, name := range append([]string{manifestV2}, oldFiles...) {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err == nil {
			has[name] = fi
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if has[plainDB] == nil && has[keyCopy] == nil && has[manifestV2] == nil {
		return false, nil
	}
	alone := func(why string) (bool, error) { return false, errors.New(LeftAlone(dir, why)) }
	for name, fi := range has {
		if !fi.Mode().IsRegular() {
			return alone(name + " in it is no file, and SheerGlass makes only a file of that name")
		}
	}
	if has[manifestV1] == nil && has[manifestV2] == nil || !named {
		if has[plainDB] == nil && has[keyCopy] == nil {
			return false, nil // an encrypted one that somebody renamed
		}
		return alone(WhyNotOurs)
	}
	m, err := readManifest(dir)
	if err != nil {
		return false, fmt.Errorf("%s was left as it is: %w", dir, err)
	}
	if m.Format == formatV2 {
		if m.OldFiles {
			if !checked {
				return false, errNotChecked
			}
			return true, u.removeOldFiles(dir, m) // stopped halfway
		}
		if has[plainDB] != nil || has[keyCopy] != nil {
			return alone("there is something in it that SheerGlass didn't put there")
		}
		return false, nil
	}
	plain := filepath.Join(dir, plainDB)
	if has[keyCopy] != nil {
		key, err := os.ReadFile(filepath.Join(dir, keyCopy))
		if err != nil {
			return false, err
		}
		if !bytes.Equal(key, master) {
			return alone(fmt.Sprintf("its %s is not the present master key, and may be the only copy of an older one", keyCopy))
		}
	} else if err := store.CheckKey(ctx, plain, u.DBOptions(master)); err != nil {
		return alone(fmt.Sprintf("its %s could not be opened with the present master key (%v)", plainDB, err))
	}
	for _, s := range []string{"-journal", "-wal"} {
		if fi := has[plainDB+s]; fi != nil && fi.Size() > 0 {
			return alone("something has worked on its " + plainDB + " since")
		}
	}
	if !checked {
		return false, errNotChecked
	}
	if m.KeyID, err = keyID(master); err != nil {
		return false, err
	}
	m.Format, m.Label, m.OldFiles = formatV2, newLabel(), true
	if fi := has[plainDB]; fi != nil {
		// Both are there for a moment, on a disk that often holds the apps' data.
		reserve := min(fi.Size(), 1<<30)
		if free, ok := u.diskFree(dir); ok && free < fi.Size()+reserve {
			return false, fmt.Errorf("%s was left as it is: %w; the next upgrade tries again", dir, &store.NoSpaceError{Dir: dir, Need: fi.Size(), Reserve: reserve, Free: free})
		}
		if m.DB {
			if m.Schema, err = store.SchemaVersion(ctx, plain); err != nil {
				return false, fmt.Errorf("%s was left as it is: %w", dir, err)
			}
		}
		if err := encryptDB(plain, filepath.Join(dir, encryptedDB), master, m.Label); err != nil {
			return false, fmt.Errorf("%s was left as it is: encrypt its database: %w", dir, err)
		}
	}
	u.step("old backup encrypted")
	if err := writeManifest(dir, m); err != nil {
		return false, fmt.Errorf("%s was left as it is: %w", dir, err)
	}
	u.step("old backup's manifest written")
	return true, u.removeOldFiles(dir, m)
}

// removeOldFiles removes the old form of a backup that has the new one whole.
func (u *Upgrader) removeOldFiles(dir string, m *manifest) error {
	if m.DB {
		if _, err := os.Stat(filepath.Join(dir, encryptedDB)); err != nil {
			return fmt.Errorf("%s was left as it is: %w", dir, err)
		}
	}
	// Overwritten with zeros before they go, as a removed master.key is: they
	// are the database in plain text and a copy of the key.
	for _, name := range oldFiles {
		if err := safefile.Erase(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("%s is encrypted, but its old files are not all removed: %w", dir, err)
		}
		u.step("removed " + name)
	}
	m.OldFiles = false
	return writeManifest(dir, m)
}

// protectOldBackups is encryptOldBackups with the box's key, its errors as
// warnings: they are no reason to go back.
func (u *Upgrader) protectOldBackups(ctx context.Context, m *manifest) {
	master, err := LoadMasterKey(u.Paths.MasterKey)
	if err != nil {
		u.warn(m, fmt.Sprintf("older backups stay unencrypted: %v", err))
		return
	}
	for _, err := range u.encryptOldBackups(ctx, master) {
		u.warn(m, err.Error())
	}
}

// DecryptBackup writes the database of the upgrade backup in dir to out, which
// must not exist, readable only by the caller. master opens it. Nothing is left
// at out after an error. It returns when the copy was made, in words.
func DecryptBackup(dir, out string, master []byte) (string, error) {
	m, err := readManifest(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s has no %s: it holds the label that the database was encrypted with, and without it nothing opens. "+
			"Give the whole folder of the backup", dir, manifestV2)
	} else if err != nil {
		return "", err
	}
	if m.Format != formatV2 {
		return "", fmt.Errorf("the backup %s is from before v0.20.0, and its %s is not encrypted: copy it as it is", dir, plainDB)
	}
	if !m.DB {
		return "", fmt.Errorf("the backup %s holds no database: that upgrade ended before it was copied", dir)
	}
	file, db, err := backupKeys(dir, m, [][]byte{master})
	if err != nil {
		if strings.Contains(err.Error(), "another master key") {
			return "", errors.New("this is not the key that the backup was encrypted with. " +
				"A rotation of the master key (rotate-keys --master) moves the backups on the box to the new key: then give the recovery key of after it")
		}
		return "", err
	}
	if _, err := os.Lstat(out); err == nil {
		return "", fmt.Errorf("%s already exists; nothing was written", out)
	}
	in, err := os.Open(filepath.Join(dir, encryptedDB))
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(out), ".sheerglass-decrypt-") // 0600
	if err != nil {
		return "", err
	}
	done := false
	defer func() {
		if done {
			os.Remove(tmp.Name()) // a second name of out: its data stays
		} else {
			safefile.Erase(tmp.Name()) // a plain copy no one gets: overwritten first
		}
	}()
	err = atrest.DecryptFile(io.Writer(tmp), in, file, m.Label+"/"+encryptedDB)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return "", fmt.Errorf("decrypt %s: %w", filepath.Join(dir, encryptedDB), err)
	}
	// From before a rotation of the master key: made to open with the key given.
	if err := rewrapRestored(context.Background(), tmp.Name(), db, master); err != nil {
		return "", fmt.Errorf("decrypt %s: %w", filepath.Join(dir, encryptedDB), err)
	}
	// A link never replaces a file that came meanwhile; a rename can, so it is
	// only for a disk that has no links.
	if err := os.Link(tmp.Name(), out); errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("%s already exists; nothing was written", out)
	} else if err != nil {
		if err := os.Rename(tmp.Name(), out); err != nil {
			return "", err
		}
	}
	done = true
	from := ""
	if m.From != "" {
		from = ", from " + m.From
	}
	return m.DBTime.UTC().Format("2006-01-02 15:04 UTC") + from, syncDir(filepath.Dir(out))
}

// OldBackupsNoteName is the note's name in the update units' state folder.
const OldBackupsNoteName = "old-backups.json"

// OldBackupsNote is what the root side tells the server of the older backups:
// how many hold the database as plain text and a copy of the master key,
// waiting for the recovery key to be checked.
type OldBackupsNote struct {
	Waiting int `json:"waiting"`
}

// WriteOldBackupsNote writes the note to path, readable by the server; "" or
// a folder that isn't there (a box without the update units) writes none.
func WriteOldBackupsNote(path string, waiting int) error {
	if path == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Dir(path)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b, err := json.Marshal(OldBackupsNote{Waiting: waiting})
	if err != nil {
		return err
	}
	if err := writeAtomic(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("the note of the older backups: %w", err)
	}
	return nil
}

// ReadOldBackupsNote reads the note at path: no file is no backup waiting.
func ReadOldBackupsNote(path string) (OldBackupsNote, error) {
	var n OldBackupsNote
	b, err := readSmallFile(path, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return n, nil
	} else if err != nil {
		return n, err
	}
	return n, json.Unmarshal(b, &n)
}
