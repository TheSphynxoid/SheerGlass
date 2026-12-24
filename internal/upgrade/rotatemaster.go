package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A rotation of the master key (sheerglassd rotate-keys --master) leaves the
// database of an older upgrade backup as it is: its data keys stay wrapped by
// the master key of its time. The backup's files are rewrapped to the new key
// (only their headers change), and the key its database opens with is kept in
// the folder, encrypted with the new key: dbKeyFile. A rollback, and
// decrypt-backup, then wrap the database's keys with the present master key
// before it is used (store.RewrapDatabase).
const dbKeyFile = "master.key.db.enc"

// dbKeyWhat binds a backup's dbKeyFile to its label.
func dbKeyWhat(label string) string { return label + "/" + dbKeyFile }

// stateOldWhat binds the state folder's OldMasterKeyFile.
const stateOldWhat = "state/" + secrets.OldMasterKeyFile

// rewrapFile is atrest.RewrapFile; tests replace it.
var rewrapFile = atrest.RewrapFile

// ErrRotationUnfinished refuses an upgrade while a rotation of the master key
// is unfinished.
var ErrRotationUnfinished = errors.New("a rotation of the master key isn't finished")

// RotationUnfinished reports whether a rotation of the master key in stateDir
// is unfinished, and names the file that says so.
func RotationUnfinished(stateDir string) (string, bool) {
	for _, n := range []string{secrets.NextMasterKeyFile, secrets.OldMasterKeyFile} {
		p := filepath.Join(stateDir, n)
		if _, err := os.Lstat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// refuseUnfinishedRotation is the upgrade's refusal while a rotation of the
// master key is unfinished: the backup it makes would be under a key that is
// about to go, and two rewraps of one file would damage it.
func (u *Upgrader) refuseUnfinishedRotation() error {
	if p, ok := RotationUnfinished(filepath.Dir(u.Paths.MasterKey)); ok {
		return fmt.Errorf("refused: %w (%s is there); run `sudo sheerglassd rotate-keys --master` to finish it, then upgrade. Nothing was changed",
			ErrRotationUnfinished, p)
	}
	return nil
}

// refuseRollbackDuringRotation refuses a rollback of the server while a
// rotation of the master key is unfinished: the release it goes back to may
// not know the command that finishes it, and the backups that are half moved
// need the keys it left.
func (u *Upgrader) refuseRollbackDuringRotation() error {
	if p, ok := RotationUnfinished(filepath.Dir(u.Paths.MasterKey)); ok {
		return fmt.Errorf("refused: %w (%s is there); finish it first with `sudo sheerglassd rotate-keys --master`, then roll back. Nothing was changed",
			ErrRotationUnfinished, p)
	}
	return nil
}

// SealOldMasterKey is the content of the state folder's OldMasterKeyFile: old,
// encrypted with next.
func SealOldMasterKey(old, next []byte) ([]byte, error) {
	return atrest.SealKeyFile(old, next, stateOldWhat)
}

// OpenOldMasterKey opens the state folder's OldMasterKeyFile with whichever of
// masters it is under.
func OpenOldMasterKey(b []byte, masters ...[]byte) ([]byte, error) {
	return openKeyFile(b, stateOldWhat, masters)
}

func openKeyFile(b []byte, what string, masters [][]byte) ([]byte, error) {
	under, err := atrest.KeyFileUnder(b)
	if err != nil {
		return nil, err
	}
	for _, m := range masters {
		if id, err := keyID(m); err == nil && id == under.String() {
			return atrest.OpenKeyFile(b, m, what)
		}
	}
	return nil, fmt.Errorf("%w: it is encrypted with another master key", atrest.ErrCannotOpen)
}

// readKeyFile reads a key file as root, bounded: only a regular file, never
// through a link at its name, never waiting on a FIFO there.
func readKeyFile(path string) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return nil, fmt.Errorf("%s is not a key file", path)
	}
	return io.ReadAll(io.LimitReader(f, 4096))
}

// BoxMasters is the master keys of the box: master.key first, then
// master.key.next and the old key kept in master.key.old.enc while a rotation
// is unfinished. A rollback opens with whichever a backup needs.
func BoxMasters(masterKey string) ([][]byte, error) {
	current, err := LoadMasterKey(masterKey)
	if err != nil {
		return nil, err
	}
	all := [][]byte{current}
	dir := filepath.Dir(masterKey)
	if next, err := LoadMasterKey(filepath.Join(dir, secrets.NextMasterKeyFile)); err == nil {
		all = append(all, next)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b, err := readKeyFile(filepath.Join(dir, secrets.OldMasterKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	old, err := OpenOldMasterKey(b, all...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, secrets.OldMasterKeyFile), err)
	}
	return append(all, old), nil
}

// findMaster is the one of masters whose id is id.
func findMaster(masters [][]byte, id atrest.KeyID) []byte {
	for _, m := range masters {
		if k, err := keyID(m); err == nil && k == id.String() {
			return m
		}
	}
	return nil
}

// backupKeys are the master keys of a backup: the one its encrypted database
// is under, and the one the database inside opens with.
func backupKeys(dir string, m *manifest, masters [][]byte) (file, db []byte, err error) {
	f, err := os.Open(filepath.Join(dir, encryptedDB))
	if err != nil {
		return nil, nil, err
	}
	id, err := atrest.FileKeyID(f)
	f.Close()
	if err != nil {
		return nil, nil, err
	}
	if file = findMaster(masters, id); file == nil {
		return nil, nil, errors.New("it was encrypted with another master key than this box's")
	}
	b, err := readKeyFile(filepath.Join(dir, dbKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return file, file, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if db, err = openKeyFile(b, dbKeyWhat(m.Label), masters); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", filepath.Join(dir, dbKeyFile), err)
	}
	return file, db, nil
}

// RewrapBackups makes every upgrade backup in Paths.Backups open with next
// instead of old, one at a time. For each that holds an encrypted database it
// first keeps the master key that database opens with in the folder
// (dbKeyFile), encrypted with next and flushed; then it rewraps the database's
// file (atrest.RewrapFile), and only that one's nil counts; then the manifest
// names next. A backup under neither key, of another form, or not
// SheerGlass's, is left as it is and named. It returns nil only when no backup
// needs old any more: the caller may then let old go.
func (u *Upgrader) RewrapBackups(ctx context.Context, old, next []byte) error {
	u.defaults()
	ents, err := os.ReadDir(u.Paths.Backups)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	oldID, err := keyID(old)
	if err != nil {
		return err
	}
	nextID, err := keyID(next)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		if !e.IsDir() || !backupDirRe.MatchString(e.Name()) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := filepath.Join(u.Paths.Backups, e.Name())
		if err := u.rewrapBackup(dir, old, next, oldID, nextID); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w. If it can't be read, or is under another key (copied from another box), "+
				"move the folder out of %s: then this finishes, and the folder stays as it is for you", dir, err, u.Paths.Backups))
		}
	}
	return errors.Join(errs...)
}

func (u *Upgrader) rewrapBackup(dir string, old, next []byte, oldID, nextID string) error {
	m, err := readManifest(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // not a backup of SheerGlass's
	}
	if err != nil {
		return err
	}
	if m.Format != formatV2 || !fileExists(filepath.Join(dir, encryptedDB)) {
		return nil // no encrypted database: nothing under a master key
	}
	enc := filepath.Join(dir, encryptedDB)
	f, err := os.Open(enc)
	if err != nil {
		return err
	}
	id, err := atrest.FileKeyID(f)
	f.Close()
	if err != nil {
		return err
	}
	under := id.String()
	if under != oldID && under != nextID {
		return errors.New("it is under another master key than the old or the new one, and was left as it is")
	}
	// The key its database opens with: kept in the folder, under next.
	kp := filepath.Join(dir, dbKeyFile)
	b, err := readKeyFile(kp)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if under == oldID {
			if err := u.keepDBKey(kp, old, next, m.Label); err != nil {
				return err
			}
		}
		// Under next without the file: made under next, its database too.
	case err != nil:
		return err
	default:
		kid, err := atrest.KeyFileUnder(b)
		if err != nil {
			return fmt.Errorf("%s: %w", kp, err)
		}
		switch kid.String() {
		case nextID:
		case oldID:
			db, err := atrest.OpenKeyFile(b, old, dbKeyWhat(m.Label))
			if err != nil {
				return fmt.Errorf("%s: %w", kp, err)
			}
			err = u.keepDBKey(kp, db, next, m.Label)
			clear(db)
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is under another master key, and the backup was left as it is", kp)
		}
	}
	u.step("database key kept")
	if under == oldID {
		if err := rewrapFile(enc, old, next, m.Label+"/"+encryptedDB); err != nil {
			return err
		}
	}
	u.step("backup rewrapped")
	if m.KeyID != nextID {
		m.KeyID = nextID
		if err := writeManifest(dir, m); err != nil {
			return err
		}
	}
	return nil
}

// keepDBKey writes key, encrypted with next, to path: a new file, flushed,
// renamed, and the folder flushed.
func (u *Upgrader) keepDBKey(path string, key, next []byte, label string) error {
	b, err := atrest.SealKeyFile(key, next, dbKeyWhat(label))
	if err != nil {
		return err
	}
	return writeAtomic(path, b, 0o600)
}

// rewrapRestored makes the database at p, which db opens, open with the box's
// master key: a backup's from before a rotation of the master key.
func rewrapRestored(ctx context.Context, p string, db, current []byte) error {
	if bytes.Equal(db, current) {
		return nil
	}
	return store.RewrapDatabase(ctx, p, db, current)
}

// ChownLike gives each path that is there the owner of ref.
func ChownLike(ref string, paths ...string) error { return chownLike(ref, paths...) }

// MarkRecoveryKeyChecked records that a person has typed in the recovery key
// of master (RecoveryKeyChecked's record), without encrypting older backups:
// rotate-keys --master asks for the new recovery key before it wraps anything
// with it.
// note, when not "", is where the key's id is noted for the server
// (WriteRecoveryKeyNote).
func MarkRecoveryKeyChecked(backups, note string, master []byte) error {
	id, err := keyID(master)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(backups, recoveryCheckedFile), []byte(id+"\n"), 0o600); err != nil {
		return err
	}
	return WriteRecoveryKeyNote(note, id)
}

// boundKeyFrom is the first release that knows a master key bound to the TPM.
const boundKeyFrom = "v0.20.0"

// unbindForOlder writes master.key back, and takes systemd's drop-in and the
// credential away, before a rollback to a release that doesn't know a key
// bound to the TPM: it would start without its key. It says so.
func (u *Upgrader) unbindForOlder(m *manifest) error {
	dir := filepath.Dir(u.Paths.MasterKey)
	marker := filepath.Join(dir, masterkey.BoundFile)
	if !fileExists(marker) || !semver.IsValid(m.From) || semver.Compare(m.From, boundKeyFrom) >= 0 {
		return nil
	}
	if !fileExists(u.Paths.MasterKey) {
		key, err := LoadMasterKey(u.Paths.MasterKey)
		if err != nil {
			return fmt.Errorf("the master key is bound to the TPM, and %s needs master.key: %w", m.From, err)
		}
		err = writeAtomic(u.Paths.MasterKey, key, 0o600)
		clear(key)
		if err != nil {
			return err
		}
		if err := chownLike(dir, u.Paths.MasterKey); err != nil {
			return err
		}
	}
	for _, p := range []string{masterkey.DropIn(), marker, masterkey.CredPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	u.logf("the master key was bound to the TPM, which %s doesn't know: %s was written back and %s removed. "+
		"Bind it again with `sudo sheerglassd bind-key` once this box runs %s or newer again", m.From, u.Paths.MasterKey, masterkey.DropIn(), boundKeyFrom)
	return nil
}
