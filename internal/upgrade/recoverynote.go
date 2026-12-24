package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The recovery key the owner holds opens only the master key it was made
// from. Root records which key that is each time a person shows it
// (recoveryCheckedFile, in its own backups folder), and notes the key's id,
// which is no secret, where the server reads and can't write
// (RecoveryKeyNoteName, in the update units' state folder). A master key put
// in place by the server's user, who owns the state folder, is then told
// apart: the server's start, status and every upgrade say that the recovery
// key may not open the database, before a restore would find out.

// RecoveryKeyNoteName is root's note, in the update units' state folder, of
// the master key whose recovery key a person last showed.
const RecoveryKeyNoteName = "recovery-key.json"

// RecoveryKeyNote is that note: the key's id.
type RecoveryKeyNote struct {
	KeyID string `json:"key_id"`
}

// KeyID is the id of the master key master: no secret (every backup's
// manifest has it).
func KeyID(master []byte) (string, error) { return keyID(master) }

// WriteRecoveryKeyNote writes the note of key id at path, readable by the
// server; "" or a folder that isn't there (a box without the update units)
// writes none.
func WriteRecoveryKeyNote(path, id string) error {
	if path == "" || id == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Dir(path)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b, err := json.Marshal(RecoveryKeyNote{KeyID: id})
	if err != nil {
		return err
	}
	if err := writeAtomic(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("the note of the recovery key's master key: %w", err)
	}
	return nil
}

// ReadRecoveryKeyNote reads the note at path: no file is a key not known.
func ReadRecoveryKeyNote(path string) (RecoveryKeyNote, error) {
	var n RecoveryKeyNote
	if path == "" {
		return n, nil
	}
	b, err := readSmallFile(path, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return n, nil
	} else if err != nil {
		return n, err
	}
	return n, json.Unmarshal(b, &n)
}

// checkedKeyID is the id root recorded in backups of the master key whose
// recovery key a person last showed, "" when none was.
func checkedKeyID(backups string) (string, error) {
	b, err := os.ReadFile(filepath.Join(backups, recoveryCheckedFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// RecoveryKeyCheckedFor reports whether root's record (backups) names
// master as the key whose recovery key a person last showed and typed back.
func RecoveryKeyCheckedFor(backups string, master []byte) (bool, error) {
	id, err := checkedKeyID(backups)
	if err != nil || id == "" {
		return false, err
	}
	want, err := keyID(master)
	if err != nil {
		return false, err
	}
	return id == want, nil
}

// NotRecoveryKeys is what is said when the master key in place is not the one
// whose recovery key a person last showed.
const NotRecoveryKeys = "the master key in place is not the one whose recovery key was last shown on this box: " +
	"the recovery key you hold may not open the state database or its backups. Unless you replaced the key yourself, " +
	"someone with the server's user may have: run `sudo sheerglassd check-recovery-key` with the recovery key you hold, " +
	"and see \"The master key is not the recovery key's\" in docs/install.md"

// syncRecoveryKeyNote writes root's record to the note (Paths.RecoveryKeyNote)
// and says when master is not the key it names.
func (u *Upgrader) syncRecoveryKeyNote(master []byte) {
	id, err := checkedKeyID(u.Paths.Backups)
	if err != nil || id == "" {
		return
	}
	if err := WriteRecoveryKeyNote(u.Paths.RecoveryKeyNote, id); err != nil {
		u.logf("warning: %v", err)
	}
	if have, err := keyID(master); err == nil && have != id {
		u.logf("WARNING: %s", NotRecoveryKeys)
	}
}

// rotationStartedFile, in root's backups folder, holds the id of the new key
// of the rotation of the master key that root started (NoteRotationStarted).
const rotationStartedFile = "master-rotation"

// NoteRotationStarted records, in root's own folder backups, that root
// starts a rotation of the master key to next: before master.key.next, which
// the server's user could write too, is.
func NoteRotationStarted(backups string, next []byte) error {
	id, err := keyID(next)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(backups, rotationStartedFile), []byte(id+"\n"), 0o600)
}

// RotationStartedWith reports whether root started the rotation to next.
func RotationStartedWith(backups string, next []byte) (bool, error) {
	b, err := os.ReadFile(filepath.Join(backups, rotationStartedFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	id, err := keyID(next)
	return err == nil && strings.TrimSpace(string(b)) == id, err
}

// ForgetRotationStarted removes the record once the rotation is done.
func ForgetRotationStarted(backups string) error {
	err := os.Remove(filepath.Join(backups, rotationStartedFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
