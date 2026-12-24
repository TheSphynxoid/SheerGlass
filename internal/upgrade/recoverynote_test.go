package upgrade

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each time a person shows the recovery key of the box's master key, root
// notes that key's id where the server can read and not write it; an
// upgrade copies root's own record there, and says so when the box's key is
// not that one.
func TestRootNotesWhichKeyTheRecoveryKeyOpens(t *testing.T) {
	backups := t.TempDir()
	update := t.TempDir()
	note := filepath.Join(update, RecoveryKeyNoteName)
	master := bytes.Repeat([]byte{7}, 32)
	other := bytes.Repeat([]byte{9}, 32)
	id, err := KeyID(master)
	if err != nil {
		t.Fatal(err)
	}

	if err := MarkRecoveryKeyChecked(backups, note, master); err != nil {
		t.Fatal(err)
	}
	if n, err := ReadRecoveryKeyNote(note); err != nil || n.KeyID != id {
		t.Fatalf("note %+v, %v; want key id %s", n, err, id)
	}
	if fi, err := os.Stat(note); err != nil || fi.Mode().Perm()&0o044 == 0 {
		t.Errorf("the note is not readable by the server: %v %v", fi, err)
	}

	// The note goes; an upgrade writes it again from root's record, and
	// says that the key in place is not the one whose recovery key was shown.
	os.Remove(note)
	var said strings.Builder
	u := &Upgrader{Paths: Paths{Backups: backups, RecoveryKeyNote: note}, Log: &said}
	_ = u.encryptOldBackups(context.Background(), other)
	if n, err := ReadRecoveryKeyNote(note); err != nil || n.KeyID != id {
		t.Errorf("after the upgrade's sweep: note %+v, %v; want key id %s", n, err, id)
	}
	if !strings.Contains(said.String(), "recovery key") || !strings.Contains(said.String(), "check-recovery-key") {
		t.Errorf("the upgrade said nothing of another master key:\n%s", said.String())
	}
	said.Reset()
	_ = u.encryptOldBackups(context.Background(), master)
	if strings.Contains(said.String(), "WARNING") {
		t.Errorf("the right key was warned of:\n%s", said.String())
	}

	// No note: nothing known.
	if n, err := ReadRecoveryKeyNote(filepath.Join(update, "none.json")); err != nil || n.KeyID != "" {
		t.Errorf("no note: %+v, %v", n, err)
	}
}

// A rotation of the master key that root started is recorded, by its new
// key's id, in root's own folder; one it did not start is not.
func TestRootRecordsTheRotationItStarted(t *testing.T) {
	backups := t.TempDir()
	next := bytes.Repeat([]byte{3}, 32)
	planted := bytes.Repeat([]byte{4}, 32)
	if ok, err := RotationStartedWith(backups, next); err != nil || ok {
		t.Fatalf("before any: %v, %v", ok, err)
	}
	if err := NoteRotationStarted(backups, next); err != nil {
		t.Fatal(err)
	}
	if ok, err := RotationStartedWith(backups, next); err != nil || !ok {
		t.Errorf("the key root started with: %v, %v", ok, err)
	}
	if ok, err := RotationStartedWith(backups, planted); err != nil || ok {
		t.Errorf("another key: %v, %v", ok, err)
	}
	if err := ForgetRotationStarted(backups); err != nil {
		t.Fatal(err)
	}
	if ok, _ := RotationStartedWith(backups, next); ok {
		t.Error("the record outlived the rotation")
	}
}
