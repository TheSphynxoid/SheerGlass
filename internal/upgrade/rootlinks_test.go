package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// plantLink makes name a link to target, as the server's user can in its
// state folder, or skips where links can't be made.
func plantLink(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// outsideFile is a file root must never change: a stand-in for one of /etc.
func outsideFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(p, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func untouched(t *testing.T, p string) {
	t.Helper()
	if b, err := os.ReadFile(p); err != nil || string(b) != "precious" {
		t.Errorf("root changed the file outside the state folder: %q %v", b, err)
	}
}

// A rollback that puts the database back sets its WAL aside under a name in
// the state folder: a link the server's user put there is replaced, never
// written through, and the marker it leaves is a file of its own.
func TestReplaceDBNeverWritesThroughALink(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "state.db")
	next := filepath.Join(dir, ".state.db.next")
	for _, p := range []string{db, next} {
		if err := os.WriteFile(p, []byte("not a database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := outsideFile(t)
	plantLink(t, outside, walAside(db))
	var log strings.Builder
	u := &Upgrader{Paths: Paths{StateDB: db}, Log: &log, Now: time.Now}
	u.foldWAL = func(context.Context, string) error { return nil } // no WAL to fold: the common case
	if err := u.replaceDB(context.Background(), next); err != nil {
		t.Fatalf("replaceDB: %v (%s)", err, log.String())
	}
	untouched(t, outside)
	if fi, err := os.Lstat(walAside(db)); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the marker is %v %v, want a file of its own", fi, err)
	}
	if err := u.dropWALAside(); err != nil {
		t.Fatal(err)
	}
	untouched(t, outside)
}

// The master key is never read through a link: the server's user would choose
// the key root encrypts the backups with.
func TestLoadMasterKeyRefusesALink(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(t.TempDir(), "other.key")
	if err := os.WriteFile(other, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "master.key")
	plantLink(t, other, p)
	if _, err := LoadMasterKey(p); err == nil {
		t.Error("read the master key through a link")
	}
}

// A file root writes in the state folder (master.key put back by a rollback)
// replaces a link at its name, and its mode is set on the file root made.
func TestWriteAtomicReplacesALink(t *testing.T) {
	dir := t.TempDir()
	outside := outsideFile(t)
	p := filepath.Join(dir, "master.key")
	plantLink(t, outside, p)
	if err := writeAtomic(p, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	untouched(t, outside)
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("%s is %v %v, want a file", p, fi, err)
	}
	if fi, _ := os.Stat(outside); filepath.Separator == '/' && fi.Mode().Perm() != 0o644 {
		t.Errorf("the file outside became mode %v", fi.Mode())
	}
}
