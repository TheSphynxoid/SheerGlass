//go:build unix

package store

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// walPair copies the database of s (at path) with what its WAL holds now to
// dir/name: a database whose WAL is not folded in yet.
func walPair(t *testing.T, s *Store, path, dir, name string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_autocheckpoint=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS pad(x); INSERT INTO pad VALUES(randomblob(9000))`); err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(dir, name)
	for _, sfx := range []string{"", "-wal"} {
		in, err := os.Open(path + sfx)
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(to+sfx, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, in); err != nil {
			t.Fatal(err)
		}
		in.Close()
		out.Close()
	}
	if fi, err := os.Stat(to + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("the copy has no WAL: %v", err)
	}
	return to
}

// FoldWAL folds only the regular file it checked: a file put at its name since
// is refused, and neither it nor its WAL is written.
func TestFoldWALFoldsOnlyTheFileChecked(t *testing.T) {
	ctx := context.Background()
	s, path := testStoreAt(t)
	dir := t.TempDir()
	db := walPair(t, s, path, dir, "state.db")
	decoy := walPair(t, s, path, t.TempDir(), "decoy.db")
	walBefore, err := os.ReadFile(decoy + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	foldHook = func() {
		// The decoy, with its WAL, takes the database's name after the check.
		for _, sfx := range []string{"", "-wal"} {
			if err := os.Rename(decoy+sfx, db+sfx); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { foldHook = nil })
	if err := FoldWAL(ctx, db); err == nil {
		t.Fatal("FoldWAL folded a file put at the database's name after its check")
	}
	if b, err := os.ReadFile(db + "-wal"); err != nil || string(b) != string(walBefore) {
		t.Errorf("the WAL of the file put there was written (%v)", err)
	}
}

// A database that is a link is refused before anything is opened.
func TestFoldWALRefusesALink(t *testing.T) {
	ctx := context.Background()
	s, path := testStoreAt(t)
	dir := t.TempDir()
	real := walPair(t, s, path, dir, "real.db")
	link := filepath.Join(dir, "state.db")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real+"-wal", link+"-wal"); err != nil {
		t.Fatal(err)
	}
	if err := FoldWAL(ctx, link); err == nil {
		t.Error("FoldWAL followed a link")
	}
	if fi, err := os.Stat(real + "-wal"); err != nil || fi.Size() == 0 {
		t.Errorf("the WAL the link names was folded: %v", err)
	}
}

// A database renamed and put back as a link to the same file is refused: SQLite
// would fold the WAL beside the name it resolves, which was never checked.
func TestFoldWALRefusesADatabaseRenamedBehindALink(t *testing.T) {
	ctx := context.Background()
	s, path := testStoreAt(t)
	dir := t.TempDir()
	db := walPair(t, s, path, dir, "state.db")
	other := walPair(t, s, path, t.TempDir(), "other.db")
	moved := filepath.Join(dir, "x")
	foldHook = func() {
		if err := os.Rename(db, moved); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(moved, db); err != nil {
			t.Error(err)
		}
		if err := os.Rename(other+"-wal", moved+"-wal"); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { foldHook = nil })
	if err := FoldWAL(ctx, db); err == nil {
		t.Error("FoldWAL folded through a name it didn't check")
	}
	if fi, err := os.Stat(moved + "-wal"); err != nil || fi.Size() == 0 {
		t.Errorf("the WAL beside the renamed file was folded: %v", err)
	}
}

// A WAL replaced by a hard link after its check is refused, and the file it
// names is not folded or truncated.
func TestFoldWALRefusesAHardLinkedWAL(t *testing.T) {
	ctx := context.Background()
	s, path := testStoreAt(t)
	dir := t.TempDir()
	db := walPair(t, s, path, dir, "state.db")
	victim := filepath.Join(t.TempDir(), "victim")
	want, err := os.ReadFile(db + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, want, 0o600); err != nil {
		t.Fatal(err)
	}
	foldHook = func() {
		if err := os.Remove(db + "-wal"); err != nil {
			t.Error(err)
		}
		if err := os.Link(victim, db+"-wal"); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { foldHook = nil })
	if err := FoldWAL(ctx, db); err == nil {
		t.Error("FoldWAL folded a WAL with two names")
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != string(want) {
		t.Errorf("the file the WAL's link names was written (%d bytes, %v)", len(b), err)
	}
}
