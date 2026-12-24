package safefile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// link plants name in dir as a link to target, or skips where links can't be
// made (Windows without the right).
func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// What a folder's owner plants never makes root write, empty, chmod or erase a
// file outside it: every act on a link acts on the link alone, or is refused.
func TestLinksAreNeverFollowed(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(outside, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, n := range []string{"w", "c", "e", "o", "r"} {
		link(t, outside, filepath.Join(dir, n))
	}
	if err := d.WriteFile("w", nil, 0o600, nil); err != nil {
		t.Errorf("WriteFile over a link: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "w")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("WriteFile left %v %v, want a regular file in place of the link", fi, err)
	}
	if _, err := d.Create("c", 0o600); err == nil {
		t.Error("Create opened a link")
	}
	if err := d.Erase("e"); err != nil {
		t.Errorf("Erase of a link: %v", err)
	}
	if _, err := d.Open("o"); err == nil {
		t.Error("Open opened a link")
	}
	if err := d.Remove("r"); err != nil {
		t.Errorf("Remove of a link: %v", err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "precious" {
		t.Fatalf("the file outside is %q %v", b, err)
	}
	if fi, _ := os.Stat(outside); fi.Mode().Perm() != 0o644 && filepath.Separator == '/' {
		t.Errorf("the file outside is mode %v", fi.Mode())
	}
	for _, n := range []string{"e", "r"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", n, err)
		}
	}
}

// Erase overwrites a file's every byte before it removes it.
func TestEraseZeroesFirst(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "plain")
	if err := os.WriteFile(p, bytes.Repeat([]byte("secret!"), 300000), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := d.Open("plain")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Erase("plain"); err != nil {
		t.Fatal(err)
	}
	// The descriptor still open reads the file's blocks as Erase left them.
	b := make([]byte, 7*300000)
	n, _ := f.ReadAt(b, 0)
	f.Close()
	if n != len(b) || bytes.Contains(b, []byte("secret")) {
		t.Errorf("read %d bytes, holding the old text: %v", n, bytes.Contains(b, []byte("secret")))
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("not removed: %v", err)
	}
}

// EraseAll erases a folder's files at every depth and removes it.
func TestEraseAll(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a", "sub/b"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte("plain"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := EraseAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Errorf("not removed: %v", err)
	}
	if err := EraseAll(dir); err != nil {
		t.Errorf("a folder that isn't there: %v", err)
	}
}
