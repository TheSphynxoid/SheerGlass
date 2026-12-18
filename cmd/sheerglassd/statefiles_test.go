package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A key file set aside for erasing is erased through the state folder: a link
// the server's user put at its name is removed, and the file it names is not
// written.
func TestFinishRemovalsNeverWritesThroughALink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(outside, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	aside := asideName(filepath.Join(dir, masterKeyFile))
	if err := os.Symlink(outside, aside); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if _, err := finishRemovals(dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "precious" {
		t.Errorf("root wrote the file a link named: %q %v", b, err)
	}
	if _, err := os.Lstat(aside); !os.IsNotExist(err) {
		t.Errorf("the link is still there: %v", err)
	}
}
