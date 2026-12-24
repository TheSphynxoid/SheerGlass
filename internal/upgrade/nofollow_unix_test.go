//go:build unix

package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

// A key file of the state folder (master.key.old.enc, a backup's key) is read
// as a regular file only: a link there is refused, not followed.
func TestKeyFileReadOnlyAsARegularFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "root-only")
	if err := os.WriteFile(target, []byte("sealed key file"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "master.key.old.enc")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if b, err := readKeyFile(p); err == nil {
		t.Errorf("read %q through a link", b)
	}
}
