package volume

import (
	"os"
	"path/filepath"
	"testing"
)

// A link inside the directory is removed as a link, never followed; and a
// link on the way to it refuses the removal.
func TestRemoveDirFollowsNoLink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "precious"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "volumes", "default", "_platform", "tailnetstate-0123456789abcdef")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveDir(root, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "precious")); err != nil {
		t.Errorf("a link inside was followed: %v", err)
	}
	// _platform made a link to outside: the removal is refused.
	plat := filepath.Join(root, "volumes", "evil")
	if err := os.MkdirAll(plat, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(plat, "_platform")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "tailnetstate-0123456789abcdef"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveDir(root, filepath.Join(plat, "_platform", "tailnetstate-0123456789abcdef")); err == nil {
		t.Error("a removal through a link went through")
	}
	if _, err := os.Stat(filepath.Join(outside, "tailnetstate-0123456789abcdef")); err != nil {
		t.Errorf("a removal followed a link: %v", err)
	}
}
