package volume

import (
	"os"
	"path/filepath"
	"testing"
)

// RemoveDir removes a volume's directory and what it holds, and a
// directory that isn't there is no error; one outside the volumes folder
// is refused.
func TestRemoveDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "volumes", "default", "_platform", "tailnetstate-0123456789abcdef")
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "b", "state"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(root, "volumes", "default", "_platform", "tailnetrun")
	if err := os.MkdirAll(keep, 0o750); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveDir(root, dir); err != nil || !removed {
		t.Fatal(removed, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the directory stays: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("its neighbour went: %v", err)
	}
	if removed, err := RemoveDir(root, dir); err != nil || removed {
		t.Errorf("removing it again: %v %v", removed, err)
	}
	if _, err := RemoveDir(root, filepath.Join(root, "elsewhere", "x", "y")); err == nil {
		t.Error("a directory outside the volumes folder was removed")
	}
}
