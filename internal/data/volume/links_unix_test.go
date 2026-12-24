//go:build unix

package volume

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A volume's path never goes through a link: one planted inside another
// volume (by a container that mounts it) can't make a second volume reach
// outside the volumes folder.
func TestVolumePathNeverGoesThroughALink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "volumes", "x", "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "volumes", "x", "esc")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"x/esc/res", "x/esc/other"} {
		if dir, err := Dir(root, model.VolumeSpec{Name: "b", Path: p}); err == nil {
			t.Errorf("path %s: %s, through a link", p, dir)
		}
	}
	if _, _, err := OpenDir(root, filepath.Join(root, "volumes", "x", "esc", "made"), true); err == nil {
		t.Error("OpenDir went through a link")
	}
	if _, err := os.Lstat(filepath.Join(outside, "made")); err == nil {
		t.Error("a directory was made outside the volumes folder")
	}
	f, created, err := OpenDir(root, filepath.Join(root, "volumes", "x", "fine", "res"), true)
	if err != nil || !created {
		t.Fatalf("a plain new path: %v, created %v", err, created)
	}
	f.Close()
	if dir, err := Dir(root, model.VolumeSpec{Name: "a", Path: "x/app/res"}); err != nil || !strings.HasSuffix(dir, "res") {
		t.Errorf("the volume holding the link: %s, %v", dir, err)
	}
}
