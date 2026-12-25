//go:build unix

package docker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A link a container put in its volume makes the agent create, chown or bind
// nothing outside the volumes folder for another volume whose path goes
// through it; and no volume may lie inside another.
func TestLinkInOneVolumeReachesNothingOutsideForAnother(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	d := newDriver((&fakeEngine{}).client(t), root)
	a := model.VolumeSpec{Name: "a", Path: "x"}
	dirs, err := d.planVolumes(context.Background(), []model.VolumeSpec{a})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ensureVolume(dirs["a"], a, true); err != nil {
		t.Fatal(err)
	}
	// What a container mounting volume a can do.
	if err := os.Symlink(outside, filepath.Join(dirs["a"], "esc")); err != nil {
		t.Fatal(err)
	}
	b := model.VolumeSpec{Name: "b", Path: "x/esc/made"}
	if _, err := d.planVolumes(context.Background(), []model.VolumeSpec{a, {Name: "c", Path: "x/in/res"}}); err == nil || !strings.Contains(err.Error(), "inside") {
		t.Errorf("a volume inside another: %v", err)
	}
	if _, err := d.planVolumes(context.Background(), []model.VolumeSpec{b}); err == nil {
		t.Error("a path through a link was planned")
	}
	// The plan was checked, and the link came after it.
	if _, err := d.ensureVolume(filepath.Join(dirs["a"], "esc", "made"), b, true); err == nil {
		t.Error("ensureVolume went through a link")
	}
	if _, err := os.Lstat(filepath.Join(outside, "made")); err == nil {
		t.Error("a directory was made outside the volumes folder")
	}
	if _, err := d.volumeSource("b", filepath.Join(dirs["a"], "esc")); err == nil {
		t.Error("a link was bound")
	}
	if src, err := d.volumeSource("a", dirs["a"]); err != nil || src != dirs["a"] {
		t.Errorf("volume a: %q, %v", src, err)
	}
}
