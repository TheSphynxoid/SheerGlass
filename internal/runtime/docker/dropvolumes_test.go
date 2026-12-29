package docker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// An apply removes the volumes the assignment drops when they are the
// tailnet's state of a control server the box left: never another volume,
// never one the assignment has, and never one a container binds.
func TestDropVolumesRemovesOnlyALeftTailnetState(t *testing.T) {
	root := t.TempDir()
	vol := func(rel string) string { return filepath.Join(root, "volumes", filepath.FromSlash(rel)) }
	const (
		old   = "sg-tailnetstate-0123456789abcdef"
		cur   = "sg-tailnetstate-fedcba9876543210"
		bound = "sg-tailnetstate-00000000000000aa"
	)
	spec := func(name string) model.VolumeSpec {
		return model.VolumeSpec{Name: name, Path: "default/_platform/" + strings.TrimPrefix(name, "sg-")}
	}
	for _, rel := range []string{"default/_platform/tailnetstate-0123456789abcdef/x", "default/_platform/tailnetstate-fedcba9876543210",
		"default/_platform/tailnetstate-00000000000000aa", "default/shop/data", "default/_platform/tailnetstate-0123456789abcd00"} {
		if err := os.MkdirAll(vol(rel), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	busy := container.Summary{ID: "id-busy", Names: []string{"/other"}, State: container.StateRunning,
		Mounts: []container.MountPoint{{Type: "bind", Source: vol("default/_platform/tailnetstate-00000000000000aa")}}}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{busy}}
	d := newDriver(f.client(t), root)
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Volumes: []model.VolumeSpec{spec(cur)},
		DropVolumes: []model.VolumeSpec{spec(old), spec(cur), spec(bound),
			{Name: "sg-k3f9q2-shop-data", Path: "default/shop/data"},
			{Name: old, Path: "default/shop/data"},
			{Name: "sg-tailnetstate-0123456789abcd00", Path: "../../etc"}},
	}
	if _, err := applySettled(t, d, a); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := os.Stat(vol("default/_platform/tailnetstate-0123456789abcdef")); !os.IsNotExist(err) {
		t.Errorf("the left server's state stays: %v", err)
	}
	for _, rel := range []string{"default/_platform/tailnetstate-fedcba9876543210", "default/_platform/tailnetstate-00000000000000aa", "default/shop/data"} {
		if _, err := os.Stat(vol(rel)); err != nil {
			t.Errorf("%s was removed: %v", rel, err)
		}
	}
	// Removed already: the next apply says nothing of it.
	if _, err := applySettled(t, d, a); err != nil {
		t.Fatalf("apply again: %v", err)
	}
}
