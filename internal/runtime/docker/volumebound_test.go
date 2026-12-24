package docker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// boundBy is a container of the node that binds dir, as the engine lists it.
func boundBy(id, name, dir string) container.Summary {
	return container.Summary{ID: id, Names: []string{"/" + name}, State: container.StateRunning,
		Mounts: []container.MountPoint{{Type: "bind", Source: dir, Destination: "/data"}}}
}

// A new volume is compared with what every container on the node binds,
// whatever assignment or run it came from: none lies inside or around
// another, so no container writing in its own volume puts a link on the way
// to another's, which the engine would follow at the next start.
func TestNewVolumeNeverAroundOrInsideABoundOne(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	vols := filepath.Join(root, "volumes")
	cases := map[string]struct {
		bound string
		new   model.VolumeSpec
	}{
		// The old container of an app the assignment dropped still runs, on
		// a volume laid out before v0.16.0 whose name is an organisation's.
		"inside a dropped app's flat volume": {filepath.Join(vols, "o"), model.VolumeSpec{Name: "q", Path: "o/q/res"}},
		// A flat name equal to an organisation whose app binds a volume.
		"a flat name equal to an organisation": {filepath.Join(vols, "o", "app", "res"), model.VolumeSpec{Name: "o"}},
		// A bound directory whose name begins with "..": still inside the
		// volumes folder, and still compared.
		"a new ..x/y/z":             {filepath.Join(vols, "..x"), model.VolumeSpec{Name: "q", Path: "..x/y/z"}},
		"a flat ..o around a bound": {filepath.Join(vols, "..o", "a", "r"), model.VolumeSpec{Name: "..o"}},
	}
	for why, c := range cases {
		f := &fakeEngine{containers: []container.Summary{boundBy("old1", "sg-o-p-web", c.bound)}}
		d := newDriver(f.client(t), root)
		if _, err := d.planVolumes(ctx, []model.VolumeSpec{c.new}); err == nil {
			t.Errorf("%s: planned", why)
		}
	}
	// The same volume again, and volumes side by side: fine.
	f := &fakeEngine{containers: []container.Summary{boundBy("c1", "sg-o-app-web", filepath.Join(vols, "o", "app", "res"))}}
	d := newDriver(f.client(t), root)
	if _, err := d.planVolumes(ctx, []model.VolumeSpec{{Name: "r", Path: "o/app/res"}, {Name: "s", Path: "o/app/other"}}); err != nil {
		t.Errorf("side by side: %v", err)
	}
}

// A run's volumes go through the same rules: a run given an organisation's
// folder, the parent of every volume of its apps, is refused before anything
// is made.
func TestRunGivenAnOrganisationsFolderIsRefused(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	appVol := filepath.Join(root, "volumes", "o", "app", "res")
	if err := os.MkdirAll(appVol, 0o750); err != nil {
		t.Fatal(err)
	}
	f := &fakeEngine{images: true, containers: []container.Summary{boundBy("c1", "sg-o-app-web", appVol)}}
	d := newDriver(f.client(t), root)
	spec := runSpec(root)
	spec.Volumes = []model.VolumeSpec{{Name: "sg-shop-media", Path: "o"}, {Name: "sg-shop-cache", Path: "o/app/res"}}
	err := d.StartRun(ctx, spec)
	if err == nil || !strings.Contains(err.Error(), "sg-shop-media") {
		t.Fatalf("a run given the organisation's folder: %v", err)
	}
	if c := f.changed(); len(c) != 0 {
		t.Errorf("changes %v, want none", c)
	}
	// Two levels: a path of another shape is refused whatever is bound.
	spec.Volumes = []model.VolumeSpec{{Name: "sg-shop-media", Path: "o/app"}, {Name: "sg-shop-cache", Path: "o/app/res"}}
	if err := d.StartRun(ctx, spec); err == nil {
		t.Error("a run given o/app")
	}
	if _, err := volume.Dir(root, spec.Volumes[0]); err == nil {
		t.Error("o/app has a volume's shape")
	}
}

// Every directory below the volumes folder that a container binds is
// listed, whatever its name begins with.
func TestBoundDirsBelowTheVolumesFolderAreAllListed(t *testing.T) {
	root := t.TempDir()
	vols := filepath.Join(root, "volumes")
	f := &fakeEngine{containers: []container.Summary{
		boundBy("c1", "sg-a", filepath.Join(vols, "..x")),
		boundBy("c2", "sg-b", filepath.Join(vols, "o", "a", "r")),
		boundBy("c3", "sg-c", filepath.Join(root, "platform", "sg-c")),
	}}
	d := newDriver(f.client(t), root)
	got, err := d.boundVolumeDirs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("bound = %q, want ..x and o/a/r", got)
	}
}
