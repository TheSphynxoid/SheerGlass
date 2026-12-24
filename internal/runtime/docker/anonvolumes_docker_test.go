//go:build docker

package docker

import (
	"strings"
	"testing"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// volumeImage makes an image of busybox that declares VOLUME /scratch,
// tagged ref; it is removed at the test's end.
func (e *env) volumeImage(ref string) {
	e.t.Helper()
	id := e.unlabeled(e.name("src"))
	if _, err := e.d.cli.ContainerCommit(e.ctx, id, client.ContainerCommitOptions{Reference: ref,
		Changes: []string{`VOLUME ["/scratch"]`, `CMD ["sleep", "3600"]`}}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerRemove(e.ctx, id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		removeTestObjects(e.d, testLabel+"="+e.id, nil)
		if _, err := e.d.cli.ImageRemove(e.ctx, ref, client.ImageRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
			e.t.Errorf("remove the test's image %s: %v", ref, err)
		}
	})
}

// anonymous is the name of the volume Docker made for /scratch in
// container name.
func (e *env) anonymous(name string) string {
	e.t.Helper()
	for _, m := range e.inspect(name).Mounts {
		if m.Type == mount.TypeVolume && m.Destination == "/scratch" {
			return m.Name
		}
	}
	e.t.Fatalf("%s has no volume at /scratch", name)
	return ""
}

func (e *env) volumeExists(name string) bool {
	e.t.Helper()
	_, err := e.d.cli.VolumeInspect(e.ctx, name, client.VolumeInspectOptions{})
	if err != nil && !cerrdefs.IsNotFound(err) {
		e.t.Fatal(err)
	}
	return err == nil
}

// An image's VOLUME leaves nothing behind: the anonymous volume Docker
// makes for it goes with its container at a recreate and when the
// container is no longer assigned, while the app's data volume keeps what
// was written to it.
func TestImageVolumeLeavesNothingDocker(t *testing.T) {
	e := newEnv(t)
	ref := "sgtest-volume-" + e.id + ":1"
	e.volumeImage(ref)
	vol := model.VolumeSpec{Name: e.name("data")}
	svc := func(hash string) model.Container {
		return model.Container{Name: e.name("svc"), Image: ref, Labels: e.labels(resolve.LabelService, "svc"),
			Cmd:    []string{"sh", "-c", "cat /data/keep 2>/dev/null; echo kept > /data/keep; ls /scratch; touch /scratch/mine; echo ready; sleep 3600"},
			Mounts: []model.Mount{{Volume: vol.Name, ContainerPath: "/data"}},
			CPUs:   0.5, MemoryMB: 64, ConfigHash: hash}
	}
	apply := func(cs ...model.Container) {
		t.Helper()
		if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: cs, Volumes: []model.VolumeSpec{vol}}); err != nil {
			t.Fatal(err)
		}
	}
	apply(svc("h1"))
	first := e.anonymous(svc("h1").Name)
	testwait.For(t, "the first container to write its data", func() bool { return strings.Contains(e.logs(svc("h1").Name), "ready") })

	apply(svc("h2")) // a changed config: the container is recreated
	if e.volumeExists(first) {
		t.Errorf("the replaced container's anonymous volume %s is left", first)
	}
	second := e.anonymous(svc("h2").Name)
	if second == first {
		t.Fatalf("the new container has the old one's volume %s", first)
	}
	testwait.For(t, "the new container to start", func() bool { return strings.Contains(e.logs(svc("h2").Name), "ready") })
	if out := e.logs(svc("h2").Name); !strings.HasPrefix(out, "kept\n") || strings.Contains(out, "mine") {
		t.Errorf("the new container read %q: want the data volume's file, and an empty /scratch", out)
	}

	apply() // no longer assigned: the container is removed
	if e.exists(svc("h2").Name) {
		t.Fatal("the container is still there")
	}
	if e.volumeExists(second) {
		t.Errorf("the removed container's anonymous volume %s is left", second)
	}
}

// Docker never removes a named volume with a container: one that a
// container mounts by name stays when removeContainer removes it, beside
// the anonymous one that goes.
func TestRemoveKeepsNamedVolumesDocker(t *testing.T) {
	e := newEnv(t)
	ref := "sgtest-volume-" + e.id + ":1"
	e.volumeImage(ref)
	named := e.name("named")
	if _, err := e.d.cli.VolumeCreate(e.ctx, client.VolumeCreateOptions{Name: named, Labels: map[string]string{testLabel: e.id}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.d.cli.VolumeRemove(e.ctx, named, client.VolumeRemoveOptions{}) })
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: e.name("byname"),
		Config:     &container.Config{Image: ref, Labels: map[string]string{testLabel: e.id}},
		HostConfig: &container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeVolume, Source: named, Target: "/named"}}}})
	if err != nil {
		t.Fatal(err)
	}
	anon := e.anonymous(e.name("byname"))
	if _, err := e.d.removeContainer(e.ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if !e.volumeExists(named) {
		t.Errorf("the named volume %s went with the container", named)
	}
	if e.volumeExists(anon) {
		t.Errorf("the anonymous volume %s is left", anon)
	}
}
