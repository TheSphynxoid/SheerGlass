//go:build docker

package docker

import (
	"slices"
	"testing"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// labelledImage makes an image of busybox that carries labels (LABEL k=v
// each) and runs sleep, tagged ref; it is removed at the test's end.
func (e *env) labelledImage(ref string, labels map[string]string) {
	e.t.Helper()
	id := e.unlabeled(e.name("src"))
	changes := []string{`CMD ["sleep", "3600"]`}
	for k, v := range labels {
		changes = append(changes, "LABEL "+k+"="+v)
	}
	if _, err := e.d.cli.ContainerCommit(e.ctx, id, client.ContainerCommitOptions{Reference: ref, Changes: changes}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerRemove(e.ctx, id, client.ContainerRemoveOptions{Force: true}); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		if _, err := e.d.cli.ImageRemove(e.ctx, ref, client.ImageRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
			e.t.Errorf("remove the test's image %s: %v", ref, err)
		}
	})
}

// An image that carries a run's labels, its deadline long past, gives its
// service a container that the driver never takes for a run: it is created,
// kept, listed as the service's and without them, and no run is listed.
func TestImageRunLabelsDocker(t *testing.T) {
	e := newEnv(t)
	ref := "sgtest-labels-" + e.id + ":1"
	e.labelledImage(ref, map[string]string{resolve.LabelRun: "rn-0000000000000001", resolve.LabelRunDeadline: "1",
		resolve.LabelResource: "db", resolve.LabelNextOf: e.name("other")})
	svc := model.Container{Name: e.name("svc"), Image: ref, Labels: e.labels(resolve.LabelService, "svc"),
		CPUs: 0.5, MemoryMB: 64, ConfigHash: "h1"}
	a := &model.Assignment{Containers: []model.Container{svc}}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	first := e.inspect(svc.Name)
	for _, k := range []string{resolve.LabelRun, resolve.LabelRunDeadline, resolve.LabelResource, resolve.LabelNextOf} {
		if v := first.Config.Labels[k]; v != "" {
			t.Errorf("the container carries the image's %s=%q", k, v)
		}
	}
	runs, err := e.d.Runs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 0 {
		t.Errorf("runs = %+v, want none", runs)
	}
	obs, err := e.d.Running(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Name != svc.Name {
		t.Fatalf("observed %+v, want the service", obs)
	}
	for _, k := range []string{resolve.LabelRun, resolve.LabelResource, resolve.LabelNextOf} {
		if _, ok := obs[0].Labels[k]; ok {
			t.Errorf("observed with %s: %v", k, obs[0].Labels)
		}
	}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	if again := e.inspect(svc.Name); again.ID != first.ID {
		t.Error("the service's container was replaced")
	}
}

// An apply that fails on another container's image (as one organisation's
// image can on a shared node) still removes what the assignment no longer
// names: a moved app's old container does not stay, its secrets in its env,
// while the node's applies fail. The wanted containers are left as they are.
func TestFailedApplyRetiresOldCopiesDocker(t *testing.T) {
	e := newEnv(t)
	old := model.Container{Name: e.name("wiki"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "wiki"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "w1"}
	kept := model.Container{Name: e.name("svc"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "svc"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "s1"}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{old, kept}}); err != nil {
		t.Fatal(err)
	}
	keptID := e.inspect(kept.Name).ID
	broken := model.Container{Name: e.name("crm"), Image: "127.0.0.1:1/sgtest-none:" + e.id, Cmd: []string{"true"},
		Labels: e.labels(resolve.LabelService, "crm"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "c1"}
	rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{broken, kept}})
	if err == nil {
		t.Fatal("the apply of an image that can't be pulled succeeded")
	}
	if e.exists(old.Name) {
		t.Errorf("%s, no longer assigned, still runs after the failed apply", old.Name)
	}
	if !slices.Contains(rep.Events, "removed container "+old.Name+" (not in the assignment)") {
		t.Errorf("events %q", rep.Events)
	}
	if e.inspect(kept.Name).ID != keptID {
		t.Error("the wanted container was replaced")
	}
}
