//go:build docker

package docker

import (
	"fmt"
	"slices"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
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
		// The test's containers first: they use the image.
		removeTestObjects(e.d, testLabel+"="+e.id, nil)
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

// An apply that does not get through (a host port another container holds)
// removes the containers of an app the assignment no longer has anything
// of (one moved off the node), and nothing of an app that stays: a service
// renamed in the same apply keeps its old container serving, as its
// replacement was never made.
func TestFailedApplyRetiresOldCopiesDocker(t *testing.T) {
	e := newEnv(t)
	other := func(app, svc string) map[string]string {
		l := e.labels(resolve.LabelService, svc)
		l[resolve.LabelApp] = app
		return l
	}
	wiki := model.Container{Name: e.name("wiki"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: other("w"+e.id, "wiki"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "w1"}
	web := model.Container{Name: e.name("web"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "web"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "s1"}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{wiki, web}}); err != nil {
		t.Fatal(err)
	}
	webID := e.inspect(web.Name).ID
	// web is renamed frontend; wiki moved away; a port of the assignment is
	// held by a container SheerGlass does not manage.
	frontend := web
	frontend.Name, frontend.Labels = e.name("frontend"), e.labels(resolve.LabelService, "frontend")
	port := 20000 + int(time.Now().UnixNano()%10000)
	e.unlabeled(e.name("holder"), fmt.Sprintf("127.0.0.1:%d->80", port))
	broken := model.Container{Name: e.name("crm"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: other("c"+e.id, "crm"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "c1",
		Ports: []model.PortBinding{{HostIP: "127.0.0.1", HostPort: port, ContainerPort: 80}}}
	rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{broken, frontend}})
	if err == nil {
		t.Fatal("the apply of a port another container holds succeeded")
	}
	if e.exists(wiki.Name) {
		t.Errorf("%s, of an app no longer on the node, still runs after the failed apply", wiki.Name)
	}
	if !slices.Contains(rep.Events, "removed container "+wiki.Name+" (not in the assignment)") {
		t.Errorf("events %q", rep.Events)
	}
	if !e.exists(web.Name) || e.inspect(web.Name).ID != webID {
		t.Errorf("%s, whose replacement %s was never made, did not stay as it was", web.Name, frontend.Name)
	}
	if e.exists(frontend.Name) {
		t.Errorf("%s was made though the apply failed before it", frontend.Name)
	}
}

// A container somebody runs by hand from an image labelled
// sheerglass.managed=true is not SheerGlass's: an apply that does not name
// it leaves it running.
func TestHandMadeFromALabelledImageIsKeptDocker(t *testing.T) {
	e := newEnv(t)
	ref := "sgtest-managed-" + e.id + ":1"
	e.labelledImage(ref, map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default",
		resolve.LabelApp: "t" + e.id, resolve.LabelService: "byhand", testLabel: e.id})
	byHand := e.name("byhand")
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: byHand, Config: &container.Config{Image: ref}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.d.cli.ContainerRemove(e.ctx, r.ID, client.ContainerRemoveOptions{Force: true}) })
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	svc := model.Container{Name: e.name("svc"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "svc"), CPUs: 0.5, MemoryMB: 64, ConfigHash: "h1"}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{svc}}); err != nil {
		t.Fatal(err)
	}
	if !e.exists(byHand) {
		t.Errorf("%s, made by hand from an image labelled as SheerGlass's, was removed", byHand)
	}
}

// A container made before the driver kept its record, of an image that
// carries sheerglass.managed (one committed from a SheerGlass container),
// is SheerGlass's when the assignment names it: the apply goes through.
func TestLegacyContainerOfALabelledImageIsAppliedDocker(t *testing.T) {
	e := newEnv(t)
	ref := "sgtest-legacy-" + e.id + ":1"
	e.labelledImage(ref, map[string]string{resolve.LabelManaged: "true", testLabel: e.id})
	labels := e.labels(resolve.LabelService, "legacy")
	name := e.name("legacy")
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name, Config: &container.Config{Image: ref, Labels: labels}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	c := model.Container{Name: name, Image: ref, Labels: labels, CPUs: 0.5, MemoryMB: 64, ConfigHash: "l1"}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatalf("the apply of a node with an older container of a labelled image: %v", err)
	}
	if !e.exists(name) {
		t.Errorf("%s is gone", name)
	}
}
