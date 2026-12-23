//go:build docker

package docker

import (
	"maps"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// On a real engine: an agent dies with the old container stopped and set
// aside, its replacement not made. The next agent's apply starts the old
// one again under its name; its replacement can't start, so it stays.
func TestCrashInAStopFirstUpdateOnTheEngine(t *testing.T) {
	e := newEnv(t)
	l := e.labels(resolve.LabelService, "web")
	c := model.Container{Name: e.name("web"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: l, CPUs: 0.25, MemoryMB: 32, ConfigHash: "s1", StopGrace: time.Second, Update: model.UpdateStopFirst}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatal(err)
	}
	old := e.inspect(c.Name).ID
	bad := c
	bad.Labels = maps.Clone(l)
	bad.Cmd, bad.ConfigHash = []string{"/app/strat.sh"}, "s2"
	e.d.crashHook = func(s string) bool { return s == "renamed" }
	e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{bad}})
	if e.exists(c.Name) {
		t.Fatalf("%s exists after the crash; the test wants it set aside", c.Name)
	}

	d2, err := New(e.root)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	d2.imageLabels, d2.Selector, d2.LookupHost = nil, e.d.Selector, testLookup
	d2.RecordFile, d2.AuthFile = filepath.Join(e.root, "containers.json"), e.d.AuthFile
	if e.d.RecordFile != d2.RecordFile {
		t.Fatalf("record %s, want %s", e.d.RecordFile, d2.RecordFile)
	}
	rep, err := d2.Apply(e.ctx, &model.Assignment{Containers: []model.Container{bad}})
	if err != nil {
		t.Fatalf("apply after the crash: %v", err)
	}
	if r := e.inspect(c.Name); r.ID != old || !r.State.Running {
		t.Errorf("%s is %s (running %v), want the old container %s running", c.Name, r.ID, r.State.Running, old)
	}
	if rep.Held[c.Name] == "" {
		t.Errorf("held %q", rep.Held)
	}
	if left := d2.asides(); len(left) != 0 {
		t.Errorf("record left: %+v", left)
	}
}

// On a real engine: an agent dies with the new container started and the
// old one set aside, and the service is then removed. The next apply
// removes both, and never starts the old one.
func TestRemovedServiceInAnUnfinishedUpdateOnTheEngine(t *testing.T) {
	e := newEnv(t)
	l := e.labels(resolve.LabelService, "web")
	c := model.Container{Name: e.name("web"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: l, CPUs: 0.25, MemoryMB: 32, ConfigHash: "s1", StopGrace: time.Second, Update: model.UpdateStopFirst}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatal(err)
	}
	next := c
	next.Labels = maps.Clone(l)
	next.ConfigHash = "s2"
	e.d.crashHook = func(s string) bool { return s == "started" }
	e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{next}})
	if len(e.d.asides()) != 1 {
		t.Fatalf("no update under way after the crash: %+v", e.d.asides())
	}
	e.d.crashHook = nil
	other := model.Container{Name: e.name("other"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "other"), CPUs: 0.25, MemoryMB: 32, ConfigHash: "o1"}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{other}}); err != nil {
		t.Fatalf("apply without the service: %v", err)
	}
	list, err := e.d.cli.ContainerList(e.ctx, client.ContainerListOptions{All: true,
		Filters: make(client.Filters).Add("label", testLabel+"="+e.id)})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list.Items {
		if n := containerName(s); n != other.Name {
			t.Errorf("left %s (%s)", n, s.State)
		}
	}
	if left := e.d.asides(); len(left) != 0 {
		t.Errorf("record left: %+v", left)
	}
}
