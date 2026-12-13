//go:build docker

package docker

import (
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// TestRenameLiveDocker: a running container renamed through Apply keeps its
// id and its start, keeps running, and answers under its new name on its
// network; its old name is gone. Applied again, nothing changes.
func TestRenameLiveDocker(t *testing.T) {
	e := newEnv(t)
	a, net := e.rollAssignment("w1", wgetHealth)
	if rep, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	old := a.Containers[0].Name
	before := e.inspect(old)

	a.Containers[0].PriorName = old
	a.Containers[0].Name = e.name("k3f9q2-web")
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("rename apply: %v (events %q)", err, rep.Events)
	}
	if len(rep.Events) != 1 || rep.Events[0] != "renamed container "+old+" to "+a.Containers[0].Name {
		t.Errorf("events %q, want the rename alone", rep.Events)
	}
	after := e.inspect(a.Containers[0].Name)
	if after.ID != before.ID || after.State.StartedAt != before.State.StartedAt || !after.State.Running ||
		after.RestartCount != before.RestartCount {
		t.Errorf("renamed container changed: before %s %+v, after %s %+v", before.ID, before.State, after.ID, after.State)
	}
	if e.exists(old) {
		t.Errorf("%s still exists", old)
	}
	var obs *runtime.Observed
	for i := range rep.Containers {
		if rep.Containers[i].Name == a.Containers[0].Name {
			obs = &rep.Containers[i]
		}
	}
	started, _ := time.Parse(time.RFC3339Nano, before.State.StartedAt)
	if obs == nil || !obs.StartedAt.Equal(started) {
		t.Errorf("report %+v: want the new name, started %v", rep.Containers, started)
	}

	// It answers under its new name on its network.
	probe := e.probe(e.name("probe"), net, "http://"+a.Containers[0].Name+"/")
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(e.logs(probe), "OK") {
		if time.Now().After(deadline) {
			t.Fatalf("no answer under the new name: %s", e.logs(probe))
		}
		time.Sleep(200 * time.Millisecond)
	}

	rep, err = e.d.Apply(e.ctx, a)
	if err != nil || len(rep.Events) != 0 {
		t.Errorf("second apply: %v, events %q; want nothing", err, rep.Events)
	}
	if again := e.inspect(a.Containers[0].Name); again.ID != before.ID || again.State.StartedAt != before.State.StartedAt {
		t.Errorf("second apply changed the container: %+v", again.State)
	}
}
