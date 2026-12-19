package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// An apply that failed on another container leaves a running container
// with its old config: every report says so, the first and the ones after,
// until the container runs what the assignment asks.
func TestFailedApplyMarksWhatItDidNotApply(t *testing.T) {
	fs := newFakeServer(t)
	as := asg(1, "sg-a-web", "sg-a-db", "sg-a-new")
	as.Containers[0].ConfigHash, as.Containers[1].ConfigHash = "h1", "d1"
	rt := &fakeRuntime{
		running: []runtime.Observed{
			{Name: "sg-a-web", State: runtime.StateRunning, ConfigHash: "h0"}, // its old config
			{Name: "sg-a-db", State: runtime.StateRunning, ConfigHash: "d1"},  // applied before the failure
		},
		applyErr: errors.New("container sg-b-crm: image x is on this node, but this organisation's registry login gives no access to it"),
	}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	ctx := context.Background()
	a.current = as
	a.applied = as.Generation
	a.apply(ctx, as)
	byName := func() map[string]api.ContainerState {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		out := map[string]api.ContainerState{}
		for _, c := range fs.reports[len(fs.reports)-1].Containers {
			out[c.Name] = c
		}
		return out
	}
	for when, report := range map[string]func(){"the apply's report": func() {}, "a later report": func() { a.report(ctx, nil) }} {
		report()
		got := byName()
		if e := got["sg-a-web"].Error; !strings.HasPrefix(e, api.NotAppliedPrefix+"container sg-b-crm: ") {
			t.Errorf("%s: sg-a-web's error = %q, want it not applied", when, e)
		}
		if e := got["sg-a-db"].Error; e != "" {
			t.Errorf("%s: sg-a-db, which runs its config, has error %q", when, e)
		}
		if e := got["sg-a-new"].Error; !strings.HasPrefix(e, "container sg-b-crm: ") {
			t.Errorf("%s: sg-a-new, which is not there, has error %q", when, e)
		}
	}
	// Once it runs the config asked for, nothing is said of it.
	rt.mu.Lock()
	rt.running[0].ConfigHash = "h1"
	rt.mu.Unlock()
	a.report(ctx, nil)
	if e := byName()["sg-a-web"].Error; e != "" {
		t.Errorf("sg-a-web, now applied, has error %q", e)
	}
	// An apply that succeeds ends it.
	rt.mu.Lock()
	rt.applyErr = nil
	rt.mu.Unlock()
	a.apply(ctx, as)
	rt.mu.Lock()
	rt.running = []runtime.Observed{{Name: "sg-a-web", State: runtime.StateRunning, ConfigHash: "h0"}}
	rt.mu.Unlock()
	a.report(ctx, nil)
	if e := byName()["sg-a-web"].Error; e != "" {
		t.Errorf("after a successful apply: %q", e)
	}
}
