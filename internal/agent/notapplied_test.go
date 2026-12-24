package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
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

// The report after an apply tells the server each container's image's
// registry digest, and whether the image carries sheerglass.* labels; once
// delivered, it is not sent again.
func TestReportTellsTheImagesPulled(t *testing.T) {
	fs := newFakeServer(t)
	digest := "sha256:" + strings.Repeat("c3", 32)
	rt := &fakeRuntime{uses: []runtime.ImageUse{
		{Ref: "example.net/shop/web:1", Digests: []string{"other.net/x@sha256:" + strings.Repeat("00", 32), "example.net/shop/web@" + digest},
			Container: "sg-a-web", Labelled: true},
		{Ref: "local:1", Container: "sg-a-db"},
		{Ref: "example.net/run:1", Digests: []string{"example.net/run@" + digest}}, // a run's: no container
	}}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	ctx := context.Background()
	as := asg(1, "sg-a-web", "sg-a-db")
	a.current, a.applied = as, as.Generation
	a.apply(ctx, as)
	last := func() api.Report {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return fs.reports[len(fs.reports)-1]
	}
	want := []api.ImageReport{{Container: "sg-a-web", Digest: digest, Labelled: true}, {Container: "sg-a-db"}}
	if got := last().Images; !slices.Equal(got, want) {
		t.Errorf("images %+v, want %+v", got, want)
	}
	a.report(ctx, nil)
	if got := last().Images; got != nil {
		t.Errorf("sent again: %+v", got)
	}
}

// The networks an apply found in conflict go with every report after it,
// until an apply that read them finds none; one that did not read them
// changes nothing.
func TestReportTellsTheNetworkConflicts(t *testing.T) {
	fs := newFakeServer(t)
	rt := &fakeRuntime{conflicts: []runtime.NetworkConflict{{Network: "sg-a-default", Range: "192.168.1.0/24"}}}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	ctx := context.Background()
	last := func() []api.NetworkConflict {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return fs.reports[len(fs.reports)-1].NetworkConflicts
	}
	as := asg(1, "sg-a-web")
	a.current, a.applied = as, as.Generation
	a.apply(ctx, as)
	want := []api.NetworkConflict{{Network: "sg-a-default", Range: "192.168.1.0/24"}}
	if got := last(); !slices.Equal(got, want) {
		t.Errorf("after the apply: %+v, want %+v", got, want)
	}
	a.report(ctx, nil)
	if got := last(); !slices.Equal(got, want) {
		t.Errorf("the next report: %+v, want %+v", got, want)
	}
	rt.mu.Lock()
	rt.conflicts = nil // the next apply stops before it reads them
	rt.mu.Unlock()
	a.apply(ctx, as)
	if got := last(); !slices.Equal(got, want) {
		t.Errorf("after an apply that did not read them: %+v", got)
	}
	rt.mu.Lock()
	rt.conflicts = []runtime.NetworkConflict{}
	rt.mu.Unlock()
	a.apply(ctx, as)
	if got := last(); got != nil {
		t.Errorf("after an apply that found none: %+v", got)
	}
}

// An assignment the node can't open (sealed to another key) is not applied:
// its running containers are said to be not applied yet, and one it would
// make is failed with the reason, never taken for removed.
func TestUnopenedAssignmentIsNotApplied(t *testing.T) {
	fs := newFakeServer(t)
	dir := t.TempDir()
	k := nodeKey(t, dir)
	as := sealedAsg(t, 1, newKeyPair(t), "sg-a-web")
	as.Containers[0].ConfigHash = "h1"
	as.Containers = append(as.Containers, model.Container{Name: "sg-a-new", ConfigHash: "n1"})
	rt := &fakeRuntime{running: []runtime.Observed{{Name: "sg-a-web", State: runtime.StateRunning, ConfigHash: "h0"}}}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.keys = &seal.KeyRing{Current: k}
	ctx := context.Background()
	a.current, a.applied = as, as.Generation
	a.apply(ctx, as)
	fs.mu.Lock()
	got := map[string]string{}
	for _, c := range fs.reports[len(fs.reports)-1].Containers {
		got[c.Name] = c.Error
	}
	fs.mu.Unlock()
	if e := got["sg-a-web"]; !strings.HasPrefix(e, api.NotAppliedPrefix) {
		t.Errorf("sg-a-web's error = %q, want it not applied", e)
	}
	if e := got["sg-a-new"]; e == "" || strings.HasPrefix(e, api.NotAppliedPrefix) {
		t.Errorf("sg-a-new's error = %q, want the reason it was not made", e)
	}
	if strings.Contains(got["sg-a-web"]+got["sg-a-new"], secretValue) {
		t.Error("a report carries the secret")
	}
}

// An apply that holds an app back, and applies the others, fails that app's
// deployment with the reason, though its container runs the config asked
// for (what was held was its network); a later report says it is not
// applied; the other apps are as applied.
func TestHeldAppIsNotReportedApplied(t *testing.T) {
	fs := newFakeServer(t)
	as := asg(1, "sg-a-web", "sg-b-crm")
	why := "container sg-a-web: network sg-a-default: pinned range 192.168.77.0/30 overlaps what the node uses: 192.168.77.0/24 on eth1"
	rt := &fakeRuntime{held: map[string]string{"sg-a-web": why}}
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
	got := byName()
	if e := got["sg-a-web"].Error; e != why {
		t.Errorf("the apply's report: sg-a-web's error = %q, want %q", e, why)
	}
	if e := got["sg-b-crm"].Error; e != "" {
		t.Errorf("sg-b-crm, applied, has error %q", e)
	}
	fs.mu.Lock()
	events := slices.Clone(fs.reports[len(fs.reports)-1].Events)
	fs.mu.Unlock()
	if !slices.ContainsFunc(events, func(e api.Event) bool { return e.Kind == EventApplyFailed && strings.HasSuffix(e.Message, why) }) {
		t.Errorf("events %+v name no held app", events)
	}
	a.report(ctx, nil)
	got = byName()
	if e := got["sg-a-web"].Error; e != api.NotAppliedPrefix+why {
		t.Errorf("a later report: sg-a-web's error = %q", e)
	}
	if e := got["sg-b-crm"].Error; e != "" {
		t.Errorf("a later report: sg-b-crm has error %q", e)
	}
	// An apply that holds nothing back ends it.
	rt.mu.Lock()
	rt.held = nil
	rt.mu.Unlock()
	a.apply(ctx, as)
	a.report(ctx, nil)
	if e := byName()["sg-a-web"].Error; e != "" {
		t.Errorf("after an apply that held nothing: %q", e)
	}
}

// An apply that held an app back and applied the rest removes the
// assignments a join set aside, as one that held none does.
func TestHeldAppLeavesNoSetAsideAssignment(t *testing.T) {
	fs := newFakeServer(t)
	as := asg(1, "sg-a-web", "sg-b-crm")
	rt := &fakeRuntime{held: map[string]string{"sg-a-web": "container sg-a-web: pull image shop:typo: the pull made no progress for 5m0s"}}
	dir := t.TempDir()
	old := filepath.Join(dir, AssignmentFile+".bak-1700000000")
	if err := os.WriteFile(old, []byte(`{"generation":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.current = as
	a.applied = as.Generation
	a.apply(context.Background(), as)
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the set-aside assignment stays: %v", err)
	}
}
