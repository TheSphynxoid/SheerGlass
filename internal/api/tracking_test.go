package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A deployment whose container runs without what it asked, because the
// node's apply stopped at another container, is never reported done: it
// stays open and says it is not applied yet, in SheerGlass's words, naming
// no other container; once the node applies it, it is done.
func TestNotAppliedIsNeverDone(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	deployBlog(t, f)
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	site := objName(t, f.st, org, "blog", "site")
	report := func(st ContainerState) {
		t.Helper()
		st.Name = site
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Containers: []ContainerState{st}}); err != nil {
			t.Fatal(err)
		}
	}
	other := "container sg-zzzzzz-crm-db: image example.net/crm:1 is on this node, but this organisation's registry login gives no access to it"
	for range 2 {
		report(ContainerState{State: StateRunning, Error: NotAppliedPrefix + other})
		d := latest(t, f, "blog")
		if d.State != DeployRunning {
			t.Fatalf("deployment %s, want it open", d.State)
		}
		if want := site + ": " + notAppliedYet + reasonOther; d.Error != want {
			t.Errorf("deployment's reason %q, want %q", d.Error, want)
		}
		if strings.Contains(d.Error, "crm") || strings.Contains(d.Error, "zzzzzz") {
			t.Errorf("the reason tells of another container: %q", d.Error)
		}
	}
	if _, ok := findEntry(f.auditActions(t), "deploy.done"); ok {
		t.Fatal("deploy.done recorded for what was not applied")
	}
	report(ContainerState{State: StateRunning})
	if d := latest(t, f, "blog"); d.State != DeployDone || d.Error != "" {
		t.Errorf("once applied: %+v", d)
	}
}

// A deployment whose container the node no longer has, though its apply
// failed nowhere (an image's labels once made the agent remove it), ends
// failed with SheerGlass's reason instead of staying open for ever.
func TestVanishedContainerFailsTheDeployment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	deployBlog(t, f)
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation - 1, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != DeployRunning {
		t.Fatalf("a report of an earlier generation ended it: %+v", d)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, ContainersUnknown: true}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != DeployRunning {
		t.Fatalf("a report that could not list ended it: %+v", d)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	site := objName(t, f.st, org, "blog", "site")
	if d := latest(t, f, "blog"); d.State != DeployFailed || d.Error != site+": "+containerGone {
		t.Errorf("deployment %+v, want it failed: %q", d, containerGone)
	}
}
