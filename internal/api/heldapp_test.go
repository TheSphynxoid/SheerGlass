package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A node that held an app back reports its container, running as before,
// with why: the deployment fails with SheerGlass's reason, never done, and
// nothing of the node's own text is kept.
func TestHeldAppFailsItsDeployment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	depID, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	site := objName(t, f.st, org, "blog", "site")
	for _, c := range []struct{ held, want string }{
		{"container " + site + ": network sg-x: pinned range 10.99.0.0/28 overlaps what the node uses: the host of backup target offsite, 10.99.0.4",
			"pins an address range that the node already uses or reaches"},
		{"container " + site + ": pull image nginx:1.27: the pull made no progress for 5m0s",
			"gave up pulling the image nginx:1.28"},
	} {
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
			Containers: []ContainerState{{Name: site, State: "running", Health: "healthy", Error: c.held}}}); err != nil {
			t.Fatal(err)
		}
		d := latest(t, f, "blog")
		if d.ID != depID || d.State != DeployFailed || !strings.Contains(d.Error, c.want) {
			t.Errorf("deployment = %+v, want failed: %s", d, c.want)
		}
		if strings.Contains(d.Error, "10.99") || strings.Contains(d.Error, "5m0s") {
			t.Errorf("the node's text is kept: %q", d.Error)
		}
		// Again, for the second case.
		if depID, err = f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "nginx:1.27", "nginx:1.28", 1), nil); err != nil {
			t.Fatal(err)
		}
		if a, err = f.node.Assignment(ctx, f.nodeID, 0); err != nil {
			t.Fatal(err)
		}
	}
}

// A stop-first update the node settles after its agent restarted: while
// its new container is not confirmed, the deploy stays open; when the node
// undoes it, the deployment fails with why, never done.
func TestUndoneUpdateFailsItsDeployment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	depID, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	site := objName(t, f.st, org, "blog", "site")
	report := func(why string) Deployment {
		t.Helper()
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
			Containers: []ContainerState{{Name: site, State: "running", Error: why}}}); err != nil {
			t.Fatal(err)
		}
		return latest(t, f, "blog")
	}
	if d := report(NotAppliedPrefix + "container " + site + ": the new container of its update is not confirmed ready yet"); d.ID != depID || d.State != DeployRunning {
		t.Errorf("deployment = %+v, want still running", d)
	}
	d := report("container " + site + ": the new container did not get ready after its update; the old container was started again")
	if d.ID != depID || d.State != DeployFailed || !strings.Contains(d.Error, "started the old one again") {
		t.Errorf("deployment = %+v, want failed: the old one started again", d)
	}
}
