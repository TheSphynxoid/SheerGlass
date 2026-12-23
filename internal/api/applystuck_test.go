package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
)

// A node that polls while it applies is not down, but one at work for
// applyStuckAfter is not fine either: node.apply_stuck reaches every
// organisation granted the node, once while it holds, the operator's
// overview says so, and node.recovered closes it once the node is done.
func TestNodeAtWorkTooLongIsTold(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	for _, o := range []string{r.o1, r.o2} {
		if err := r.st.GrantNode(ctx, r.nodeID, o, "test", r.t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.node.PollApplying(ctx, r.nodeID, "v0.20.0"); err != nil {
		t.Fatal(err)
	}
	at := func(d time.Duration) time.Time {
		now := r.t0.Add(d)
		if err := r.st.TouchNode(ctx, r.nodeID, now); err != nil {
			t.Fatal(err)
		}
		watchAt(t, r.svc, now)
		return now
	}
	at(0)
	at(applyStuckAfter - time.Second)
	for _, o := range []string{r.o1, r.o2, org} {
		if es := outbox(t, r.fixture, o, false); len(es) != 0 {
			t.Fatalf("raised before applyStuckAfter in %s: %+v", o, es)
		}
	}
	stuck := at(applyStuckAfter)
	for _, o := range []string{r.o1, r.o2, org} {
		es := pendingOf(t, r.fixture, o, false, notify.NodeApplyStuck)
		if len(es) != 1 || es[0].Severity != string(notify.Warning) || es[0].Title != "node box has been applying its assignment for too long" ||
			es[0].NodeID != r.nodeID || es[0].Body != applyStuckBody {
			t.Fatalf("node.apply_stuck in %s: %+v", o, es)
		}
		if es := pendingOf(t, r.fixture, o, false, notify.NodeDown); len(es) != 0 {
			t.Errorf("a node that polls is down in %s: %+v", o, es)
		}
	}
	routeAt(t, r.svc, stuck)
	r.svc.clock = func() time.Time { return stuck }
	ov, err := r.svc.PlatformOverview(ctx, operatorOf(org))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range ov.Attention {
		found = found || (a.Kind == AttentionNode && a.Message == "node box has been applying its assignment for too long")
	}
	if !found {
		t.Errorf("the overview says nothing of it: %+v", ov.Attention)
	}
	at(applyStuckAfter + time.Hour)
	for _, o := range []string{r.o1, r.o2} {
		if es := outbox(t, r.fixture, o, false); len(es) != 0 {
			t.Fatalf("raised again while it holds in %s: %+v", o, es)
		}
	}
	// Done: its next poll says nothing of an apply.
	if _, err := r.node.Poll(ctx, r.nodeID, 1<<40, "v0.20.0"); err != nil {
		t.Fatal(err)
	}
	at(applyStuckAfter + 2*time.Hour)
	at(applyStuckAfter + 2*time.Hour + time.Minute)
	for _, o := range []string{r.o1, r.o2} {
		es := pendingOf(t, r.fixture, o, false, notify.NodeRecovered)
		if len(es) != 1 {
			t.Fatalf("node.recovered in %s: %+v", o, es)
		}
	}
}

// A node whose applies each end, but that applies again soon after, is at
// work all the same: its short breaks do not start the count again, and a
// break of applyStuckBreak does.
func TestNodeAtWorkWithShortBreaksIsTold(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	now := r.t0
	pass := func(applying bool) {
		t.Helper()
		var err error
		if applying {
			err = r.node.PollApplying(ctx, r.nodeID, "v0.20.0")
		} else {
			_, err = r.node.Poll(ctx, r.nodeID, 1<<40, "v0.20.0")
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := r.st.TouchNode(ctx, r.nodeID, now); err != nil {
			t.Fatal(err)
		}
		watchAt(t, r.svc, now)
		now = now.Add(5 * time.Minute)
	}
	// Passes 5 minutes apart: a break of applyStuckBreak is three of them.
	run := func(applying bool, d time.Duration) {
		t.Helper()
		for range int(d / (5 * time.Minute)) {
			pass(applying)
		}
	}
	raised := func() int { return len(pendingOf(t, r.fixture, org, false, notify.NodeApplyStuck)) }
	// 50 minutes at work, a break of applyStuckBreak, 50 more: never stuck.
	run(true, 50*time.Minute)
	run(false, applyStuckBreak+5*time.Minute)
	run(true, 50*time.Minute)
	if n := raised(); n != 0 {
		t.Fatalf("raised across a long break: %d", n)
	}
	run(false, applyStuckBreak+5*time.Minute)
	// Applies of 50 minutes with breaks of 5: stuck once 90 minutes of work
	// are counted.
	run(true, 50*time.Minute)
	run(false, 5*time.Minute)
	run(true, 35*time.Minute)
	if n := raised(); n != 0 {
		t.Fatalf("raised before 90 minutes of work: %d", n)
	}
	run(true, 20*time.Minute)
	if n := raised(); n == 0 {
		t.Fatalf("node.apply_stuck after 90 minutes of work with short breaks: %d", n)
	}
}

// A pull the node gave up tells the operators, naming the app and its
// organisation, once a day per node and app while it goes on, however far
// apart the deploys that try it again are; no organisation hears of
// another's app.
func TestGivenUpPullTellsTheOperators(t *testing.T) {
	f := newSvcFixture(t, true)
	givenUp := f.with(func(c *ContainerState) {
		c.Error = "container " + c.Name + ": pull image registry.example.net/galerie-api:9: the pull made no progress for 5m0s"
	})
	for i, d := range []time.Duration{0, 40 * time.Minute, 3 * time.Hour, 25 * time.Hour} {
		now := f.t0.Add(d)
		f.report(t, givenUp, now)
		watchAt(t, f.svc, now)
		es := pendingOf(t, f.fixture, org, true, notify.NodePullGivenUp)
		want := map[int]int{0: 1, 1: 0, 2: 0, 3: 1}[i]
		if len(es) != want {
			t.Fatalf("after %s: %d pending, want %d", d, len(es), want)
		}
		if want == 1 && (!strings.Contains(es[0].Title, "gave up pulling an image of app galerie of organisation") || es[0].Body != pullGivenUpBody) {
			t.Errorf("%+v", es[0])
		}
		if es := pendingOf(t, f.fixture, org, false, notify.NodePullGivenUp); len(es) != 0 {
			t.Errorf("the organisation's own channel: %+v", es)
		}
		routeAt(t, f.svc, now)
	}
}

// An app whose image the node is pulling beside its apply waits: its
// deploy stays open and says so, its containers that are not there yet
// raise nothing however long the pull takes, and a pull given up fails
// the deploy with the reason.
func TestDeployWaitsForItsImage(t *testing.T) {
	f := newSvcFixture(t, false)
	// The deployment began at the test's start, by the watch's clock.
	sc, ctx := allApps(f.st, org), context.Background()
	deps, err := sc.Deployments(ctx, "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatal(deps, err)
	}
	deps[0].StartedAt = f.t0
	if err := sc.PutDeployment(ctx, deps[0]); err != nil {
		t.Fatal(err)
	}
	waiting := f.with(func(c *ContainerState) {
		c.State, c.Health = "", ""
		c.Error = "not applied: container " + c.Name + ": the image registry.example.net/galerie-api:9 is being pulled"
	})
	for d := time.Duration(0); d <= 55*time.Minute; d += 5 * time.Minute {
		now := f.t0.Add(d)
		f.report(t, waiting, now)
		for _, k := range []notify.Kind{notify.ServiceDown, notify.DeployFailed, notify.NodeApplyStuck, notify.NodePullGivenUp} {
			if es := f.tick(t, now, k); len(es) != 0 {
				t.Fatalf("after %s: %s raised for a pull under way: %+v", d, k, es)
			}
		}
		dep := latest(t, f.fixture, "galerie")
		if dep.State != DeployRunning || !strings.Contains(dep.Error, "The node is pulling") {
			t.Fatalf("after %s: deployment %s: %q, want running, pulling", d, dep.State, dep.Error)
		}
	}
	now := f.t0.Add(time.Hour)
	f.report(t, f.with(func(c *ContainerState) {
		c.State, c.Health = "", ""
		c.Error = "container " + c.Name + ": pull image registry.example.net/galerie-api:9: the pull took too long in 1h0m0s"
	}), now)
	if dep := latest(t, f.fixture, "galerie"); dep.State != DeployFailed || !strings.Contains(dep.Error, "gave up pulling") {
		t.Errorf("given up: deployment %s: %q", dep.State, dep.Error)
	}
}

// The quiet of an app that waits for its image is bounded: past
// imageWaitMax since its deployment began, a container that is down is
// told of, whatever the node says.
func TestWaitForAnImageIsBounded(t *testing.T) {
	f := newSvcFixture(t, false)
	sc, ctx := allApps(f.st, org), context.Background()
	deps, err := sc.Deployments(ctx, "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatal(deps, err)
	}
	deps[0].StartedAt = f.t0
	if err := sc.PutDeployment(ctx, deps[0]); err != nil {
		t.Fatal(err)
	}
	waiting := f.with(func(c *ContainerState) {
		c.State, c.Health = "", ""
		c.Error = "not applied: container " + c.Name + ": the image registry.example.net/galerie-api:9 is being pulled"
	})
	var raised time.Duration
	for d := 100 * time.Minute; d <= imageWaitMax+10*time.Minute; d += 2 * time.Minute {
		f.report(t, waiting, f.t0.Add(d))
		if es := f.tick(t, f.t0.Add(d), notify.ServiceDown); len(es) != 0 && raised == 0 {
			raised = d
		}
	}
	if raised < imageWaitMax || raised > imageWaitMax+5*time.Minute {
		t.Errorf("service.down at %s, want soon after %s", raised, imageWaitMax)
	}
}
