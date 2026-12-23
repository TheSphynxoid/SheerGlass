package api

import (
	"context"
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
