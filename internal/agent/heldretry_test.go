package agent

import (
	"context"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A held app is applied again on its own: once the runtime's work beside
// the apply ends, and on a timer that doubles while the app stays held, up
// to heldRetryMax; an apply that holds none ends it. Its reason is said
// once, not at each retry. A wait for an image is no failure: it raises
// no apply_failed event.
func TestHeldAppIsAppliedAgainOnItsOwn(t *testing.T) {
	fs := newFakeServer(t)
	as := asg(1, "sg-a-web", "sg-b-crm")
	rt := &fakeRuntime{held: map[string]string{"sg-a-web": "container sg-a-web: network sg-a-default: pinned range 10.9.0.0/24: the addresses the node reaches can't be told"},
		wake: make(chan struct{}, 1)}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	a.heldClock = clk
	ctx := context.Background()
	a.current, a.applied = as, as.Generation
	// watch watches for the retry; fired waits until it fires.
	watch := func() (fired func()) {
		got := make(chan struct{})
		stop := a.watchRetry(func() { close(got) })
		return func() {
			t.Helper()
			testwait.For(t, "applied again", func() bool {
				select {
				case <-got:
					return true
				default:
					return false
				}
			})
			stop()
		}
	}
	var waits []time.Duration
	a.apply(ctx, as)
	for i := range 11 {
		waits = append(waits, a.heldAt.Sub(clk.Now()))
		if i == 3 {
			// Applies that are no retry of the hold (a reconcile tick, a
			// wake) neither double the wait nor put it off.
			due := a.heldAt
			for range 5 {
				clk.Advance(time.Second)
				a.applyAgain(ctx, false)
			}
			if a.heldAt != due || a.heldDelay != 8*time.Minute {
				t.Fatalf("other applies moved the retry to %v (wait %s), want %v", a.heldAt, a.heldDelay, due)
			}
		}
		fired := watch()
		testwait.For(t, "the retry's timer", func() bool { return clk.Waiting() > 0 })
		clk.Advance(a.heldAt.Sub(clk.Now()))
		fired()
		a.applyAgain(ctx, true)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute,
		32 * time.Minute, 64 * time.Minute, 128 * time.Minute, 256 * time.Minute, 6 * time.Hour, 6 * time.Hour}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits %v, want %v", waits, want)
		}
	}
	fs.mu.Lock()
	said := 0
	for _, r := range fs.reports {
		for _, e := range r.Events {
			if e.Kind == EventApplyFailed {
				said++
			}
		}
	}
	fs.mu.Unlock()
	if said != 1 {
		t.Errorf("the held reason was said %d times in %d applies, want once", said, len(want)+5)
	}
	// Held for another reason: from the shortest wait again.
	rt.mu.Lock()
	rt.held = map[string]string{"sg-a-web": "container sg-a-web: pull image shop:2: unauthorized"}
	rt.mu.Unlock()
	a.applyAgain(ctx, true)
	if a.heldDelay != heldRetryMin {
		t.Errorf("a new reason waits %s, want %s", a.heldDelay, heldRetryMin)
	}
	// The runtime's work ended: at once.
	a.apply(ctx, as)
	fired := watch()
	rt.wake <- struct{}{}
	fired()
	// A wait for an image: applied again, and no failure said.
	rt.mu.Lock()
	rt.held = map[string]string{"sg-a-web": "not applied: container sg-a-web: the image shop:2 is being pulled"}
	rt.mu.Unlock()
	fs.mu.Lock()
	n := len(fs.reports)
	fs.mu.Unlock()
	a.apply(ctx, as)
	fs.mu.Lock()
	for _, r := range fs.reports[n:] {
		for _, e := range r.Events {
			if e.Kind == EventApplyFailed {
				t.Errorf("a wait for an image said as a failure: %+v", e)
			}
		}
	}
	fs.mu.Unlock()
	if a.heldAt.IsZero() {
		t.Errorf("a waiting app has no retry")
	}
	// Nothing held: no retry due.
	rt.mu.Lock()
	rt.held = nil
	rt.mu.Unlock()
	a.apply(ctx, as)
	if !a.heldAt.IsZero() || a.heldDelay != 0 {
		t.Errorf("an apply that held none left a retry at %v", a.heldAt)
	}
}

// An assignment the node can't open, applied when a retry was due, leaves
// no retry due: the agent polls as usual, never in a loop, and applies the
// next assignment it gets.
func TestUnopenableAssignmentLeavesNoRetryDue(t *testing.T) {
	dir := t.TempDir()
	nodeKey(t, dir)
	fs := newFakeServer(t)
	held := asg(1, "sg-a-web")
	rt := &fakeRuntime{held: map[string]string{"sg-a-web": "container sg-a-web: network sg-a-default: pinned range 10.9.0.0/24: the addresses the node reaches can't be told"}}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	a.heldClock = clk
	ctx := context.Background()
	a.current, a.applied = held, held.Generation
	a.apply(ctx, held)
	if a.heldAt.IsZero() {
		t.Fatal("no retry after a held app")
	}
	// The node holds an assignment it can't open now (its key changed).
	a.current = sealedAsg(t, 2, newKeyPair(t), "sg-a-web")
	clk.Advance(a.heldAt.Sub(clk.Now()))
	a.applyAgain(ctx, true)
	if !a.heldAt.IsZero() && !a.heldAt.After(clk.Now()) {
		t.Fatalf("a retry is due at %v, now %v: the agent would apply again at once, for ever", a.heldAt, clk.Now())
	}
	fs.mu.Lock()
	reports := len(fs.reports)
	fs.mu.Unlock()
	// The next assignment, sealed to the node's key, is polled for and
	// applied; no retry of the old one comes in between.
	fs.mu.Lock()
	fs.queue = append(fs.queue, asg(3, "sg-a-new"))
	fs.mu.Unlock()
	runFor(t, a, func() bool { return count(rt.appliedGens(), 3) >= 1 })
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if n := len(fs.reports) - reports; n > 3 {
		t.Errorf("%d reports for one new assignment", n)
	}
	if count(rt.appliedGens(), 2) != 0 {
		t.Errorf("the unopenable assignment was applied")
	}
}
