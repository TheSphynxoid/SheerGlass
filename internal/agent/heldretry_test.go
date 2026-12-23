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
// to heldRetryMax; an apply that holds none ends it. A wait for an image
// is no failure: it raises no apply_failed event.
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
	for range 6 {
		a.apply(ctx, as)
		waits = append(waits, a.heldAt.Sub(clk.Now()))
		fired := watch()
		testwait.For(t, "the retry's timer", func() bool { return clk.Waiting() > 0 })
		clk.Advance(a.heldAt.Sub(clk.Now()))
		fired()
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits %v, want %v", waits, want)
		}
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
