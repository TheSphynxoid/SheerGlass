package agent

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// An apply that held an app back (one it could not apply, or one that
// waits for its image) is not left so until something else sends an
// assignment: the agent applies the current assignment again on its own,
// when the runtime's work beside the apply ends (runtime.Waker: an image
// pulled or given up), and on a timer, heldRetryMin after the apply, then
// twice as long each time it holds one still, up to heldRetryMax. That
// covers what may come right by itself: a pin refused because what the
// node reaches could not be told then, an image whose back-off ended. An
// apply that holds none ends it. The long poll is cut short for it.

const (
	heldRetryMin = time.Minute
	heldRetryMax = 15 * time.Minute
)

func (a *Agent) heldClk() clock.Clock {
	if a.heldClock != nil {
		return a.heldClock
	}
	return clock.Real
}

// heldNext sets when the current assignment is applied again, after an
// apply of it that held an app back (held) or none.
func (a *Agent) heldNext(held bool) {
	if !held {
		a.heldAt, a.heldDelay = time.Time{}, 0
		return
	}
	a.heldDelay = min(max(a.heldDelay*2, heldRetryMin), heldRetryMax)
	a.heldAt = a.heldClk().Now().Add(a.heldDelay)
}

// watchRetry calls onFire, once, when the current assignment is to be
// applied again: the runtime's work ended, or heldAt came. stop ends the
// watch and reports whether it fired.
func (a *Agent) watchRetry(onFire func()) (stop func() bool) {
	var wake <-chan struct{}
	if w, ok := a.Runtime.(runtime.Waker); ok {
		wake = w.Wake()
	}
	var t clock.Timer
	var tc <-chan time.Time
	if !a.heldAt.IsZero() && a.current != nil {
		clk := a.heldClk()
		t = clk.NewTimer(max(a.heldAt.Sub(clk.Now()), 0))
		tc = t.C()
	}
	if wake == nil && tc == nil {
		return func() bool { return false }
	}
	done, exited := make(chan struct{}), make(chan struct{})
	var fired atomic.Bool
	go func() {
		defer close(exited)
		select {
		case <-wake:
		case <-tc:
		case <-done:
			return
		}
		fired.Store(true)
		onFire()
	}()
	return func() bool {
		close(done)
		<-exited
		if t != nil {
			t.Stop()
		}
		return fired.Load()
	}
}

// applyAgain applies the current assignment again, if there is one.
func (a *Agent) applyAgain(ctx context.Context) {
	if a.current == nil {
		return
	}
	a.apply(ctx, a.current)
}
