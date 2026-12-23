package agent

import (
	"context"
	"maps"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// An apply that held an app back (one it could not apply, or one that
// waits for its image) is not left so until something else sends an
// assignment: the agent applies the current assignment again on its own,
// when the runtime's work beside the apply ends (runtime.Waker: an image
// pulled or given up, or an image's back-off, or a failed job's wait, that
// ended: the driver wakes it then, by its clock), and on a timer,
// heldRetryMin after the apply that held it. The timer's wait doubles, up
// to heldRetryMax, only when its own retry ran and held the same apps for
// the same reasons; another apply (a reconcile tick, a wake) leaves it as
// it is, and a change of reasons starts it again from heldRetryMin. That
// covers what may come right by itself: a pin refused because what the
// node reaches could not be told then. An apply that holds none ends it,
// and a new assignment starts it again. The long poll is cut short for it.
//
// The timer is due once: its retry clears it before it applies, and only
// an apply that held an app arms it again (heldNext), so an apply that
// returns early (an assignment the node can't open) leaves none, and the
// agent polls as usual. A held container's reason is said (logged, and an
// apply_failed event) once, when it changes (heldSaid), not at each retry.

const (
	heldRetryMin = time.Minute
	heldRetryMax = 6 * time.Hour
)

func (a *Agent) heldClk() clock.Clock {
	if a.heldClock != nil {
		return a.heldClock
	}
	return clock.Real
}

// heldNext sets when the current assignment is applied again, after an
// apply of it that held the containers held back (by name, with why), or
// none; a.timerRetry says the apply was the timer's retry.
func (a *Agent) heldNext(held map[string]string) {
	if len(held) == 0 {
		a.heldAt, a.heldDelay, a.heldLast = time.Time{}, 0, nil
		return
	}
	now := a.heldClk().Now()
	same := maps.Equal(held, a.heldLast)
	a.heldLast = maps.Clone(held)
	switch {
	case !same || a.heldDelay == 0:
		a.heldDelay = heldRetryMin
		a.heldAt = now.Add(a.heldDelay)
	case a.timerRetry:
		a.heldDelay = min(a.heldDelay*2, heldRetryMax)
		a.heldAt = now.Add(a.heldDelay)
	case !a.heldAt.After(now):
		a.heldAt = now.Add(a.heldDelay)
	}
}

// watchRetry calls onFire, once, when the current assignment is to be
// applied again: the runtime's work ended, or heldAt came. stop ends the
// watch and reports whether it fired, and whether by the timer.
func (a *Agent) watchRetry(onFire func()) (stop func() (fired, byTimer bool)) {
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
		return func() (bool, bool) { return false, false }
	}
	done, exited := make(chan struct{}), make(chan struct{})
	var fired, timer atomic.Bool
	go func() {
		defer close(exited)
		select {
		case <-wake:
		case <-tc:
			timer.Store(true)
		case <-done:
			return
		}
		fired.Store(true)
		onFire()
	}()
	return func() (bool, bool) {
		close(done)
		<-exited
		if t != nil {
			t.Stop()
		}
		return fired.Load(), timer.Load()
	}
}

// applyAgain applies the current assignment again, if there is one. The
// timer's retry (byTimer) is used up: the apply arms the next, if it holds
// one.
func (a *Agent) applyAgain(ctx context.Context, byTimer bool) {
	if byTimer {
		a.heldAt = time.Time{}
	}
	if a.current == nil {
		return
	}
	a.timerRetry = byTimer
	defer func() { a.timerRetry = false }()
	a.apply(ctx, a.current)
}

// sayHeld reports whether a held container's reason is new: not the one
// said for it last.
func (a *Agent) sayHeld(name, why string) bool {
	if a.heldSaid[name] == why {
		return false
	}
	if a.heldSaid == nil {
		a.heldSaid = map[string]string{}
	}
	a.heldSaid[name] = why
	return true
}
