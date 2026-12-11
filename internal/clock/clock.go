// Package clock is a seam over package time. Code that waits on a deadline
// takes a Clock; production passes Real, and tests pass a Fake they advance
// by hand, so no test depends on real time passing within a window.
package clock

import (
	"context"
	"time"
)

// Clock tells the time and waits on it.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
	After(d time.Duration) <-chan time.Time
	// Sleep waits for d, or returns ctx.Err() if ctx is cancelled first.
	// A ctx already cancelled returns ctx.Err() at once; d <= 0 returns
	// nil at once. If d elapses and ctx is cancelled before Sleep looks,
	// which one wins is random.
	Sleep(ctx context.Context, d time.Duration) error
}

// Timer is a time.Timer behind an interface, with its Go 1.23+ semantics:
// no stale value is received from C after Stop or Reset returns, and both
// report true if the timer was waiting or had fired with a value not yet
// received.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

// Real is the clock of package time.
var Real Clock = realClock{}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) NewTimer(d time.Duration) Timer         { return realTimer{time.NewTimer(d)} }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Stop() bool                 { return r.t.Stop() }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
