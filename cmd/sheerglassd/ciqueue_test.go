package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeQueue records each pass's time on clk; every pass fails.
type fakeQueue struct {
	clk    clock.Clock
	passes chan time.Time
}

func (f fakeQueue) CIQueueTick(context.Context) error {
	f.passes <- f.clk.Now()
	return errors.New("nothing queued today")
}

// fakeSweep records each sweep's now; every sweep fails.
type fakeSweep chan time.Time

func (f fakeSweep) SweepJTI(_ context.Context, now time.Time) (int, error) {
	f <- now
	return 0, errors.New("nothing to sweep")
}

func nextAt(t *testing.T, ch <-chan time.Time, what string) time.Time {
	t.Helper()
	select {
	case at := <-ch:
		return at
	case <-time.After(testwait.Ceiling):
		t.Fatalf("no pass %s", what)
		return time.Time{}
	}
}

func noneYet(t *testing.T, ch <-chan time.Time, what string) {
	t.Helper()
	select {
	case at := <-ch:
		t.Fatalf("a pass at %v %s", at, what)
	default:
	}
}

// The CI queue's loop runs at start, every 2 s, and at once at a wake,
// which starts the interval again; a failing pass does not stop it, and it
// ends with ctx.
func TestRunCIQueue(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := fakeQueue{clk: clk, passes: make(chan time.Time, 8)}
	wake := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runCIQueue(ctx, f, wake, ciQueueEvery, clk)
		close(done)
	}()
	if at := nextAt(t, f.passes, "at start"); !at.Equal(start) {
		t.Errorf("start pass at %v", at)
	}
	clk.BlockUntil(1)
	clk.Advance(time.Second)
	noneYet(t, f.passes, "before the interval")
	clk.Advance(time.Second)
	if at := nextAt(t, f.passes, "after 2 s"); !at.Equal(start.Add(2 * time.Second)) {
		t.Errorf("interval pass at %v", at)
	}

	// A wake: a pass at once, and the interval counts from it.
	clk.BlockUntil(1)
	clk.Advance(time.Second)
	mark := clk.Mark()
	wake <- struct{}{}
	if at := nextAt(t, f.passes, "at a wake"); !at.Equal(start.Add(3 * time.Second)) {
		t.Errorf("woken pass at %v", at)
	}
	clk.BlockUntilNew(mark, 1)
	clk.Advance(time.Second)
	noneYet(t, f.passes, "a second after a wake")
	clk.Advance(time.Second)
	if at := nextAt(t, f.passes, "2 s after a wake"); !at.Equal(start.Add(5 * time.Second)) {
		t.Errorf("pass after the wake's interval at %v", at)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the loop did not stop")
	}
}

// The spent-token sweep runs at start and every hour, with the clock's
// time; a failing sweep does not stop it, and it ends with ctx.
func TestRunJTISweep(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := make(fakeSweep, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runJTISweep(ctx, f, jtiSweepEvery, clk)
		close(done)
	}()
	if at := nextAt(t, f, "at start"); !at.Equal(start) {
		t.Errorf("start sweep at %v", at)
	}
	clk.BlockUntil(1)
	clk.Advance(59 * time.Minute)
	noneYet(t, f, "before the hour")
	clk.Advance(time.Minute)
	if at := nextAt(t, f, "after an hour"); !at.Equal(start.Add(time.Hour)) {
		t.Errorf("second sweep at %v", at)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the loop did not stop")
	}
}
