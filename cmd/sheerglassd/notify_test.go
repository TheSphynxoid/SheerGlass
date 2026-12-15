package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeNotifier records each pass's time, and each watch's; every call
// fails.
type fakeNotifier struct {
	passes, watches chan time.Time
}

func newFakeNotifier() fakeNotifier {
	return fakeNotifier{passes: make(chan time.Time, 32), watches: make(chan time.Time, 32)}
}

func (f fakeNotifier) NotifyDeliver(_ context.Context, now time.Time) error {
	f.passes <- now
	return errors.New("no mail today")
}

func (f fakeNotifier) NotifyWatch(_ context.Context, now time.Time) error {
	f.watches <- now
	return errors.New("no eyes today")
}

// next is the next time on ch, failing the test if none comes.
func next(t *testing.T, ch chan time.Time, what string) time.Time {
	t.Helper()
	select {
	case at := <-ch:
		return at
	case <-time.After(testwait.Ceiling):
		t.Fatalf("no call %s", what)
		return time.Time{}
	}
}

// none fails the test if ch holds a call.
func none(t *testing.T, ch chan time.Time, what string) {
	t.Helper()
	select {
	case at := <-ch:
		t.Fatalf("%s: a call at %v", what, at)
	default:
	}
}

// The notification loop runs once at start, then once per 5 s on the
// clock: advancing the clock 5 s after the start pass calls NotifyDeliver
// once more, a failing pass does not stop it, and it ends with ctx.
func TestRunNotifyTicks(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := newFakeNotifier()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runNotify(ctx, f, notifyEvery, watchEvery, clk)
		close(done)
	}()
	if at := next(t, f.passes, "at start"); !at.Equal(start) {
		t.Errorf("start pass at %v", at)
	}
	clk.BlockUntil(1)
	clk.Advance(4 * time.Second)
	none(t, f.passes, "before 5 s")
	clk.Advance(time.Second)
	if at := next(t, f.passes, "after 5 s"); !at.Equal(start.Add(5 * time.Second)) {
		t.Errorf("second pass at %v", at)
	}
	none(t, f.passes, "a second call for one tick")
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the loop did not stop")
	}
	none(t, f.passes, "after the loop stopped")
}

// The watcher runs at start, before the start pass, then on the first
// pass 30 s or more after its last run: not on the passes between, and a
// failing watch does not stop the loop.
func TestRunNotifyWatchesEvery30s(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := newFakeNotifier()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runNotify(ctx, f, notifyEvery, watchEvery, clk)
	if at := next(t, f.watches, "at start"); !at.Equal(start) {
		t.Errorf("start watch at %v", at)
	}
	next(t, f.passes, "at start")
	for i := 1; i < 6; i++ {
		clk.BlockUntil(1)
		clk.Advance(notifyEvery)
		next(t, f.passes, "a tick")
		none(t, f.watches, "before 30 s")
	}
	clk.BlockUntil(1)
	clk.Advance(notifyEvery)
	if at := next(t, f.watches, "after 30 s"); !at.Equal(start.Add(watchEvery)) {
		t.Errorf("second watch at %v", at)
	}
	next(t, f.passes, "after 30 s")
}
