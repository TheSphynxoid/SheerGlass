package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeNotifier records each pass's time; every pass fails.
type fakeNotifier chan time.Time

func (f fakeNotifier) NotifyDeliver(_ context.Context, now time.Time) error {
	f <- now
	return errors.New("no mail today")
}

// The notification loop runs once at start, then once per 5 s on the
// clock: advancing the clock 5 s after the start pass calls NotifyDeliver
// once more, a failing pass does not stop it, and it ends with ctx.
func TestRunNotifyTicks(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := make(fakeNotifier, 8)
	next := func(what string) time.Time {
		t.Helper()
		select {
		case at := <-f:
			return at
		case <-time.After(testwait.Ceiling):
			t.Fatalf("no pass %s", what)
			return time.Time{}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runNotify(ctx, f, notifyEvery, clk)
		close(done)
	}()
	if at := next("at start"); !at.Equal(start) {
		t.Errorf("start pass at %v", at)
	}
	clk.BlockUntil(1)
	clk.Advance(4 * time.Second)
	select {
	case at := <-f:
		t.Fatalf("a pass at %v before 5 s", at)
	default:
	}
	clk.Advance(time.Second)
	if at := next("after 5 s"); !at.Equal(start.Add(5 * time.Second)) {
		t.Errorf("second pass at %v", at)
	}
	select {
	case at := <-f:
		t.Fatalf("a second call at %v for one tick", at)
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the loop did not stop")
	}
	select {
	case at := <-f:
		t.Errorf("a pass at %v after the loop stopped", at)
	default:
	}
}
