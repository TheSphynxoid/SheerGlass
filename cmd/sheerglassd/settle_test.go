package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeSettler records each pass's time; every pass fails.
type fakeSettler chan time.Time

func (f fakeSettler) SettleApps(_ context.Context, now time.Time) error {
	f <- now
	return errors.New("nothing settles today")
}

// The settle loop runs at start and every minute; a failing pass does not
// stop it, and it ends with ctx.
func TestRunSettleOnTheClock(t *testing.T) {
	start := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := make(fakeSettler, 8)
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
		runSettle(ctx, f, time.Minute, clk)
		close(done)
	}()
	if at := next("at start"); !at.Equal(start) {
		t.Errorf("start pass at %v", at)
	}
	clk.BlockUntil(1)
	clk.Advance(59 * time.Second)
	select {
	case at := <-f:
		t.Fatalf("a pass at %v before the minute", at)
	default:
	}
	clk.Advance(time.Second)
	if at := next("after a minute"); !at.Equal(start.Add(time.Minute)) {
		t.Errorf("second pass at %v", at)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the loop did not stop")
	}
}
