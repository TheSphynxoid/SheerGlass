package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeRenamer records each pass's time; every pass fails.
type fakeRenamer chan time.Time

func (f fakeRenamer) RenamePrefixes(_ context.Context, now time.Time) error {
	f <- now
	return errors.New("no rename today")
}

func (f fakeRenamer) next(t *testing.T, what string) time.Time {
	t.Helper()
	select {
	case at := <-f:
		return at
	case <-time.After(testwait.Ceiling):
		t.Fatalf("no pass %s", what)
		return time.Time{}
	}
}

func (f fakeRenamer) none(t *testing.T, what string) {
	t.Helper()
	select {
	case at := <-f:
		t.Fatalf("a pass at %v %s", at, what)
	default:
	}
}

// The rename loop runs at start, every every, and settle after a wake; a
// failing pass does not stop
// it, and it ends with ctx.
func TestRunRenames(t *testing.T) {
	start := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := make(fakeRenamer, 8)
	wake := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runRenames(ctx, f, wake, time.Hour, 15*time.Second, clk)
		close(done)
	}()
	if at := f.next(t, "at start"); !at.Equal(start) {
		t.Errorf("start pass at %v", at)
	}

	// A wake: the pass runs settle later, not before.
	clk.BlockUntil(1)
	mark := clk.Mark()
	wake <- struct{}{}
	clk.BlockUntilNew(mark, 1)
	clk.Advance(10 * time.Second)
	f.none(t, "before settle")
	clk.Advance(5 * time.Second)
	if at := f.next(t, "after a wake"); !at.Equal(start.Add(15 * time.Second)) {
		t.Errorf("woken pass at %v", at)
	}
	// The hour.
	clk.Advance(time.Hour)
	f.next(t, "after an hour")

	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the loop did not stop")
	}
}
