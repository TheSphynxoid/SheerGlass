package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

type fakeTicker chan time.Time

func (f fakeTicker) JobTick(_ context.Context, now time.Time) error {
	f <- now
	return errors.New("one app failed")
}

func TestJobSchedulerTicksUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := make(fakeTicker, 8)
	done := make(chan struct{})
	go func() {
		runJobScheduler(ctx, f, 10*time.Millisecond)
		close(done)
	}()
	var last time.Time
	for i := 0; i < 3; i++ { // an error does not stop the loop
		select {
		case now := <-f:
			if now.IsZero() || now.Before(last) {
				t.Fatalf("tick at %v after %v", now, last)
			}
			last = now
		case <-time.After(testwait.Ceiling):
			t.Fatal("the scheduler did not tick")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the scheduler did not stop")
	}
}

type fakeSweeper chan struct{}

func (f fakeSweeper) SweepOAuth(context.Context) error {
	f <- struct{}{}
	return errors.New("the store is busy")
}

// The sweep runs once at start, not only after the first hour.
func TestOAuthSweepRunsAtStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := make(fakeSweeper, 8)
	go runOAuthSweep(ctx, f, time.Hour)
	select {
	case <-f:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the sweep did not run at start")
	}
}

func TestOAuthSweepRunsUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := make(fakeSweeper, 8)
	done := make(chan struct{})
	go func() {
		runOAuthSweep(ctx, f, 10*time.Millisecond)
		close(done)
	}()
	for i := 0; i < 3; i++ { // an error does not stop the loop
		select {
		case <-f:
		case <-time.After(testwait.Ceiling):
			t.Fatal("the sweep did not run")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the sweep did not stop")
	}
}
