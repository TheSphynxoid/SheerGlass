package main

import (
	"context"
	"log"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// ciQueuer is the part of api.Service the CI queue loop uses.
type ciQueuer interface {
	CIQueueTick(ctx context.Context) error
}

// jtiSweeper is the part of the store the spent-token sweep uses.
type jtiSweeper interface {
	SweepJTI(ctx context.Context, now time.Time) (int, error)
}

// ciQueueEvery is how often the CI queue's pass runs with nothing waking
// it: a queued deploy waits at most this long after its app's deployment
// ends.
const ciQueueEvery = 2 * time.Second

// jtiSweepEvery is how often the spent CI token ids are swept.
const jtiSweepEvery = time.Hour

// runCIQueue runs the CI queue (api.Service.CIQueueTick) until ctx ends:
// once at start, then every every, and at once at each wake (a CI deploy
// accepted, Options.CIWake), which also starts the interval again. A
// failure is logged; the next pass goes on.
func runCIQueue(ctx context.Context, svc ciQueuer, wake <-chan struct{}, every time.Duration, clk clock.Clock) {
	pass := func() {
		if err := svc.CIQueueTick(ctx); err != nil && ctx.Err() == nil {
			log.Printf("sheerglassd: CI queue: %v", err)
		}
	}
	pass()
	tick := clk.NewTimer(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C():
		case <-wake:
		}
		pass()
		tick.Reset(every) // a wake's pass starts the interval again
	}
}

// runJTISweep forgets the spent CI token ids whose tokens have expired
// (store.SweepJTI) until ctx ends: once at start, then every every. A
// failure is logged; the next sweep goes on.
func runJTISweep(ctx context.Context, st jtiSweeper, every time.Duration, clk clock.Clock) {
	sweep := func() {
		if _, err := st.SweepJTI(ctx, clk.Now()); err != nil && ctx.Err() == nil {
			log.Printf("sheerglassd: sweep spent CI token ids: %v", err)
		}
	}
	sweep()
	tick := clk.NewTimer(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C():
			sweep()
			tick.Reset(every)
		}
	}
}
