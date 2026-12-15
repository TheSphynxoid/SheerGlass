package main

import (
	"context"
	"log"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// proposalRunner is the part of api.Service the proposal worker uses.
type proposalRunner interface {
	RunProposals(ctx context.Context, now time.Time) error
}

// proposalsEvery is how often the proposal worker runs a pass: it is how
// often a running deploy or restart is checked for done.
const proposalsEvery = 2 * time.Second

// runProposals runs the proposal worker (api.Service.RunProposals) until
// ctx ends: once at start, then every every. Its first pass ends the
// actions a server restart cut short (never running one again). A failure
// is logged; the next pass goes on.
func runProposals(ctx context.Context, svc proposalRunner, every time.Duration, clk clock.Clock) {
	pass := func() {
		if err := svc.RunProposals(ctx, clk.Now()); err != nil && ctx.Err() == nil {
			log.Printf("sheerglassd: proposals: %v", err)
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
			pass()
			tick.Reset(every)
		}
	}
}
