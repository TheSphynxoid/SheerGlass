package main

import (
	"context"
	"log"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// settler is the part of api.Service the settle loop uses.
type settler interface {
	SettleApps(ctx context.Context, now time.Time) error
}

// settleEvery is how often the settle pass runs.
const settleEvery = time.Minute

// runSettle settles the apps left renaming or moving (api.Service.
// SettleApps) until ctx ends: once at start, then every every. The server
// also runs one pass at start before it listens (server.start); this loop
// finishes a rename or move whose own compose failed since. A failure is
// logged; the next pass goes on.
func runSettle(ctx context.Context, svc settler, every time.Duration, clk clock.Clock) {
	pass := func() {
		if err := svc.SettleApps(ctx, clk.Now()); err != nil && ctx.Err() == nil {
			log.Printf("sheerglassd: settle apps: %v", err)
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
