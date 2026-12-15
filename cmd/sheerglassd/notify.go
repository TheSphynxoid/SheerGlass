package main

import (
	"context"
	"log"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// notifier is the part of api.Service the notification loop uses.
type notifier interface {
	NotifyDeliver(ctx context.Context, now time.Time) error
}

// notifyEvery is how often the notification worker runs.
const notifyEvery = 5 * time.Second

// runNotify runs the notification worker (api.Service.NotifyDeliver:
// route the outbox, send the due deliveries, sweep hourly) until ctx
// ends: once at start, then every every. A failed pass is logged; the
// next pass goes on. It runs apart from every job, so a slow or failing
// delivery never holds one up.
func runNotify(ctx context.Context, svc notifier, every time.Duration, clk clock.Clock) {
	pass := func() {
		if err := svc.NotifyDeliver(ctx, clk.Now()); err != nil && ctx.Err() == nil {
			log.Printf("sheerglassd: notify: %v", err)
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
