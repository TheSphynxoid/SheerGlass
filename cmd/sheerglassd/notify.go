package main

import (
	"context"
	"log"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// notifier is the part of api.Service the notification loop uses.
type notifier interface {
	NotifyWatch(ctx context.Context, now time.Time) error
	NotifyDeliver(ctx context.Context, now time.Time) error
}

// notifyEvery is how often the notification worker runs; watchEvery how
// often the watcher (api.Service.NotifyWatch) runs before it.
const (
	notifyEvery = 5 * time.Second
	watchEvery  = 30 * time.Second
)

// runNotify runs the notification loop until ctx ends: once at start, then
// every every. Each pass first runs the watcher when watch has passed since
// its last run (api.Service.NotifyWatch: nodes, missed backups, tokens, the
// certificate, releases), so what it raises is routed in the same pass,
// then the worker (api.Service.NotifyDeliver: route the outbox, send the
// due deliveries, sweep hourly). A failed pass is logged; the next pass
// goes on. It runs apart from every job, so a slow or failing delivery
// never holds one up.
func runNotify(ctx context.Context, svc notifier, every, watch time.Duration, clk clock.Clock) {
	var watched time.Time
	pass := func() {
		now := clk.Now()
		if watched.IsZero() || now.Sub(watched) >= watch || now.Before(watched) {
			watched = now
			if err := svc.NotifyWatch(ctx, now); err != nil && ctx.Err() == nil {
				log.Printf("sheerglassd: notify: %v", err)
			}
		}
		if err := svc.NotifyDeliver(ctx, now); err != nil && ctx.Err() == nil {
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
