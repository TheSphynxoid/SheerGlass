package main

import (
	"context"
	"log"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// renamer is the part of api.Service the rename loop uses.
type renamer interface {
	RenamePrefixes(ctx context.Context, now time.Time) error
}

// renameEvery is how often the prefix rename's pass runs with nothing
// waking it.
const renameEvery = time.Hour

// renameSettle is how long after a wake the pass runs: past api's
// renameSettle (Caddy reading its new config), with a margin.
const renameSettle = 15 * time.Second

// runRenames runs the box's one-time prefix rename (api.Service.
// RenamePrefixes) until ctx ends: once at start, then every every, and
// settle after a wake (an upgrade's completion record, a node that now
// renames, the ingress node's report of a Caddy step); wakes during that
// wait share its pass. A failure is logged; the next pass goes on.
func runRenames(ctx context.Context, svc renamer, wake <-chan struct{}, every, settle time.Duration, clk clock.Clock) {
	pass := func() {
		if err := svc.RenamePrefixes(ctx, clk.Now()); err != nil && ctx.Err() == nil {
			log.Printf("sheerglassd: prefix rename: %v", err)
		}
	}
	pass()
	tick := clk.NewTimer(every)
	defer tick.Stop()
	var soon <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C():
			pass()
			tick.Reset(every)
		case <-wake:
			if soon == nil {
				soon = clk.After(settle)
			}
		case <-soon:
			soon = nil
			pass()
		}
	}
}
