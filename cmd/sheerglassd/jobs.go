package main

import (
	"context"
	"log"
	"time"
)

// jobTicker is what the job scheduler calls.
type jobTicker interface {
	JobTick(ctx context.Context, now time.Time) error
}

// runJobScheduler fires the apps' scheduled jobs: it calls svc.JobTick with
// the time every every, until ctx ends. A failure (one app's, say) is
// logged and the next tick goes on as usual.
func runJobScheduler(ctx context.Context, svc jobTicker, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := svc.JobTick(ctx, now); err != nil && ctx.Err() == nil {
				log.Printf("sheerglassd: scheduled jobs: %v", err)
			}
		}
	}
}
