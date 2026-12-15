package backup

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// holdCounter is a Scheduler's Hold that counts the holds taken and held.
type holdCounter struct {
	held, taken atomic.Int64
}

func (c *holdCounter) hold() (release func()) {
	c.taken.Add(1)
	c.held.Add(1)
	return func() { c.held.Add(-1) }
}

// heldRunner is a restic that records, for each call, whether the work
// lock was held, and blocks a "backup" until unblock is closed (when set).
type heldRunner struct {
	*fakeRunner
	c       *holdCounter
	entered chan struct{} // closed when the first backup starts
	unblock chan struct{}
	once    sync.Once
	panicOn string // a subcommand that panics

	mu     sync.Mutex
	unheld []string // subcommands run without the hold
}

func (h *heldRunner) unheldSubs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.unheld...)
}

func (h *heldRunner) Run(ctx context.Context, c Cmd) error {
	sub := c.Args[0]
	if sub != "version" && h.c.held.Load() < 1 {
		h.mu.Lock()
		h.unheld = append(h.unheld, sub)
		h.mu.Unlock()
	}
	if sub == h.panicOn {
		panic("restic " + sub)
	}
	if sub == "backup" && h.unblock != nil {
		h.once.Do(func() { close(h.entered) })
		<-h.unblock
	}
	return h.fakeRunner.Run(ctx, c)
}

func newHeldHarness(t *testing.T) (*harness, *heldRunner, *holdCounter) {
	t.Helper()
	h := newHarness(t)
	c := &holdCounter{}
	r := &heldRunner{fakeRunner: h.r, c: c}
	h.s.Restic.Runner = r
	h.s.Hold = c.hold
	return h, r, c
}

// A backup whose restic step blocks keeps the hold until it ends, and
// lets go of it before its results are reported.
func TestSchedulerHolds(t *testing.T) {
	h, r, c := newHeldHarness(t)
	r.entered, r.unblock = make(chan struct{}), make(chan struct{})
	var heldAtReport atomic.Int64
	heldAtReport.Store(-1)
	inner := h.s.report
	h.s.report = func(ctx context.Context, res Result) error {
		heldAtReport.Store(c.held.Load())
		return inner(ctx, res)
	}
	done := make(chan []Result, 1)
	go func() { done <- h.s.Backup(context.Background(), pgJob()) }()
	select {
	case <-r.entered:
	case rs := <-done:
		t.Fatalf("the backup ended before restic's backup step: %+v", rs)
	case <-time.After(testwait.Ceiling):
		t.Fatal("restic's backup step never started")
	}
	var unblockOnce sync.Once
	letGo := func() { unblockOnce.Do(func() { close(r.unblock) }) }
	defer letGo() // a failure below never leaves the backup blocked
	if got := c.held.Load(); got != 1 {
		t.Fatalf("held %d during the backup, want 1", got)
	}
	// It stays held while restic blocks.
	select {
	case <-done:
		t.Fatal("the backup returned while restic was blocked")
	default:
	}
	if got := c.held.Load(); got != 1 {
		t.Fatalf("held %d while restic blocked, want 1", got)
	}
	letGo()
	rs := <-done
	if len(rs) != 1 || !rs[0].OK {
		t.Fatalf("results %+v", rs)
	}
	if got := c.held.Load(); got != 0 {
		t.Errorf("held %d after the backup, want 0", got)
	}
	if got := heldAtReport.Load(); got != 0 {
		t.Errorf("held %d while the result was reported, want 0 (the report is not work)", got)
	}
	if len(r.unheldSubs()) != 0 {
		t.Errorf("restic ran %q without the hold", r.unheldSubs())
	}
}

// Every kind of work holds it: checks, failed backups, imports and
// prunes, and a panic lets go of it.
func TestSchedulerHoldsEveryKind(t *testing.T) {
	ctx := context.Background()
	t.Run("check", func(t *testing.T) {
		h, r, c := newHeldHarness(t)
		h.r.out["dump"] = dumpBytes
		h.s.Backup(ctx, pgJob())
		before := c.taken.Load()
		h.s.Check(ctx, pgJob(), true)
		if c.taken.Load() == before || c.held.Load() != 0 || len(r.unheldSubs()) != 0 {
			t.Errorf("taken %d -> %d, held %d, unheld %q", before, c.taken.Load(), c.held.Load(), r.unheldSubs())
		}
	})
	t.Run("failed backup", func(t *testing.T) {
		h, r, c := newHeldHarness(t)
		h.r.fail["backup"] = "Fatal: unable to open repository"
		rs := h.s.Backup(ctx, pgJob())
		if len(rs) != 1 || rs[0].OK || c.taken.Load() != 1 || c.held.Load() != 0 || len(r.unheldSubs()) != 0 {
			t.Errorf("results %+v, taken %d, held %d, unheld %q", rs, c.taken.Load(), c.held.Load(), r.unheldSubs())
		}
	})
	t.Run("import", func(t *testing.T) {
		h, _, c := newHeldHarness(t)
		var imp []ImportResult
		h.s.ReportImport = func(_ context.Context, res ImportResult) error {
			if c.held.Load() != 0 {
				t.Error("an import result was reported under the hold")
			}
			imp = append(imp, res)
			return nil
		}
		j := pgJob()
		h.s.SetJobs([]model.BackupJob{j})
		h.s.Request(Request{ID: "im-1", Org: j.Org, App: j.App, Resource: j.Resource, Kind: KindImport,
			Import: &ImportSpec{Kind: ImportPostgres, FromBackup: "local", Snapshot: "latest"}})
		h.s.Tick(ctx)
		if len(imp) != 1 || c.taken.Load() != 1 || c.held.Load() != 0 {
			t.Errorf("import results %+v, taken %d, held %d", imp, c.taken.Load(), c.held.Load())
		}
	})
	t.Run("prune", func(t *testing.T) {
		h, r, c := newHeldHarness(t)
		if err := h.s.pruneHeld(ctx, localTarget); err != nil {
			t.Logf("prune: %v", err)
		}
		if c.taken.Load() != 1 || c.held.Load() != 0 || len(r.unheldSubs()) != 0 {
			t.Errorf("taken %d, held %d, unheld %q", c.taken.Load(), c.held.Load(), r.unheldSubs())
		}
	})
	t.Run("panic", func(t *testing.T) {
		h, r, c := newHeldHarness(t)
		r.panicOn = "init" // Ensure runs in the scheduler's goroutine
		var panicked any
		func() {
			defer func() { panicked = recover() }()
			h.s.Backup(ctx, pgJob())
		}()
		if panicked == nil {
			t.Error("the backup did not panic: the test proves nothing")
		}
		if c.taken.Load() != 1 || c.held.Load() != 0 {
			t.Errorf("after a panic: taken %d, held %d", c.taken.Load(), c.held.Load())
		}
	})
	t.Run("nil hold", func(t *testing.T) {
		h := newHarness(t)
		if rs := h.s.Backup(ctx, pgJob()); len(rs) != 1 || !rs[0].OK {
			t.Errorf("a backup with no Hold: %+v", rs)
		}
	})
}
