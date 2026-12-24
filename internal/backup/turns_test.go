package backup

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	sgclock "github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// orgVolume is a volume job of organisation org's app shop, resource res.
func orgVolume(org, res string) model.BackupJob {
	j := volJob()
	j.Org, j.App, j.Resource, j.Path = org, "shop", res, org+"/shop/"+res
	return j
}

// The organisations on a node take turns at its backups, one job each: one
// with many volumes due holds another's backup back by one of them, never
// all of them, whatever the order of the jobs; and work asked for meanwhile
// joins its organisation's turns before the next round.
func TestOrganisationsTakeTurnsAtTheNodesBackups(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)}
	h.s.Now = c.now
	big := []model.BackupJob{orgVolume("big", "a"), orgVolume("big", "b"), orgVolume("big", "c"), orgVolume("big", "d")}
	small := orgVolume("small", "media")
	h.s.SetJobs(append(slices.Clone(big), small)) // the big organisation's listed first
	h.s.Tick(ctx)                                 // first sight: scheduled only
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	// A request of the small organisation's, while the big one's first
	// backup runs.
	asked := false
	h.s.report = func(_ context.Context, r Result) error {
		h.mu.Lock()
		h.results = append(h.results, r)
		h.mu.Unlock()
		if !asked {
			asked = true
			h.s.Request(Request{ID: "now", Org: "small", App: "shop", Resource: "media", Kind: KindBackup})
		}
		return nil
	}
	h.s.Tick(ctx)

	var got []string
	for _, r := range h.reported() {
		got = append(got, r.Org+"/"+r.Resource+cmpIf(r.RequestID != "", "!"))
	}
	if len(got) != 6 {
		t.Fatalf("ran %q, want the five due backups and the one asked for", got)
	}
	at := func(s string) int { return slices.Index(got, s) }
	if at("small/media") > 1 {
		t.Errorf("ran %q: the small organisation's due backup waited for %d of the big one's", got, at("small/media"))
	}
	if at("small/media!") > 3 {
		t.Errorf("ran %q: the small organisation's backup asked for waited for the big one's", got)
	}
}

func cmpIf(ok bool, s string) string {
	if ok {
		return s
	}
	return ""
}

// stuckRunner is fakeRunner, but the restic commands named in hang wait
// until their ctx ends.
type stuckRunner struct {
	*fakeRunner
	hang    map[string]bool
	started chan string
}

func (s *stuckRunner) Run(ctx context.Context, c Cmd) error {
	if len(c.Args) > 0 && s.hang[c.Args[0]] {
		s.started <- c.Args[0]
		<-ctx.Done()
		return ctx.Err()
	}
	return s.fakeRunner.Run(ctx, c)
}

// stuckRsync never ends a copy before its ctx does.
type stuckRsync struct{ started chan string }

func (s stuckRsync) Run(ctx context.Context, _ Cmd) error {
	s.started <- "rsync"
	<-ctx.Done()
	return ctx.Err()
}

// A full check asked for, an import and a restore are bounded too, by the
// node's longer limit (agent.yaml backup_long_timeout, a day by default):
// one that never ends is stopped there, failed with that reason, and the
// work after it (another organisation's) runs.
func TestLongWorkThatNeverEndsIsStoppedAndTheNextRuns(t *testing.T) {
	for _, kind := range []string{KindCheckFull, KindImport} {
		t.Run(kind, func(t *testing.T) {
			h := newImportHarness(t)
			clk := sgclock.NewFake(time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC))
			h.s.Clock = clk
			if h.s.LongJobTimeout != 0 {
				t.Fatal("the test wants the default limit")
			}
			started := make(chan string, 4)
			stuck := volJob()
			src := ""
			switch kind {
			case KindCheckFull:
				h.s.Restic.Runner = &stuckRunner{fakeRunner: h.r, hang: map[string]bool{"check": true}, started: started}
			case KindImport:
				src, _ = h.mediaSource(t)
				h.s.Rsync = stuckRsync{started: started}
			}
			next := orgVolume("other", "media")
			h.s.SetJobs([]model.BackupJob{stuck, next})
			r1 := Request{ID: "r1", Org: stuck.Org, App: stuck.App, Resource: stuck.Resource, Kind: kind}
			if kind == KindImport {
				r1.Import = &ImportSpec{Kind: ImportVolume, FromPath: src}
			}
			h.s.Request(r1)
			h.s.Request(Request{ID: "r2", Org: next.Org, App: next.App, Resource: next.Resource, Kind: KindBackup})
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.s.Tick(context.Background())
			}()
			<-started
			clk.BlockUntil(1)
			clk.Advance(DefaultLongJobTimeout)
			<-done

			var why string
			for _, r := range h.reported() {
				if r.RequestID == "r1" {
					why = cmpIf(!r.OK, r.Error)
				}
			}
			h.mu.Lock()
			for _, r := range h.imports {
				if r.RequestID == "r1" {
					why = cmpIf(!r.OK, r.Error)
				}
			}
			h.mu.Unlock()
			if !strings.Contains(why, "24h0m0s") || !strings.Contains(why, "backup_long_timeout") {
				t.Errorf("the stuck %s's failure = %q, want it stopped at the limit, naming it", kind, why)
			}
			var nextOK bool
			for _, r := range h.reported() {
				if r.RequestID == "r2" {
					nextOK = r.OK
				}
			}
			if !nextOK {
				t.Errorf("the backup after it did not run: %+v", h.reported())
			}
		})
	}
}
