package backup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

// Work asked for of one app, again and again while it runs, never holds
// back its organisation's scheduled work: another app's due backup runs
// after at most the requests queued before it, and the due weekly prune
// runs while the requests still come. A request asked again while one of
// the same app, resource and kind waits is run once for both, and each
// is answered.
func TestRequestsOfOneAppDelayNoScheduledWork(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	a, b := orgVolume("o", "a"), orgVolume("o", "b")
	b.Schedule = "0 4 * * *"
	for _, j := range []model.BackupJob{a, b} {
		if err := os.MkdirAll(filepath.Join(h.root, "volumes", filepath.FromSlash(j.Path)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)} // Saturday
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{a, b})
	h.s.Tick(ctx) // first sight
	c.set(time.Date(2026, 12, 5, 4, 0, 30, 0, time.Local))
	h.s.Tick(ctx) // both backed up once: their checks and the prune may run
	if len(h.reported()) != 2 {
		t.Fatalf("ran %+v, want both nightly backups", h.reported())
	}
	h.mu.Lock()
	h.results = nil
	h.mu.Unlock()

	// Sunday 04:00: b's backup, both checks and the prune are due. Each
	// result of a's asks for a's backup twice more, forty times.
	c.set(time.Date(2026, 12, 6, 4, 0, 10, 0, time.Local))
	asked := map[string]bool{"r0": true}
	h.s.Request(Request{ID: "r0", Org: "o", App: "shop", Resource: "a", Kind: KindBackup})
	n := 0
	h.s.report = func(_ context.Context, r Result) error {
		h.mu.Lock()
		h.results = append(h.results, r)
		h.mu.Unlock()
		if r.Resource == "a" && n < 40 {
			for range 2 {
				n++
				id := "r" + strconv.Itoa(n)
				asked[id] = true
				h.s.Request(Request{ID: id, Org: "o", App: "shop", Resource: "a", Kind: KindBackup})
			}
		}
		return nil
	}
	h.s.Tick(ctx)

	got := h.reported()
	var order []string
	answered := map[string]bool{}
	for _, r := range got {
		order = append(order, r.Resource+"/"+r.Kind+cmpIf(r.RequestID != "", "!"))
		if r.RequestID != "" {
			answered[r.RequestID] = true
		}
	}
	if i := slices.Index(order, "b/"+KindBackup); i < 0 || i > 2 {
		t.Errorf("ran %q: b's due backup waited for %d of a's requests", order, i)
	}
	for id := range asked {
		if !answered[id] {
			t.Errorf("request %s was never answered (ran %q)", id, order)
		}
	}
	all := h.r.all()
	prune := slices.IndexFunc(all, func(c call) bool { return c.args[0] == "prune" })
	if prune < 0 {
		t.Fatalf("no prune: ran %q", order)
	}
	after := 0
	for _, c := range all[prune:] {
		if c.args[0] == "backup" {
			after++
		}
	}
	if after == 0 {
		t.Errorf("the prune waited for every request (ran %q)", order)
	}
	for _, c := range all[prune:] {
		if c.args[0] == "check" {
			t.Errorf("a check ran after the prune (ran %q)", order)
		}
	}
	if backups := len(h.r.sub("backup")); backups > 30 {
		t.Errorf("%d backups for %d requests: one asked again while it waited is run again", backups, len(asked))
	}
}
