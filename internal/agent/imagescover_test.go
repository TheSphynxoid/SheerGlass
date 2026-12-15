package agent

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// newCoverRig is a cleanup rig whose record has covered the window, saved
// and running as v0.18.0. Nothing but the coverage keeps its two images: i1
// is recorded, last used long ago, and i2 (webRef(1)) is not recorded.
func newCoverRig(t *testing.T) *cleanupRig {
	r := newCleanupRig(t, cleanupNow)
	r.a.Version = "v0.18.0"
	r.rt.images = append(r.rt.images, tagged("i2", webRef(1)))
	r.s.history = histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(1)))
	b := r.a.imageRecordBook()
	b.agent = r.a.Version
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	r.reported(r.a.Version)
	r.restart()
	return r
}

// restart ends the agent, if it runs, and starts it as Run does.
func (r *cleanupRig) restart() {
	r.t.Helper()
	r.end()
	r.a.images, r.a.imagesOnce = nil, sync.Once{}
	if err := r.a.imageRecordBook().save(); err != nil {
		r.t.Fatal(err)
	}
	m := r.clk.Mark()
	r.stop = r.a.runCleanup(context.Background())
	r.clk.BlockUntilNew(m, 1)
}

func (r *cleanupRig) end() {
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
}

func (r *cleanupRig) path(name string) string { return filepath.Join(r.a.StateDir, name) }

// reported writes last-report as an agent of version does now.
func (r *cleanupRig) reported(version string) {
	r.t.Helper()
	if err := WriteLastReport(r.path(LastReportFile), LastReport{At: r.clk.Now(), Version: version}); err != nil {
		r.t.Fatal(err)
	}
}

// file is the record's file, after edit changed it (nil: as it is).
func (r *cleanupRig) file(edit func(f *imageBookFile)) imageBookFile {
	r.t.Helper()
	var f imageBookFile
	data, err := os.ReadFile(r.path(ImagesFile))
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	if err == nil && edit != nil {
		edit(&f)
		data, _ = json.Marshal(f)
		err = os.WriteFile(r.path(ImagesFile), data, 0o600)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return f
}

// wantRun asks for a cleanup and checks what it did: with the window
// covered both images go, otherwise both stay, the last use unknown.
func (r *cleanupRig) wantRun(when string, covered bool) {
	r.t.Helper()
	before := len(r.s.got())
	r.request("cr-" + when)
	r.check()
	got := r.s.got()
	if len(got) != before+1 || !got[before].OK {
		r.t.Fatalf("%s: results %+v, want one more run", when, got)
	}
	refs, kept := []string{}, map[string]int{keptUnknown: 2}
	if covered {
		refs, kept = []string{webRef(1), rigRef}, map[string]int{}
	}
	untagged := r.untagged()
	slices.Sort(untagged)
	slices.Sort(refs)
	if !slices.Equal(untagged, refs) || !maps.Equal(got[before].Kept, kept) {
		r.t.Fatalf("%s: untagged %v, kept %v; want %v and %v", when, untagged, got[before].Kept, refs, kept)
	}
}

// The record's coverage goes on over a restart only when nothing shows an
// agent that does not record, or a use that was lost, in between.
func TestCleanupCoverageOverARestart(t *testing.T) {
	remove := func(name string) func(r *cleanupRig) {
		return func(r *cleanupRig) {
			if err := os.Remove(r.path(name)); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		between func(r *cleanupRig)
		covered bool
	}{
		{"at once", func(r *cleanupRig) {}, true},
		{"switched off for three days", func(r *cleanupRig) { r.clk.Advance(3 * day) }, true},
		{"upgraded to a version that records", func(r *cleanupRig) { r.a.Version = "v0.18.1" }, true},
		{"rolled back for weeks, then upgraded again", func(r *cleanupRig) {
			r.clk.Advance(21 * day)
			r.reported("v0.17.3")
		}, false},
		{"rolled back for minutes", func(r *cleanupRig) { r.reported("v0.17.3") }, false},
		{"a report later than the record", func(r *cleanupRig) {
			r.clk.Advance(2 * time.Hour)
			r.reported("v0.18.0")
		}, false},
		{"no last-report", remove(LastReportFile), false},
		{"last-report unreadable", func(r *cleanupRig) {
			if err := os.WriteFile(r.path(LastReportFile), []byte("not json"), 0o600); err != nil {
				r.t.Fatal(err)
			}
		}, false},
		{"no word that the file is whole", remove(ImagesWholeFile), false},
		{"no record", remove(ImagesFile), false},
		{"no time it was last kept", func(r *cleanupRig) { r.file(func(f *imageBookFile) { f.Alive = time.Time{} }) }, false},
		{"no beginning", func(r *cleanupRig) { r.file(func(f *imageBookFile) { f.Since = time.Time{} }) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCoverRig(t)
			t.Cleanup(r.end)
			r.check()
			r.reported(r.a.Version)
			r.end()
			tc.between(r)
			r.restart()
			if tc.name == "no record" { // i1 is then not recorded, nor in a history
				r.a.imageRecordBook().note(runtime.ImageUse{Ref: rigRef, ID: "i1", Pulled: true, Service: "run:run"}, cleanupNow.Add(-longAgo))
			}
			r.wantRun("restarted", tc.covered)
			if !tc.covered {
				r.clk.Advance(cleanupWindow - 3*cleanupEvery)
				r.wantRun("just before the window's end", false)
				r.wantRun("at the window's end", true)
			}
		})
	}
}

// An agent with nothing to do keeps its record's time fresh, so its
// coverage outlives a restart; and it does not write at every check.
func TestCleanupIdleNodeKeepsItsCoverage(t *testing.T) {
	r := newCoverRig(t)
	t.Cleanup(r.end)
	var writes atomic.Int32
	b := r.a.imageRecordBook()
	b.saveMu.Lock()
	b.write = func(p string, data []byte) error { writes.Add(1); return WriteFileAtomic(p, data) }
	b.saveMu.Unlock()
	for range 10 * 12 { // 10 hours
		alive := r.file(nil).Alive
		r.check()
		r.reported(r.a.Version)
		// Short of the step before each save too: a check may come late.
		if late := r.clk.Now().Sub(alive); late >= imageTouchStep {
			t.Fatalf("the file was %s old", late)
		}
	}
	if n := writes.Load(); n > 11 {
		t.Errorf("%d writes in 10 idle hours", n)
	}
	r.restart()
	r.wantRun("restarted", true)
}

// A use that never reached the file ends the coverage at the next start,
// however soon that is.
func TestCleanupLostUseEndsTheCoverage(t *testing.T) {
	t.Run("the save failed", func(t *testing.T) {
		r := newCoverRig(t)
		t.Cleanup(r.end)
		alive := r.file(nil).Alive
		b := r.a.imageRecordBook()
		b.saveMu.Lock()
		b.write = func(string, []byte) error { return errors.New("no space left on device") }
		b.saveMu.Unlock()
		b.note(webUse("i2", "dp-1"), r.clk.Now())
		for range 13 {
			r.check()
		}
		if got := r.file(nil).Alive; !got.Equal(alive) {
			t.Errorf("alive moved from %s to %s without a save", alive, got)
		}
		r.restart()
		r.wantRun("restarted", false)
	})
	t.Run("the save worked again", func(t *testing.T) {
		r := newCoverRig(t)
		t.Cleanup(r.end)
		b := r.a.imageRecordBook()
		b.write = func(string, []byte) error { return errors.New("no space left on device") }
		b.note(runtime.ImageUse{Ref: "example.net/tools:1", ID: "i3"}, r.clk.Now())
		if b.save() == nil {
			t.Fatal("the save did not fail")
		}
		b.write = nil
		r.check()
		r.restart()
		r.wantRun("restarted", true)
	})
	t.Run("the file was unread", func(t *testing.T) {
		r := newCoverRig(t)
		t.Cleanup(r.end)
		r.end()
		aside := r.path("aside")
		if err := os.Rename(r.path(ImagesFile), aside); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(r.path(ImagesFile), 0o700); err != nil { // a directory: every read fails
			t.Fatal(err)
		}
		r.restart()
		r.a.imageRecordBook().note(webUse("i2", "dp-1"), r.clk.Now())
		r.check()
		r.end()
		if err := os.Remove(r.path(ImagesFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(aside, r.path(ImagesFile)); err != nil {
			t.Fatal(err)
		}
		r.restart()
		r.wantRun("restarted", false)
	})
}

// A file read again after it was unread gives its images, not its
// beginning: what was used before this start may be missing.
func TestImageBookUnreadTakesNoCoverage(t *testing.T) {
	r := newCoverRig(t)
	r.end()
	b := r.a.imageRecordBook()
	b.unread = true
	b.since = r.clk.Now()
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	if got := r.file(nil).Since; !b.complete() || got.Before(cleanupNow) {
		t.Errorf("the record began at %s, want this start", got)
	}
}

// skewed gives r's agent an uptime that goes on with its clock, less what
// the clock is set forward by set.
func (r *cleanupRig) skewed(boot string) (set func(d time.Duration)) {
	var skew atomic.Int64
	start := r.clk.Now()
	r.a.imageUptime = func() (string, time.Duration) {
		return boot, r.clk.Now().Sub(start) - time.Duration(skew.Load())
	}
	return func(d time.Duration) {
		skew.Add(int64(d)) // first: a check in between sees a clock set back
		r.clk.Advance(d)
	}
}

// A record begun with the clock a month behind does not count that month
// as covered once the clock is right, while the agent runs or over its
// restart.
func TestCleanupClockBehindAtStart(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(map[bool]string{false: "corrected while it runs", true: "corrected between restarts"}[stopped], func(t *testing.T) {
			r := newCoverRig(t)
			t.Cleanup(r.end)
			r.end()
			set := r.skewed("boot-1")
			r.file(func(f *imageBookFile) { // a first start, now
				f.Since, f.Alive, f.Clock = time.Time{}, time.Time{}, clockMark{}
			})
			r.restart()
			r.check()
			r.reported(r.a.Version)
			if stopped {
				r.end()
			}
			m := r.clk.Mark()
			set(30 * day)
			if stopped {
				r.restart()
			} else {
				r.clk.BlockUntilNew(m, 1) // the check the jump set off
			}
			r.reported(r.a.Version)
			r.wantRun("corrected", false)
			r.restart()
			r.wantRun("restarted", false)
			r.clk.Advance(cleanupWindow)
			r.wantRun("after the window", true)
		})
	}
}

// A clock behind the record's times says nothing is known: every image
// stays, and the record's beginning is not moved back to it.
func TestCleanupClockBehindTheRecord(t *testing.T) {
	r := newCoverRig(t)
	t.Cleanup(r.end)
	r.end()
	was := r.file(nil)
	r.clk = clock.NewFake(cleanupNow.Add(-3 * day)) // since is long before it, alive ahead
	r.a.cleanupClock, r.a.imageClock = r.clk, r.clk
	r.restart()
	r.wantRun("behind", false)
	if got := r.file(nil); !got.Since.Equal(was.Since) || !got.Alive.Equal(was.Alive) {
		t.Errorf("since %s and alive %s, want them kept at %s and %s", got.Since, got.Alive, was.Since, was.Alive)
	}
	r.end()

	ahead := cleanupNow.Add(day)
	r.file(func(f *imageBookFile) { f.Since = ahead })
	r.restart()
	r.wantRun("since ahead", false)
	if got := r.file(nil).Since; !got.Equal(ahead) {
		t.Errorf("since moved from %s to %s", ahead, got)
	}
}

// Nor does a record that starts again with the clock behind its file's time.
func TestImageBookBeginsAfterItsFile(t *testing.T) {
	r := newCoverRig(t)
	r.end()
	if err := os.Remove(r.path(LastReportFile)); err != nil {
		t.Fatal(err)
	}
	r.clk = clock.NewFake(cleanupNow.Add(-10 * day))
	r.a.cleanupClock, r.a.imageClock = r.clk, r.clk
	r.restart()
	r.end()
	if got := r.file(nil).Since; !got.Equal(cleanupNow) {
		t.Errorf("the record began at %s, want %s", got, cleanupNow)
	}
}

// A new record begun with the clock behind what last-report says begins no
// earlier than that.
func TestImageBookBeginsAfterTheLastReport(t *testing.T) {
	r := newCoverRig(t)
	r.end()
	r.reported("v0.17.3")
	if err := os.Remove(r.path(ImagesFile)); err != nil {
		t.Fatal(err)
	}
	r.clk = clock.NewFake(cleanupNow.Add(-30 * day))
	r.a.cleanupClock, r.a.imageClock = r.clk, r.clk
	r.restart()
	r.end()
	if got := r.file(nil).Since; !got.Equal(cleanupNow) {
		t.Errorf("the record began at %s, want %s", got, cleanupNow)
	}
}

// Run judges the record by the last-report it finds, not the one it writes.
func TestRunReadsLastReportBeforeWritingIt(t *testing.T) {
	for version, goesOn := range map[string]bool{"v0.18.0": true, "v0.17.3": false} {
		t.Run(version, func(t *testing.T) {
			r := newCoverRig(t)
			r.end()
			r.reported(version)
			since := r.file(nil).Since
			fs := newFakeServer(t, asg(1))
			a := newTestAgent(t, fs.srv.URL, r.a.StateDir, &fakeRuntime{})
			a.Version, a.imageClock, a.cleanupClock = "v0.18.0", r.clk, r.clk
			runFor(t, a, func() bool {
				lr, err := ReadLastReport(r.path(LastReportFile))
				return err == nil && lr.Version == "v0.18.0" && !lr.At.Equal(cleanupNow)
			})
			if got := r.file(nil).Since; got.Equal(since) != goesOn {
				t.Errorf("since %s was %s, want it kept: %v", got, since, goesOn)
			}
		})
	}
}

// The uptime goes on and keeps its id; on Linux it is the boot's.
func TestUptime(t *testing.T) {
	boot, up := uptime()
	again, later := uptime()
	if boot == "" || boot != again || up < 0 || later < up {
		t.Errorf("uptime gave %q %s, then %q %s", boot, up, again, later)
	}
}
