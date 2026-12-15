package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// cleanupServer is a control plane's cleanup routes.
type cleanupServer struct {
	mu        sync.Mutex
	policy    model.CleanupPolicy
	requests  []string
	history   model.CleanupPlanInput
	results   []model.CleanupResult
	status    map[string]int // "orders", "images", "report": answer this instead
	reads     int            // of the history
	onRequest func(what string)
	srv       *httptest.Server
}

func newCleanupServer(t *testing.T) *cleanupServer {
	s := &cleanupServer{policy: model.CleanupPolicy{Time: "04:00", Threshold: 80, Keep: 3}, status: map[string]int{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		what := "orders"
		if strings.HasSuffix(r.URL.Path, "/images") {
			what = "images"
		} else if r.Method == http.MethodPost {
			what = "report"
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.onRequest != nil {
			s.onRequest(what)
		}
		w.Header().Set("Content-Type", "application/json")
		if c := s.status[what]; c != 0 {
			w.WriteHeader(c)
			w.Write([]byte(`{"error":"refused"}`))
			return
		}
		switch what {
		case "orders":
			json.NewEncoder(w).Encode(model.CleanupOrders{Policy: s.policy, Requests: s.requests})
		case "images":
			s.reads++
			json.NewEncoder(w).Encode(s.history)
		case "report":
			var res model.CleanupResult
			json.NewDecoder(r.Body).Decode(&res)
			s.results = append(s.results, res)
			s.requests = slices.DeleteFunc(s.requests, func(id string) bool { return id == res.RequestID })
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *cleanupServer) set(f func(s *cleanupServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *cleanupServer) got() []model.CleanupResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.results)
}

type logLines struct {
	mu sync.Mutex
	l  []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.l = append(l.l, fmt.Sprintf(format, args...))
}

func (l *logLines) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.l {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// cleanupRig is an agent with its cleaner on a fake clock, one old image
// to remove (rigRef), and the refs the runtime was asked to untag.
type cleanupRig struct {
	t    *testing.T
	s    *cleanupServer
	rt   *fakeRuntime
	a    *Agent
	clk  *clock.Fake
	logs *logLines
	mu   sync.Mutex
	refs []string // untagged
}

const rigRef = "example.net/shop/web:old"

// newCleanupRig does not start the cleaner: start does.
func newCleanupRig(t *testing.T, at time.Time) *cleanupRig {
	r := &cleanupRig{t: t, s: newCleanupServer(t), rt: &fakeRuntime{}, clk: clock.NewFake(at), logs: &logLines{}}
	r.a = newTestAgent(t, r.s.srv.URL, t.TempDir(), r.rt)
	r.a.Logf = r.logs.logf
	r.a.cleanupClock, r.a.imageClock = r.clk, r.clk
	r.a.hold(&model.Assignment{})
	r.disk(50)
	r.rt.images = []runtime.Image{tagged("i1", rigRef)}
	r.rt.untag = func(_ context.Context, id, ref string) (bool, error) {
		r.rt.mu.Lock()
		r.rt.images = slices.DeleteFunc(r.rt.images, func(i runtime.Image) bool { return i.ID == id })
		r.rt.mu.Unlock()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.refs = append(r.refs, ref)
		return true, nil
	}
	r.a.imageRecordBook().note(runtime.ImageUse{Ref: rigRef, ID: "i1", Pulled: true, Service: "run:run"}, at.Add(-longAgo))
	return r
}

func (r *cleanupRig) start() {
	stop := r.a.runCleanup(context.Background())
	r.t.Cleanup(stop)
	r.clk.BlockUntil(1)
}

// check moves the clock to the cleaner's next check and waits for its end.
func (r *cleanupRig) check() {
	r.t.Helper()
	m := r.clk.Mark()
	r.clk.Advance(cleanupEvery)
	r.clk.BlockUntilNew(m, 1)
}

func (r *cleanupRig) disk(pct int64) {
	r.rt.mu.Lock()
	defer r.rt.mu.Unlock()
	r.rt.disks = []runtime.Disk{{Name: "docker", UsedBytes: pct, TotalBytes: 100}, {Name: "data", UsedBytes: 99, TotalBytes: 100}}
}

func (r *cleanupRig) untagged() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.refs)
}

func (r *cleanupRig) request(ids ...string) {
	r.s.set(func(s *cleanupServer) { s.requests = append(s.requests, ids...) })
}

// A request waits while work holds the lock, however long, and is answered
// at the first check after the work ended; no shared holder waits.
func TestCleanupWaitsForWork(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	r.start()
	release := r.a.work.shared()
	r.request("cr-1")
	for range 14 { // 70 minutes
		r.check()
		other := make(chan struct{})
		go func() { r.a.work.shared()(); close(other) }()
		select {
		case <-other:
		case <-time.After(testwait.Ceiling):
			t.Fatal("other work waited behind a cleanup that could not run")
		}
	}
	if len(r.untagged()) != 0 || len(r.s.got()) != 0 {
		t.Fatalf("cleaned up during work: %v, %v", r.untagged(), r.s.got())
	}
	if n := r.logs.count("too busy to clean up"); n != 1 {
		t.Errorf("a node busy for 70 minutes logged it %d times, want once", n)
	}
	release()
	r.check()
	if got := r.s.got(); len(got) != 1 || got[0].RequestID != "cr-1" || !got[0].OK || !slices.Equal(r.untagged(), []string{rigRef}) {
		t.Errorf("after the work: results %+v, untagged %v", got, r.untagged())
	}
	if !exclusiveFree(&r.a.work) {
		t.Error("the lock is still held after the run")
	}
}

// Requests run whatever the disk, one run each, with random run ids, and
// each result names its request and says what was removed and kept.
func TestCleanupRequestQueued(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	r.rt.images = append(r.rt.images, runtime.Image{ID: "i2", Tags: []string{"other/tool:1"}, InUse: true})
	r.start()
	r.request("cr-1", "cr-2")
	r.check()
	got := r.s.got()
	if len(got) != 2 || got[0].RequestID != "cr-1" || got[1].RequestID != "cr-2" {
		t.Fatalf("results %+v, want one per request", got)
	}
	if got[0].RunID == got[1].RunID || len(got[0].RunID) != len("cu-")+16 {
		t.Errorf("run ids %q and %q, want random ones", got[0].RunID, got[1].RunID)
	}
	if want := []model.RemovedImage{{Ref: rigRef, ID: "i1", SizeBytes: 100}}; !slices.Equal(got[0].Removed, want) || got[0].FreedBytes != 100 ||
		!maps.Equal(got[0].Kept, map[string]int{keptInUse: 1}) {
		t.Errorf("first result %+v", got[0])
	}
	if len(got[1].Removed) != 0 || !got[1].OK {
		t.Errorf("second result %+v, want nothing removed", got[1])
	}
	r.check()
	if n := len(r.s.got()); n != 2 {
		t.Errorf("%d runs after the requests were answered, want 2", n)
	}
}

// Nothing runs before the cleanup time, nor at it while the disk is under
// the threshold; over it, one run starts then.
func TestCleanupDailyAtTime(t *testing.T) {
	at := time.Date(2026, 12, 15, 3, 49, 0, 0, time.FixedZone("local", 3*3600))
	r := newCleanupRig(t, at)
	r.disk(90)
	r.start()
	r.check() // 03:54
	r.check() // 03:59
	if len(r.s.got()) != 0 {
		t.Fatalf("ran before 04:00: %+v", r.s.got())
	}
	r.check() // 04:04
	if got := r.s.got(); len(got) != 1 || got[0].RequestID != "" {
		t.Fatalf("results at 04:04 = %+v, want one timed run", got)
	}

	under := newCleanupRig(t, at)
	under.disk(80) // at the threshold, not over it
	under.start()
	for range 6 {
		under.check()
	}
	under.disk(90) // over it later the same day: the next check is tomorrow's
	for range 6 {
		under.check()
	}
	if len(under.s.got()) != 0 || len(under.untagged()) != 0 {
		t.Errorf("ran with the disk not over the threshold at the cleanup time: %+v", under.s.got())
	}
}

// While the disk stays over the threshold, a timed run starts at most once
// an hour, and no more once it is under it.
func TestCleanupThresholdHourly(t *testing.T) {
	r := newCleanupRig(t, time.Date(2026, 12, 15, 3, 55, 0, 0, time.UTC))
	r.disk(90)
	r.start()
	r.check() // 04:00
	for range 11 {
		r.check() // to 04:55
	}
	if n := len(r.s.got()); n != 1 {
		t.Fatalf("%d runs within the hour, want 1", n)
	}
	r.check() // 05:00
	if n := len(r.s.got()); n != 2 {
		t.Fatalf("%d runs after an hour over the threshold, want 2", n)
	}
	r.disk(50)
	for range 24 {
		r.check()
	}
	if n := len(r.s.got()); n != 2 {
		t.Errorf("%d runs with the disk under the threshold again, want 2", n)
	}
}

// A disk that cannot be measured starts no timed run.
func TestCleanupUnknownDisk(t *testing.T) {
	r := newCleanupRig(t, time.Date(2026, 12, 15, 3, 55, 0, 0, time.UTC))
	r.rt.disks = nil
	r.start()
	r.check()
	r.check()
	if len(r.s.got()) != 0 || r.logs.count("cannot be measured") != 1 {
		t.Errorf("results %+v, logs %v", r.s.got(), r.logs.l)
	}
}

// The orders and the history are read before the lock is taken; when
// either fails nothing runs, it is logged once, and the engine is left
// alone. A server without the routes is the same.
func TestCleanupFetchesBeforeTheLock(t *testing.T) {
	for _, what := range []string{"orders", "images"} {
		for _, code := range []int{http.StatusNotFound, http.StatusInternalServerError} {
			t.Run(fmt.Sprint(what, code), func(t *testing.T) {
				r := newCleanupRig(t, cleanupNow)
				r.s.status[what] = code
				r.request("cr-1")
				r.start()
				r.check()
				r.check()
				if len(r.untagged()) != 0 || len(r.s.got()) != 0 || !exclusiveFree(&r.a.work) {
					t.Errorf("ran without %s: %v %v", what, r.untagged(), r.s.got())
				}
				if n := r.logs.count("nothing is cleaned up"); n != 1 {
					t.Errorf("logged %d times, want once: %v", n, r.logs.l)
				}
			})
		}
	}
	t.Run("order", func(t *testing.T) {
		r := newCleanupRig(t, cleanupNow)
		var held atomic.Int64
		r.s.onRequest = func(string) {
			if !exclusiveFree(&r.a.work) {
				held.Add(1)
			}
		}
		r.request("cr-1")
		r.start()
		r.check()
		if held.Load() != 0 || len(r.s.got()) != 1 {
			t.Errorf("%d requests to the server under the lock, want none (results %+v)", held.Load(), r.s.got())
		}
	})
}

// imagesHook calls onImages at each listing; its error fails it.
type imagesHook struct {
	*fakeRuntime
	onImages func(ctx context.Context) error
}

func (l *imagesHook) Images(ctx context.Context) ([]runtime.Image, error) {
	if err := l.onImages(ctx); err != nil {
		return nil, err
	}
	return l.fakeRuntime.Images(ctx)
}

// Every engine call of a pass is made under the exclusive hold with a
// deadline of its own, and needs no a.mu; the hold is released whatever
// the engine does.
func TestCleanupHoldIsBoundedAndReleased(t *testing.T) {
	t.Run("under the hold", func(t *testing.T) {
		r := newCleanupRig(t, cleanupNow)
		var calls, bad atomic.Int64
		probe := func(ctx context.Context) error {
			calls.Add(1)
			if _, timed := ctx.Deadline(); !timed || exclusiveFree(&r.a.work) {
				bad.Add(1)
			}
			return nil
		}
		inner := r.rt.untag
		r.rt.untag = func(ctx context.Context, id, ref string) (bool, error) { probe(ctx); return inner(ctx, id, ref) }
		r.a.Runtime = &imagesHook{r.rt, probe}
		r.request("cr-1")
		r.start()
		r.a.mu.Lock() // Run's loop at work: cleanup must not need it
		r.check()
		r.a.mu.Unlock()
		if calls.Load() != 2 || bad.Load() != 0 || len(r.s.got()) != 1 {
			t.Errorf("%d engine calls, %d of them unbounded or without the hold; results %+v", calls.Load(), bad.Load(), r.s.got())
		}
	})
	for name, f := range map[string]func(ctx context.Context) error{
		"error":  func(context.Context) error { return errors.New("the engine is down") },
		"panic":  func(context.Context) error { panic("the engine is down") },
		"wedged": func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() },
	} {
		t.Run(name, func(t *testing.T) {
			r := newCleanupRig(t, cleanupNow)
			r.a.engineTimeout = time.Millisecond
			r.a.Runtime = &imagesHook{r.rt, f}
			r.request("cr-1")
			r.start()
			r.check()
			if !exclusiveFree(&r.a.work) {
				t.Fatal("the hold was not released")
			}
			if got := r.s.got(); len(got) != 1 || got[0].OK || got[0].Error == "" || len(r.untagged()) != 0 {
				t.Errorf("results %+v, untagged %v; want one failed run that removed nothing", got, r.untagged())
			}
			if len(r.a.images.records()) != 1 {
				t.Error("the record was pruned without a listing")
			}
		})
	}
}

// An image the engine refuses to remove is kept and the next one tried;
// any other failure ends the pass. A pass that takes too long leaves the
// rest for the next run.
func TestCleanupRefusalsAndBudget(t *testing.T) {
	three := func(t *testing.T) *cleanupRig {
		r := newCleanupRig(t, cleanupNow)
		r.threeOld()
		r.request("cr-1")
		return r
	}
	t.Run("refused", func(t *testing.T) {
		r := three(t)
		inner := r.rt.untag
		r.rt.untag = func(ctx context.Context, id, ref string) (bool, error) {
			if id == "i1" {
				return false, fmt.Errorf("conflict: %w", runtime.ErrImageKept)
			}
			return inner(ctx, id, ref)
		}
		r.start()
		r.check()
		if got := r.s.got(); len(got) != 1 || !got[0].OK || len(got[0].Removed) != 2 || got[0].Kept[keptRefused] != 1 {
			t.Errorf("results %+v, want two removed and one refused", got)
		}
	})
	t.Run("failed", func(t *testing.T) {
		r := three(t)
		var calls atomic.Int64
		r.rt.untag = func(context.Context, string, string) (bool, error) {
			calls.Add(1)
			return false, errors.New("engine trouble")
		}
		r.start()
		r.check()
		if got := r.s.got(); calls.Load() != 1 || len(got) != 1 || got[0].OK || got[0].Error != "engine trouble" {
			t.Errorf("%d removals tried, results %+v; want the pass ended at the first failure", calls.Load(), got)
		}
	})
	t.Run("too long", func(t *testing.T) {
		r := three(t)
		inner := r.rt.untag
		r.rt.untag = func(ctx context.Context, id, ref string) (bool, error) {
			r.clk.Advance(cleanupPassMax)
			return inner(ctx, id, ref)
		}
		r.start()
		r.check()
		if got := r.s.got(); len(got) != 1 || len(got[0].Removed) != 1 || got[0].Kept[keptNextRun] != 2 || !got[0].OK {
			t.Errorf("results %+v, want one removed and two left for the next run", got)
		}
	})
}

// threeOld gives r two more old images to remove, i2 and i3.
func (r *cleanupRig) threeOld() {
	for i := 2; i <= 3; i++ {
		id, ref := fmt.Sprintf("i%d", i), fmt.Sprintf("%s%d", rigRef, i)
		r.rt.images = append(r.rt.images, tagged(id, ref))
		r.a.imageRecordBook().note(runtime.ImageUse{Ref: ref, ID: id, Pulled: true, Service: "run:run"}, cleanupNow.Add(-longAgo))
	}
}

// Work that arrives during a pass waits for the removal under way, not for
// the pass: it has the lock before the next removal.
func TestCleanupYieldsToWork(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	r.threeOld()
	inner := r.rt.untag
	got := make(chan int, 1) // how many were removed when the work got the lock
	r.rt.untag = func(ctx context.Context, id, ref string) (bool, error) {
		if id == "i1" {
			go func() {
				release := r.a.work.shared()
				defer release()
				got <- len(r.untagged())
			}()
			testwait.For(t, "the work to wait", r.a.work.awaited)
		}
		return inner(ctx, id, ref)
	}
	r.request("cr-1")
	r.start()
	r.check()
	select {
	case n := <-got:
		if n != 1 {
			t.Errorf("the work waited for %d removals, want 1", n)
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("the work never got the lock")
	}
	if res := r.s.got(); len(res) != 1 || !res[0].OK || len(res[0].Removed) != 1 || res[0].Kept[keptNextRun] != 2 {
		t.Errorf("results %+v, want one removed and two left for the next run", res)
	}
	if r.a.work.awaited() {
		t.Error("the lock still counts a waiter")
	}
}

// A rollback that arrives during a pass, to an image the pass was about to
// remove, keeps it: also before its apply waits for the lock.
func TestCleanupKeepsARollbacksImage(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	r.threeOld()
	inner := r.rt.untag
	r.rt.untag = func(ctx context.Context, id, ref string) (bool, error) {
		r.a.hold(running(rigRef + "2"))
		return inner(ctx, id, ref)
	}
	r.request("cr-1")
	r.start()
	r.check()
	if got := r.untagged(); !slices.Equal(got, []string{rigRef}) {
		t.Fatalf("untagged %v after the rollback came, want only the one under way", got)
	}
	// The next run plans with the new assignment.
	r.request("cr-2")
	r.check()
	if got := r.untagged(); !slices.Equal(got, []string{rigRef, rigRef + "3"}) {
		t.Errorf("untagged %v, want the rollback's image kept", got)
	}
}

// A node without a record (an upgrade to v0.18.0) or whose record was
// corrupt keeps an old deployment's image it has no record of, until the
// new record has covered the window; a restart does not start it over.
func TestCleanupNewRecordWaitsTheWindow(t *testing.T) {
	for name, content := range map[string]string{"upgraded": "", "corrupt": "not json"} {
		t.Run(name, func(t *testing.T) {
			r := newCleanupRig(t, cleanupNow)
			r.rt.images = []runtime.Image{tagged("i1", webRef(1))}
			r.s.history = histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(1)))
			r.a.StateDir = t.TempDir()
			if content != "" {
				if err := os.WriteFile(filepath.Join(r.a.StateDir, ImagesFile), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			restart := func() (stop func()) {
				r.a.images, r.a.imagesOnce = nil, sync.Once{}
				m := r.clk.Mark()
				stop = r.a.runCleanup(context.Background())
				r.clk.BlockUntilNew(m, 1)
				return stop
			}
			stop := restart()
			r.request("cr-1")
			r.check()
			stop()
			if got := r.s.got(); len(got) != 1 || len(got[0].Removed) != 0 || got[0].Kept[keptUnknown] != 1 {
				t.Fatalf("first run %+v, want the image kept as %s", got, keptUnknown)
			}
			r.clk.Advance(cleanupWindow - 2*cleanupEvery)
			stop = restart()
			t.Cleanup(func() { stop() })
			r.request("cr-2") // at the window's end
			r.check()
			if got := r.s.got(); len(got) != 2 || !slices.Equal(r.untagged(), []string{webRef(1)}) {
				t.Errorf("after the window: results %+v, untagged %v", got, r.untagged())
			}
		})
	}
}

// What a run removed before the agent's stop cut it short is reported, as
// a run of its own; the request stays pending.
func TestCleanupStoppedRunReported(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	r.threeOld()
	ctx, cancel := context.WithCancel(context.Background())
	inner := r.rt.untag
	r.rt.untag = func(uctx context.Context, id, ref string) (bool, error) {
		if id == "i2" {
			cancel()
			return false, context.Canceled
		}
		return inner(uctx, id, ref)
	}
	r.request("cr-1")
	stop := r.a.runCleanup(ctx)
	r.clk.BlockUntil(1)
	r.clk.Advance(cleanupEvery)
	testwait.For(t, "the stopped run's report", func() bool { return len(r.s.got()) == 1 })
	stop()
	got := r.s.got()
	if len(got) != 1 || got[0].RequestID != "" || !got[0].OK || len(got[0].Removed) != 1 {
		t.Errorf("results %+v, want the one removal", got)
	}
	r.s.set(func(s *cleanupServer) {
		if !slices.Equal(s.requests, []string{"cr-1"}) {
			t.Errorf("pending %v, want the request", s.requests)
		}
	})
}

// The record forgets only images the engine no longer lists, the removed
// ones included, and is saved after the lock is released.
func TestCleanupPrunesTheRecord(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	book := r.a.imageRecordBook()
	book.note(webUse("gone", "dp-1"), cleanupNow)
	book.note(webUse("stays", "dp-2"), cleanupNow)
	r.rt.images = append(r.rt.images, tagged("stays", "example.net/shop:dp-2"))
	var underLock atomic.Int64
	book.write = func(path string, data []byte) error {
		if !exclusiveFree(&r.a.work) {
			underLock.Add(1)
		}
		return WriteFileAtomic(path, data)
	}
	r.request("cr-1")
	r.start()
	r.check()
	saved, err := loadImageBook(filepath.Join(r.a.StateDir, ImagesFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.records(); len(got) != 1 || got[0].ID != "stays" {
		t.Errorf("saved record %+v, want only the image still listed", got)
	}
	if underLock.Load() != 0 {
		t.Error("the record was written under the exclusive hold")
	}
}

// While the record's file cannot be read nothing is removed or pruned, and
// the run says so.
func TestCleanupUnreadRecord(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	path := filepath.Join(t.TempDir(), ImagesFile)
	if err := os.Mkdir(path, 0o700); err != nil { // a directory: every read fails
		t.Fatal(err)
	}
	b, err := loadImageBook(path)
	if err == nil || b.complete() {
		t.Fatal("the record is not unread")
	}
	b.note(runtime.ImageUse{Ref: rigRef, ID: "i1", Pulled: true, Service: "run:run"}, cleanupNow.Add(-longAgo))
	b.note(webUse("gone", "dp-1"), cleanupNow)
	b.prune(map[string]bool{})
	if len(b.records()) != 2 {
		t.Error("an unread record was pruned")
	}
	r.a.images = b
	r.request("cr-1")
	r.start()
	r.check()
	if got := r.s.got(); len(got) != 1 || got[0].OK || !strings.Contains(got[0].Error, ImagesFile) || len(r.untagged()) != 0 || len(b.records()) != 2 {
		t.Errorf("results %+v, untagged %v, records %+v", got, r.untagged(), b.records())
	}
}

// A report that did not reach the server is sent again, the same run, and
// its request is not run twice.
func TestCleanupReportRetried(t *testing.T) {
	r := newCleanupRig(t, cleanupNow)
	r.s.status["report"] = http.StatusServiceUnavailable
	r.request("cr-1")
	r.start()
	r.check()
	r.check()
	r.s.set(func(s *cleanupServer) {
		if s.reads != 1 {
			t.Errorf("%d runs while the first is unreported, want 1", s.reads)
		}
		delete(s.status, "report")
	})
	r.check()
	if got := r.s.got(); len(got) != 1 || got[0].RequestID != "cr-1" || len(got[0].Removed) != 1 {
		t.Errorf("results %+v, want the first run's report", got)
	}
}

// Run starts the cleaner and stops it.
func TestRunStartsTheCleaner(t *testing.T) {
	s := newCleanupServer(t)
	s.requests = []string{"cr-1"}
	fs := newFakeServer(t, asg(1))
	plane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := fs.srv.Config.Handler
		if strings.Contains(r.URL.Path, "/cleanup") {
			h = s.srv.Config.Handler
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(plane.Close)
	a := newTestAgent(t, plane.URL, t.TempDir(), &fakeRuntime{})
	clk := clock.NewFake(cleanupNow)
	a.cleanupClock = clk
	stop := startAgent(t, a)
	clk.BlockUntil(1)
	testwait.For(t, "the request's run", func() bool {
		clk.Advance(cleanupEvery) // again, while an apply holds the lock
		return len(s.got()) == 1
	})
	stop()
}

func TestNextSlot(t *testing.T) {
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }
	for _, tc := range []struct {
		from time.Time
		hhmm string
		want time.Time
	}{
		{at(15, 3, 59), "04:00", at(15, 4, 0)},
		{at(15, 4, 0), "04:00", at(16, 4, 0)},
		{at(31, 23, 0), "04:00", at(32, 4, 0)},
		{at(15, 3, 0), "", time.Time{}},
		{at(15, 3, 0), "25:00", time.Time{}},
	} {
		if got := nextSlot(tc.from, tc.hhmm); !got.Equal(tc.want) {
			t.Errorf("nextSlot(%v, %q) = %v, want %v", tc.from, tc.hhmm, got, tc.want)
		}
	}
}
