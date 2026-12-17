package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

var watchStart = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

// watchedRuntime is a fakeRuntime whose Watch hands its callback to the
// test and waits for ctx.
func watchedRuntime() (*fakeRuntime, <-chan func()) {
	changes := make(chan func(), 1)
	rt := &fakeRuntime{}
	rt.watch = func(ctx context.Context, changed func()) error {
		select {
		case changes <- changed:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}
	return rt, changes
}

// startWatch starts a's watcher on a fake clock and returns the clock; it
// returns once the backstop and heartbeat timers are armed.
func startWatch(t *testing.T, a *Agent) *clock.Fake {
	t.Helper()
	fake := clock.NewFake(watchStart)
	a.watchClock = fake
	ctx, cancel := context.WithCancel(context.Background())
	stop := a.runWatch(ctx)
	t.Cleanup(func() { cancel(); stop() })
	fake.BlockUntil(2)
	return fake
}

func takeChanged(t *testing.T, changes <-chan func()) func() {
	t.Helper()
	select {
	case c := <-changes:
		return c
	case <-time.After(testwait.Ceiling):
		t.Fatal("the runtime's Watch was never called")
		return nil
	}
}

func TestWatchTriggersReport(t *testing.T) {
	t.Run("a change is reported, and ten in 15 s once more", func(t *testing.T) {
		fs := newFakeServer(t)
		rt, changes := watchedRuntime()
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
		fake := startWatch(t, a)
		changed := takeChanged(t, changes)

		changed()
		testwait.For(t, "the change's report", func() bool { return fs.reportCount() == 1 && a.watchSent.Load() == 1 })

		for range 10 {
			changed()
		}
		// The ten wait for the window: a third timer (the debounce) is armed.
		// The first of them armed it; one more may still wait in the channel,
		// and taken after the window's report it would rightly arm another
		// window (its change could have missed a report that failed), so the
		// window ends only once every change was taken.
		testwait.For(t, "the debounce timer", func() bool { return fake.Waiting() == 3 })
		testwait.For(t, "the ten changes taken", func() bool { return len(a.watching.Load().dirty) == 0 })
		if n := fs.reportCount(); n != 1 {
			t.Fatalf("%d reports inside the 15 s window, want 1", n)
		}
		fake.Advance(watchDebounce - time.Second)
		if n := fs.reportCount(); n != 1 {
			t.Fatalf("%d reports 14 s after the first, want 1", n)
		}
		fake.Advance(time.Second)
		testwait.For(t, "one report for the ten changes", func() bool { return fs.reportCount() == 2 })
		testwait.For(t, "the debounce timer to be spent", func() bool { return fake.Waiting() == 2 && a.watchSent.Load() == 2 })
		if n := fs.reportCount(); n != 2 || a.watchSent.Load() != 2 {
			t.Fatalf("%d reports (%d by the watcher), want 2", n, a.watchSent.Load())
		}
	})

	t.Run("a change during an apply is in the apply's report", func(t *testing.T) {
		fs := newFakeServer(t)
		rt, changes := watchedRuntime()
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
		startWatch(t, a)
		changed := takeChanged(t, changes)

		a.mu.Lock() // Run's loop, applying
		changed()
		a.report(context.Background(), nil) // the apply's own report
		a.mu.Unlock()
		testwait.For(t, "the watcher to see the change reported", func() bool { return a.watchSkipped.Load() == 1 })
		if n := fs.reportCount(); n != 1 || a.watchSent.Load() != 0 {
			t.Fatalf("%d reports (%d by the watcher), want only the apply's", n, a.watchSent.Load())
		}
	})
}

// While Run's loop waits in a long poll, the watcher's report goes out: the
// loop does not hold the lock across the poll.
func TestWatchReportsDuringLongPoll(t *testing.T) {
	fs := newFakeServer(t)
	fs.hangPoll = true
	rt, changes := watchedRuntime()
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.PollTimeout = testwait.Ceiling
	a.watchClock = clock.NewFake(watchStart)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	changed := takeChanged(t, changes)
	testwait.For(t, "the long poll", func() bool { return fs.polls() == 1 })
	before := fs.reportCount()
	rt.mu.Lock()
	rt.running = []runtime.Observed{{Name: "sg-a-web", State: "exited", ExitCode: 137, RestartCount: 4,
		FinishedAt: watchStart}}
	rt.mu.Unlock()
	changed()
	testwait.For(t, "the watcher's report during the poll", func() bool { return fs.reportCount() > before })
	raw := fs.rawReports()
	last := raw[len(raw)-1]
	for _, want := range []string{`"exit_code":137`, `"restart_count":4`, `"finished_at":"2026-12-15T09:00:00Z"`} {
		if !strings.Contains(last, want) {
			t.Errorf("report lacks %s: %s", want, last)
		}
	}
	if fs.polls() != 1 {
		t.Errorf("%d polls, want the one still waiting", fs.polls())
	}
}

func TestWatchReconnects(t *testing.T) {
	fs := newFakeServer(t)
	rt := &fakeRuntime{}
	var calls atomic.Int32
	rt.watch = func(ctx context.Context, _ func()) error {
		switch calls.Add(1) {
		case 1:
			panic("engine client broke")
		case 2, 3:
			return errors.New("docker events: unexpected EOF")
		}
		<-ctx.Done()
		return ctx.Err()
	}
	var logMu sync.Mutex
	var logs []string
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.Backoff, a.MaxBackoff = time.Second, 30*time.Second
	a.Logf = func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logs = append(logs, format)
	}
	fake := startWatch(t, a)

	// The panic is a break: watched again after 1 s, then 2 s, then 4 s.
	for i, d := range []time.Duration{time.Second, 2 * time.Second} {
		testwait.For(t, "the back-off sleep", func() bool { return fake.Waiting() == 3 })
		if n := calls.Load(); n != int32(i+1) {
			t.Fatalf("Watch called %d times before the back-off, want %d", n, i+1)
		}
		fake.Advance(d - time.Millisecond)
		if n := calls.Load(); n != int32(i+1) {
			t.Fatalf("Watch called %d times %s into a %s back-off", n, d-time.Millisecond, d)
		}
		fake.Advance(time.Millisecond)
		testwait.For(t, "Watch called again", func() bool { return calls.Load() == int32(i+2) })
	}
	testwait.For(t, "the back-off sleep", func() bool { return fake.Waiting() == 3 })
	fake.Advance(4 * time.Second)
	testwait.For(t, "Watch called a fourth time", func() bool { return calls.Load() == 4 })
	logMu.Lock()
	defer logMu.Unlock()
	// The same error twice is logged once.
	if len(logs) != 2 {
		t.Errorf("logged %d lines, want 2 (the panic, then the error once): %q", len(logs), logs)
	}
}

func TestBackstopReportsRestartCount(t *testing.T) {
	fs := newFakeServer(t)
	rt := &fakeRuntime{running: []runtime.Observed{{Name: "sg-a-web", State: runtime.StateRunning}}}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	fake := startWatch(t, a)
	lockedReport(a) // what the server last heard
	if n := fs.reportCount(); n != 1 {
		t.Fatalf("%d reports, want 1", n)
	}

	// Unchanged: the backstop sends nothing.
	fake.Advance(backstopEvery)
	testwait.For(t, "the backstop to re-arm", func() bool { return fake.Waiting() == 2 && rt.listCount() == 2 })
	if n := fs.reportCount(); n != 1 {
		t.Fatalf("%d reports after an unchanged backstop, want 1", n)
	}

	// The engine restarted the container twice, and no event said so.
	rt.mu.Lock()
	rt.running[0].RestartCount = 2
	rt.mu.Unlock()
	fake.Advance(backstopEvery)
	testwait.For(t, "the backstop's report", func() bool { return fs.reportCount() == 2 })
	raw := fs.rawReports()
	if !strings.Contains(raw[1], `"restart_count":2`) {
		t.Errorf("report lacks restart_count 2: %s", raw[1])
	}
}

// lockedReport reports as Run's loop does, holding a.mu.
func lockedReport(a *Agent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.report(context.Background(), nil)
}

func (f *fakeRuntime) listCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists
}

func TestHeartbeatCarriesDisks(t *testing.T) {
	fs := newFakeServer(t)
	rt := &fakeRuntime{disks: []runtime.Disk{
		{Name: "docker", UsedBytes: 80 << 30, TotalBytes: 100 << 30},
		{Name: "data", UsedBytes: 10 << 30, TotalBytes: 400 << 30},
	}}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	fake := startWatch(t, a)
	lockedReport(a) // the server has heard the containers
	for i := range 2 {
		fake.Advance(heartbeatEvery)
		testwait.For(t, "the heartbeat", func() bool { return fs.reportCount() == 2+i && fake.Waiting() == 2 })
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	// Every report carries the disks measured at the watcher's start.
	for i, r := range fs.reports {
		if len(r.Disks) != 2 || r.Disks[0] != (api.DiskUsage{Name: "docker", UsedBytes: 80 << 30, TotalBytes: 100 << 30}) ||
			r.Disks[1].Name != "data" {
			t.Errorf("report %d disks = %+v, want docker and data", i, r.Disks)
		}
	}
	if !strings.Contains(fs.raw[1], `"disks":[{"name":"docker","used_bytes":85899345920,"total_bytes":107374182400}`) {
		t.Errorf("disks not in the wire form: %s", fs.raw[1])
	}
}

// A server older than disks and restart_count (a box rolled back from
// v0.18) refuses each in turn: the report arrives without them, and they
// are not sent again.
func TestOldServerDropsNewFields(t *testing.T) {
	var mu sync.Mutex
	var raw []string
	var refused []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		for _, f := range []string{"disks", "restart_count", "exit_code", "finished_at"} {
			if strings.Contains(string(b), `"`+f+`"`) {
				refused = append(refused, f)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "` + f + `"`})
				return
			}
		}
		raw = append(raw, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	rt := &fakeRuntime{running: []runtime.Observed{{Name: "sg-a-web", State: "exited", RestartCount: 3, ExitCode: 1,
		FinishedAt: watchStart}}}
	a := newTestAgent(t, srv.URL, t.TempDir(), rt)
	fake := startWatch(t, a)
	a.disks.Store(&[]api.DiskUsage{{Name: "docker", UsedBytes: 1, TotalBytes: 2}})
	lockedReport(a)
	lockedReport(a)
	// The backstop compares with the containers as observed, not as sent
	// without restart counts: an unchanged runtime sends nothing more.
	lists := rt.listCount()
	fake.Advance(backstopEvery)
	testwait.For(t, "the backstop to compare and re-arm", func() bool {
		return rt.listCount() == lists+1 && fake.Waiting() == 2
	})
	if a.watchSent.Load() != 0 || a.watchSkipped.Load() != 0 {
		t.Errorf("the backstop asked for a report (%d sent, %d skipped) though nothing changed",
			a.watchSent.Load(), a.watchSkipped.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(raw) != 2 || strings.Join(refused, ",") != "disks,restart_count" || !a.disksRefused || !a.exitRefused {
		t.Fatalf("%d reports arrived, refused %v, disksRefused %v, exitRefused %v; want 2, [disks restart_count], true, true",
			len(raw), refused, a.disksRefused, a.exitRefused)
	}
	for _, b := range raw {
		if !strings.Contains(b, `"sg-a-web"`) || !strings.Contains(b, `"exited"`) {
			t.Errorf("a report lacks the container: %s", b)
		}
	}
	if a.reportOK.Load() != 2 {
		t.Errorf("reportOK = %d, want 2", a.reportOK.Load())
	}
}

// A new agent's report to a new server carries the new fields only when
// set: a running container that never exited sends none of them.
func TestNewFieldsOmittedWhenZero(t *testing.T) {
	states := toStates([]runtime.Observed{{Name: "sg-a-web", State: runtime.StateRunning}}, noScrub)
	b, err := json.Marshal(api.Report{Containers: states})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"restart_count", "exit_code", "finished_at", "disks"} {
		if strings.Contains(string(b), f) {
			t.Errorf("%s sent at its zero value: %s", f, b)
		}
	}
}

// A wedged engine never stops Run's loop: the watcher lists the containers
// without the lock, and the agent still shuts down cleanly.
func TestWedgedEngineNeverStopsPolling(t *testing.T) {
	t.Run("the listing waits outside the lock", func(t *testing.T) {
		fs := newFakeServer(t)
		rt, changes := watchedRuntime()
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
		a.watchClock = clock.NewFake(watchStart)
		a.engineTimeout = time.Hour // only ctx ends the wedged call
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		changed := takeChanged(t, changes)
		testwait.For(t, "the first poll", func() bool { return fs.polls() >= 1 })
		rt.mu.Lock()
		rt.wedged = true
		lists := rt.lists
		rt.mu.Unlock()
		changed()
		testwait.For(t, "the watcher to wait on the engine", func() bool { return rt.listCount() > lists })
		polls := fs.polls()
		testwait.For(t, "Run's loop to keep polling", func() bool { return fs.polls() >= polls+5 })
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run = %v, want context.Canceled", err)
			}
		case <-time.After(testwait.Ceiling):
			t.Fatal("Run did not return after its ctx ended")
		}
	})

	t.Run("an engine that does not answer in time skips the report", func(t *testing.T) {
		fs := newFakeServer(t)
		rt, changes := watchedRuntime()
		rt.wedged = true
		var logMu sync.Mutex
		var logs []string
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
		a.engineTimeout = time.Millisecond
		a.Logf = func(format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			logs = append(logs, format)
		}
		fake := startWatch(t, a)
		changed := takeChanged(t, changes)
		changed()
		testwait.For(t, "the skipped report", func() bool { return a.watchSkipped.Load() == 1 })
		fake.Advance(watchDebounce)
		changed()
		testwait.For(t, "the second skipped report", func() bool { return a.watchSkipped.Load() == 2 })
		if n := fs.reportCount(); n != 0 || a.watchSent.Load() != 0 {
			t.Errorf("%d reports sent with the engine wedged, want 0", n)
		}
		logMu.Lock()
		defer logMu.Unlock()
		if len(logs) != 1 {
			t.Errorf("logged %q, want the wedged engine once", logs)
		}
	})
}

// Run's own report against a wedged engine: the listing gives up within
// engineTimeout, the report says containers_unknown, and the loop polls on.
func TestRunReportUnknownOnWedgedEngine(t *testing.T) {
	fs := newFakeServer(t)
	rt := &fakeRuntime{wedged: true}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.watchClock = clock.NewFake(watchStart)
	a.engineTimeout = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	testwait.For(t, "the key report", func() bool { return fs.reportCount() >= 1 })
	fs.mu.Lock()
	first := fs.reports[0]
	fs.mu.Unlock()
	if !first.ContainersUnknown || len(first.Containers) != 0 {
		t.Errorf("report with the engine wedged = unknown %v, %d containers; want unknown and none",
			first.ContainersUnknown, len(first.Containers))
	}
	polls := fs.polls()
	testwait.For(t, "Run's loop to keep polling", func() bool { return fs.polls() >= polls+3 })
}

// A listing made before an apply whose report failed, or while it ran,
// never goes out with the apply's generation: the watcher lists again under
// the lock.
func TestWatchRelistsAfterAnApply(t *testing.T) {
	for _, during := range []bool{false, true} {
		name := "listed before the apply"
		if during {
			name = "listed while the apply ran"
		}
		t.Run(name, func(t *testing.T) {
			fs := newFakeServer(t)
			rt, changes := watchedRuntime()
			rt.running = []runtime.Observed{{Name: "sg-a-old", State: runtime.StateRunning}}
			a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
			startWatch(t, a)
			changed := takeChanged(t, changes)
			change := func() {
				lists := rt.listCount()
				changed()
				testwait.For(t, "the watcher's listing", func() bool { return rt.listCount() == lists+1 })
			}

			a.mu.Lock() // Run's loop, applying
			if during {
				// The runtime's Apply is under way; it has not changed
				// the containers yet.
				rt.onApply = func(*model.Assignment) { change() }
			} else {
				change()
			}
			fs.mu.Lock()
			fs.failReports = 1 // the apply's own report does not arrive
			fs.mu.Unlock()
			a.apply(context.Background(), asg(2, "sg-a-new"))
			a.mu.Unlock()
			testwait.For(t, "the watcher's report", func() bool { return a.watchSent.Load() == 1 })
			raw := fs.rawReports()
			if len(raw) != 1 || !strings.Contains(raw[0], "sg-a-new") || strings.Contains(raw[0], "sg-a-old") {
				t.Errorf("reports %q, want one naming only the applied container", raw)
			}
		})
	}
}
