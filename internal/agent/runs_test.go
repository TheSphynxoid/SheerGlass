package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeRun is one run container of runRuntime.
type fakeRun struct {
	id        string
	env       map[string]string
	output    []byte // written by RunLogs (from the start, or after adoption)
	exit      int
	running   bool
	startedAt time.Time
	deadline  time.Time
	done      chan struct{} // closed when the container stops
}

// runRuntime is a fake Runtime whose run containers obey their command:
// ["print", text, code] writes text and exits with code; ["sleep"] runs
// until stopped (exit 143) or exit is called.
type runRuntime struct {
	fakeRuntime
	mu       sync.Mutex
	runs     map[string]*fakeRun
	starts   []string
	startEnv map[string]map[string]string // the env each run was started with
	stops    []string
	removes  []string
	startErr error
	waitErr  map[string]error // returned once by WaitRun
	cur, max int              // running containers now, at most
}

func newRunRuntime() *runRuntime {
	return &runRuntime{runs: map[string]*fakeRun{}, waitErr: map[string]error{}}
}

func (f *runRuntime) StartRun(_ context.Context, s runtime.RunSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, s.ID)
	if f.startEnv == nil {
		f.startEnv = map[string]map[string]string{}
	}
	f.startEnv[s.ID] = s.Container.Env
	if f.startErr != nil {
		return f.startErr
	}
	if _, ok := f.runs[s.ID]; ok {
		return fmt.Errorf("run %s: create: name already in use", s.ID)
	}
	r := &fakeRun{id: s.ID, env: s.Container.Env, running: true, startedAt: time.Now(), deadline: s.Deadline, done: make(chan struct{})}
	f.runs[s.ID] = r
	f.cur++
	f.max = max(f.max, f.cur)
	if cmd := s.Container.Cmd; len(cmd) == 3 && cmd[0] == "print" {
		r.output = []byte(cmd[1])
		code, _ := strconv.Atoi(cmd[2])
		f.exitLocked(r, code)
	}
	return nil
}

func (f *runRuntime) exitLocked(r *fakeRun, code int) {
	if !r.running {
		return
	}
	r.running, r.exit = false, code
	f.cur--
	close(r.done)
}

// exit ends a running run with code.
func (f *runRuntime) exit(id string, code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.runs[id]; ok {
		f.exitLocked(r, code)
	}
}

// adopt adds a run container that this agent did not start.
func (f *runRuntime) adopt(r *fakeRun) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r.done = make(chan struct{})
	if !r.running {
		close(r.done)
	} else {
		f.cur++
	}
	f.runs[r.id] = r
}

func (f *runRuntime) get(id string) (*fakeRun, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runs[id]
	return r, ok
}

func (f *runRuntime) RunLogs(ctx context.Context, id string, _ time.Time, w io.Writer) error {
	r, ok := f.get(id)
	if !ok {
		return fmt.Errorf("run %s: no such run container", id)
	}
	if _, err := w.Write(r.output); err != nil {
		return err
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *runRuntime) WaitRun(ctx context.Context, id string) (int, error) {
	f.mu.Lock()
	werr, ok := f.waitErr[id]
	delete(f.waitErr, id)
	if r, found := f.runs[id]; ok && found && errors.Is(werr, runtime.ErrNoRunContainer) {
		f.exitLocked(r, 137) // gone
		delete(f.runs, id)
	}
	f.mu.Unlock()
	if ok {
		return 0, werr
	}
	r, ok := f.get(id)
	if !ok {
		return 0, fmt.Errorf("run %s: no such run container", id)
	}
	select {
	case <-r.done:
		f.mu.Lock()
		defer f.mu.Unlock()
		return r.exit, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (f *runRuntime) StopRun(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops = append(f.stops, id)
	if r, ok := f.runs[id]; ok {
		f.exitLocked(r, 143)
	}
	return nil
}

func (f *runRuntime) RemoveRun(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removes = append(f.removes, id)
	if r, ok := f.runs[id]; ok {
		f.exitLocked(r, 137)
		delete(f.runs, id)
	}
	return nil
}

func (f *runRuntime) Runs(context.Context) ([]runtime.RunContainer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []runtime.RunContainer
	for _, r := range f.runs {
		out = append(out, runtime.RunContainer{ID: r.id, Running: r.running, ExitCode: r.exit, Deadline: r.deadline, StartedAt: r.startedAt})
	}
	return out, nil
}

func (f *runRuntime) calls() (starts, stops, removes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.starts...), append([]string(nil), f.stops...), append([]string(nil), f.removes...)
}

func (f *runRuntime) peak() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.max
}

// serverRun is a run as runServer knows it.
type serverRun struct {
	started  bool
	output   []byte
	offsets  []int64 // offsets of every output POST
	finish   *api.RunFinish
	finishes int
}

// runServer is a fake control plane for runs: assignments are never
// newer (a short long-poll), reports are accepted.
type runServer struct {
	mu      sync.Mutex
	srv     *httptest.Server
	queue   []api.NodeRun // handed out at the next fetch, once
	stops   map[string]bool
	runs    map[string]*serverRun
	unknown map[string]bool // answered 404
	refuse  map[string]bool // started answered 409
	// lose, when set, stores the next output chunk of that run but answers
	// 502, as if the answer was lost.
	lose       map[string]bool
	assignment *model.Assignment // served once
	maxes      []int             // the max of every fetch
	given      map[string]bool   // runs handed out by a fetch
	over       []string          // fetches that asked for more than the node's free slots
}

func newRunServer(t *testing.T) *runServer {
	s := &runServer{stops: map[string]bool{}, runs: map[string]*serverRun{}, unknown: map[string]bool{},
		refuse: map[string]bool{}, lose: map[string]bool{}, given: map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *runServer) run(id string) *serverRun {
	r, ok := s.runs[id]
	if !ok {
		r = &serverRun{}
		s.runs[id] = r
	}
	return r
}

func (s *runServer) handle(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/v1/nodes/n-1")
	switch {
	case p == "/assignment":
		s.mu.Lock()
		a := s.assignment
		s.assignment = nil
		s.mu.Unlock()
		if a != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(a)
			return
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNoContent)
	case p == "/report":
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	case p == "/runs" && r.Method == http.MethodGet:
		s.mu.Lock()
		n := len(s.queue)
		if v := r.URL.Query().Get("max"); v != "" {
			m, _ := strconv.Atoi(v)
			s.maxes = append(s.maxes, m)
			n = min(n, m)
			// Runs handed out and not finished still hold a slot on the
			// node: a fetch may not ask for more than the slots left.
			held := 0
			for id := range s.given {
				if rr, ok := s.runs[id]; !ok || rr.finish == nil {
					held++
				}
			}
			if m > 8-held {
				s.over = append(s.over, fmt.Sprintf("max %d with %d runs held", m, held))
			}
		}
		out := api.NodeRuns{Runs: s.queue[:n:n], Stops: []string{}}
		for _, r := range out.Runs {
			s.given[r.ID] = true
		}
		s.queue = s.queue[n:]
		for id := range s.stops {
			if rr, ok := s.runs[id]; !ok || rr.finish == nil {
				out.Stops = append(out.Stops, id)
			}
		}
		s.mu.Unlock()
		if out.Runs == nil {
			out.Runs = []api.NodeRun{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(p, "/runs/"):
		parts := strings.Split(strings.TrimPrefix(p, "/runs/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		id, what := parts[0], parts[1]
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.unknown[id] {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"no such run"}`))
			return
		}
		rr := s.run(id)
		switch what {
		case "started":
			if s.refuse[id] || rr.finish != nil {
				w.WriteHeader(http.StatusConflict)
				w.Write([]byte(`{"error":"run is not queued"}`))
				return
			}
			rr.started = true
			w.WriteHeader(http.StatusNoContent)
		case "output":
			off, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
			rr.offsets = append(rr.offsets, off)
			if off == int64(len(rr.output)) {
				rr.output = append(rr.output, body...)
			}
			if s.lose[id] && len(body) > 0 {
				delete(s.lose, id)
				w.WriteHeader(http.StatusBadGateway)
				w.Write([]byte(`{"error":"bad gateway"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(api.RunChunkResult{Total: int64(len(rr.output))})
		case "finish":
			rr.finishes++
			if rr.finish != nil {
				w.WriteHeader(http.StatusConflict)
				w.Write([]byte(`{"error":"already finished"}`))
				return
			}
			var f api.RunFinish
			json.Unmarshal(body, &f)
			rr.finish = &f
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func (s *runServer) add(runs ...api.NodeRun) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queue = append(s.queue, runs...)
}

func (s *runServer) stop(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stops[id] = true
}

// state returns a copy of run id's record.
func (s *runServer) state(id string) serverRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.runs[id]
	if !ok {
		return serverRun{}
	}
	c := *r
	c.output = append([]byte(nil), r.output...)
	c.offsets = append([]int64(nil), r.offsets...)
	if r.finish != nil {
		f := *r.finish
		c.finish = &f
	}
	return c
}

func (s *runServer) setOutput(id string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.run(id).output = b
}

func nodeRun(id string, cmd ...string) api.NodeRun {
	return api.NodeRun{
		ID: id,
		Container: model.Container{
			Name: "sg-shop_run_" + strings.TrimPrefix(id, "rn-"), Image: "shop@sha256:1",
			Env:    map[string]string{"DB_PASSWORD": "hunter2-secret"},
			Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelRun: id},
			Cmd:    cmd,
		},
		Deadline: time.Now().Add(time.Hour),
	}
}

// newRunAgent returns an agent against s and rt with short intervals and
// its log lines collected in lines.
func newRunAgent(t *testing.T, s *runServer, rt runtime.Runtime) (*Agent, func() []string) {
	a := newTestAgent(t, s.srv.URL, t.TempDir(), rt)
	a.runFlush = 5 * time.Millisecond
	var mu sync.Mutex
	var lines []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(f, args...))
	}
	return a, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), lines...)
	}
}

func finished(s *runServer, id string) func() bool {
	return func() bool { return s.state(id).finish != nil }
}

func removed(rt *runRuntime, id string) func() bool {
	return func() bool {
		_, _, rm := rt.calls()
		for _, r := range rm {
			if r == id {
				return true
			}
		}
		return false
	}
}

func both(cs ...func() bool) func() bool {
	return func() bool {
		for _, c := range cs {
			if !c() {
				return false
			}
		}
		return true
	}
}

func TestRunWorkerHappyPath(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	big := strings.Repeat("x", 150<<10) + "end\n"
	s.add(nodeRun("rn-01", "print", big, "3"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, both(finished(s, "rn-01"), removed(rt, "rn-01")))

	st := s.state("rn-01")
	if !st.started {
		t.Error("started was not posted")
	}
	if string(st.output) != big {
		t.Errorf("output: got %d bytes, want %d", len(st.output), len(big))
	}
	// Every chunk lands at the end of what was sent before it: offsets
	// start at 0, rise, and step by at most 64 KiB.
	prev := int64(-1)
	for i, off := range st.offsets {
		if (i == 0 && off != 0) || (i > 0 && (off <= prev || off-prev > 64<<10)) {
			t.Fatalf("offsets %v: not in order or a chunk over 64 KiB", st.offsets)
		}
		prev = off
	}
	if len(st.offsets) < 3 {
		t.Errorf("offsets %v: want chunks of at most 64 KiB", st.offsets)
	}
	f := st.finish
	if f.State != "failed" || f.ExitCode == nil || *f.ExitCode != 3 {
		t.Errorf("finish = %+v, want failed with exit code 3", f)
	}
	if st.finishes != 1 {
		t.Errorf("finish posted %d times", st.finishes)
	}
}

func TestRunWorkerSucceeds(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.add(nodeRun("rn-02", "print", "ok\n", "0"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, both(finished(s, "rn-02"), removed(rt, "rn-02")))
	if f := s.state("rn-02").finish; f.State != "succeeded" || f.ExitCode == nil || *f.ExitCode != 0 {
		t.Errorf("finish = %+v", f)
	}
}

// startAgent runs a until the test ends or the returned stop is called;
// stop cancels it and waits for Run to return.
func startAgent(t *testing.T, a *Agent) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// A running run is stopped once at its deadline and finished timed_out.
func TestRunWorkerTimeout(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	fake := clock.NewFake(time.Now())
	nr := nodeRun("rn-03", "sleep")
	nr.Deadline = fake.Now().Add(time.Minute)
	s.add(nr)
	a, _ := newRunAgent(t, s, rt)
	a.runClock = fake // retry back-offs are not stepped: a transport error would wait out the ceiling
	stop := startAgent(t, a)

	// The worker started the run and waits on its deadline: the only timer
	// on the clock until the deadline fires.
	fake.BlockUntil(1)
	if starts, stops, _ := rt.calls(); !slices.Equal(starts, []string{"rn-03"}) || len(stops) != 0 {
		t.Fatalf("before the deadline: starts %v, stops %v", starts, stops)
	}
	fake.Advance(time.Minute)
	testwait.For(t, "rn-03 finished and removed", both(finished(s, "rn-03"), removed(rt, "rn-03")))
	stop()

	if f := s.state("rn-03").finish; f.State != "timed_out" {
		t.Errorf("finish = %+v, want timed_out", f)
	}
	if _, stops, _ := rt.calls(); !slices.Equal(stops, []string{"rn-03"}) {
		t.Errorf("stops = %v, want rn-03 once", stops)
	}
}

// A run whose deadline passed before the worker got to it is finished
// timed_out without being started, and there is nothing to stop.
func TestRunWorkerDeadlineBeforeStart(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	fake := clock.NewFake(time.Now())
	nr := nodeRun("rn-0d", "sleep")
	nr.Deadline = fake.Now().Add(time.Minute)
	s.add(nr)
	fake.Advance(2 * time.Minute)
	a, _ := newRunAgent(t, s, rt)
	a.runClock = fake // retry back-offs are not stepped: a transport error would wait out the ceiling
	runFor(t, a, both(finished(s, "rn-0d"), removed(rt, "rn-0d")))

	f := s.state("rn-0d").finish
	if f.State != "timed_out" || !strings.Contains(f.Error, "before it could start") {
		t.Errorf("finish = %+v, want timed_out before it could start", f)
	}
	if starts, stops, _ := rt.calls(); len(starts) != 0 || len(stops) != 0 {
		t.Errorf("starts %v, stops %v: want none", starts, stops)
	}
}

func TestRunWorkerStopRequest(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.add(nodeRun("rn-04", "sleep"))
	a, _ := newRunAgent(t, s, rt)
	go func() {
		for !s.state("rn-04").started {
			if !pause(t) {
				return
			}
		}
		s.stop("rn-04")
	}()
	runFor(t, a, both(finished(s, "rn-04"), removed(rt, "rn-04")))
	if f := s.state("rn-04").finish; f.State != "stopped" {
		t.Errorf("finish = %+v, want stopped", f)
	}
}

// A run the control plane refuses at started (it was stopped meanwhile) is
// stopped and removed at once, and not finished.
func TestRunWorkerRefusedStartIsRemoved(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.refuse["rn-05"] = true
	s.add(nodeRun("rn-05", "sleep"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, removed(rt, "rn-05"))
	if _, stops, _ := rt.calls(); len(stops) == 0 {
		t.Error("the refused run was not stopped")
	}
	if st := s.state("rn-05"); st.finishes != 0 {
		t.Errorf("finish posted %d times", st.finishes)
	}
}

func TestRunWorkerAdoptsAfterRestart(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.setOutput("rn-06", []byte("before the restart\n"))
	rt.adopt(&fakeRun{id: "rn-06", running: true, startedAt: time.Now().Add(-time.Minute),
		deadline: time.Now().Add(time.Hour), output: []byte("after\n")})
	a, _ := newRunAgent(t, s, rt)
	go func() {
		for !strings.Contains(string(s.state("rn-06").output), "after") {
			if !pause(t) {
				return
			}
		}
		rt.exit("rn-06", 0)
	}()
	runFor(t, a, both(finished(s, "rn-06"), removed(rt, "rn-06")))
	st := s.state("rn-06")
	want := "before the restart\n[output may be missing while the agent restarted]\nafter\n"
	if string(st.output) != want {
		t.Errorf("output = %q, want %q", st.output, want)
	}
	if st.finish.State != "succeeded" {
		t.Errorf("finish = %+v", st.finish)
	}
	if starts, _, _ := rt.calls(); len(starts) != 0 {
		t.Errorf("StartRun called for %v", starts)
	}
}

// An adopted run's id is never started again, even if the control plane
// hands it out.
func TestRunWorkerNeverStartsAnAdoptedRun(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.adopt(&fakeRun{id: "rn-07", running: true, startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
	s.add(nodeRun("rn-07", "print", "x", "0"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.queue) == 0
	})
	if starts, _, _ := rt.calls(); len(starts) != 0 {
		t.Errorf("StartRun called for %v", starts)
	}
}

func TestRunWorkerFinishesExitedOrphan(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.adopt(&fakeRun{id: "rn-08", exit: 2, startedAt: time.Now().Add(-time.Minute), deadline: time.Now().Add(time.Hour)})
	rt.adopt(&fakeRun{id: "rn-09", deadline: time.Now().Add(time.Hour)}) // created, never started
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, both(finished(s, "rn-08"), finished(s, "rn-09"), removed(rt, "rn-08"), removed(rt, "rn-09")))
	if f := s.state("rn-08").finish; f.State != "failed" || f.ExitCode == nil || *f.ExitCode != 2 {
		t.Errorf("rn-08 finish = %+v", f)
	}
	if f := s.state("rn-09").finish; f.State != "failed" || !strings.Contains(f.Error, "never started") {
		t.Errorf("rn-09 finish = %+v, want failed: never started", f)
	}
}

func TestRunWorkerRemovesUnknownExpired(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.unknown["rn-0a"] = true
	s.unknown["rn-0b"] = true
	s.unknown["rn-0c"] = true
	// Exited, past its deadline plus 10 minutes: removed.
	rt.adopt(&fakeRun{id: "rn-0a", startedAt: time.Now().Add(-2 * time.Hour), deadline: time.Now().Add(-11 * time.Minute)})
	// Still running past it: stopped and removed.
	rt.adopt(&fakeRun{id: "rn-0b", running: true, startedAt: time.Now().Add(-2 * time.Hour), deadline: time.Now().Add(-11 * time.Minute)})
	// Unknown but not expired: kept.
	rt.adopt(&fakeRun{id: "rn-0c", startedAt: time.Now().Add(-time.Minute), deadline: time.Now().Add(time.Hour)})
	a, lines := newRunAgent(t, s, rt)
	kept := func() bool {
		return slices.ContainsFunc(lines(), func(l string) bool {
			return strings.Contains(l, "rn-0c") && strings.Contains(l, "container kept")
		})
	}
	// rn-0c's end is reported and answered 404 before Run stops, so the
	// check below sees its outcome rather than a goroutine not yet there.
	runFor(t, a, both(removed(rt, "rn-0a"), removed(rt, "rn-0b"), kept))
	// Stopped by its deadline and by the refused start: rn-0b only.
	if _, stops, _ := rt.calls(); len(stops) == 0 || slices.ContainsFunc(stops, func(id string) bool { return id != "rn-0b" }) {
		t.Errorf("stops = %v, want rn-0b only", stops)
	}
	if removed(rt, "rn-0c")() {
		t.Error("an unknown run before its deadline plus 10 minutes was removed")
	}
}

func TestRunWorkerConcurrencyCap(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	var ids []string
	for i := range 10 {
		id := fmt.Sprintf("rn-1%x", i)
		ids = append(ids, id)
		s.add(nodeRun(id, "sleep"))
	}
	a, _ := newRunAgent(t, s, rt)

	go func() {
		// Once 8 run and the agent has fetched while full, let them end
		// one by one. Waiting for that fetch, not for a delay, keeps the
		// test from depending on how fast the poll loop turns.
		for {
			starts, _, _ := rt.calls()
			s.mu.Lock()
			full := slices.Contains(s.maxes, 0)
			s.mu.Unlock()
			if len(starts) >= 8 && full {
				break
			}
			if !pause(t) {
				return
			}
		}
		for _, id := range ids {
			for {
				if _, ok := rt.get(id); ok {
					break
				}
				if !pause(t) {
					return
				}
			}
			rt.exit(id, 0)
		}
	}()
	var conds []func() bool
	for _, id := range ids {
		conds = append(conds, finished(s, id))
	}
	runFor(t, a, both(conds...))
	if p := rt.peak(); p != 8 {
		t.Errorf("at most %d runs at once, want 8", p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.maxes) == 0 || s.maxes[0] != 8 || !slices.Contains(s.maxes, 0) {
		t.Errorf("fetches asked for %v: want 8 first and 0 while full", s.maxes)
	}
	if len(s.over) > 0 {
		t.Errorf("a fetch asked for more than the free slots: %v", s.over)
	}
}

// A chunk the server stored but whose answer was lost is not stored
// twice: the agent resends at the same offset and takes the server's
// total.
func TestRunWorkerResyncsOffset(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.lose["rn-20"] = true
	out := strings.Repeat("a", 70<<10) + strings.Repeat("b", 10)
	s.add(nodeRun("rn-20", "print", out, "0"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, finished(s, "rn-20"))
	st := s.state("rn-20")
	if string(st.output) != out {
		t.Errorf("output: %d bytes, want %d once", len(st.output), len(out))
	}
	if len(st.offsets) < 2 || st.offsets[0] != 0 || st.offsets[1] != 0 {
		t.Errorf("offsets %v: want the lost chunk resent at 0", st.offsets)
	}
}

// The output buffer keeps at most 1 MiB while the server cannot take it;
// older bytes are dropped with a note.
func TestRunOutputDropsOldestWithANote(t *testing.T) {
	o := newRunOutput(true)
	o.Write([]byte("FIRST"))
	o.Write([]byte(strings.Repeat("y", runBufferCap)))
	o.Write([]byte("new"))
	b := drain(o)
	if len(b) > runBufferCap {
		t.Errorf("kept %d bytes, want at most %d", len(b), runBufferCap)
	}
	if !strings.HasPrefix(string(b), runDroppedNote) || strings.Count(string(b), runDroppedNote) != 1 {
		t.Errorf("want one note at the start, got %q...", b[:min(len(b), 80)])
	}
	if !strings.HasSuffix(string(b), "new") || strings.Contains(string(b), "FIRST") {
		t.Error("the oldest bytes were not the ones dropped")
	}
}

func TestAgentLogHasNoOutputOrEnv(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.add(nodeRun("rn-30", "print", "PRINTED-OUTPUT-xyz\n", "1"))
	a, lines := newRunAgent(t, s, rt)
	runFor(t, a, both(finished(s, "rn-30"), removed(rt, "rn-30")))

	// A start failure whose engine error echoes a value.
	s2 := newRunServer(t)
	rt2 := newRunRuntime()
	rt2.startErr = errors.New("run rn-31: create: bad value hunter2-secret")
	s2.add(nodeRun("rn-31", "print", "x", "0"))
	a2, lines2 := newRunAgent(t, s2, rt2)
	runFor(t, a2, finished(s2, "rn-31"))
	f := s2.state("rn-31").finish
	if f.State != "failed" || strings.Contains(f.Error, "hunter2-secret") || !strings.Contains(f.Error, "could not start") {
		t.Errorf("finish = %+v", f)
	}

	all := append(lines(), lines2()...)
	if len(all) == 0 {
		t.Fatal("no log lines")
	}
	logged := strings.Join(all, "\n")
	for _, bad := range []string{"PRINTED-OUTPUT", "hunter2-secret", "DB_PASSWORD"} {
		if strings.Contains(logged, bad) {
			t.Errorf("the agent log carries %q:\n%s", bad, logged)
		}
	}
	if !strings.Contains(logged, "rn-30") {
		t.Errorf("the agent log does not name the run:\n%s", logged)
	}
}

// An apply refused because a run holds a network is applied again once the
// run ends.
func TestRunEndReappliesHeldNetwork(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.applyErr = fmt.Errorf("network sg-shop-default: %w", runtime.ErrRunHoldsNetwork)
	s.assignment = asg(4, "sg-shop-web")
	s.add(nodeRun("rn-40", "sleep"))
	a, _ := newRunAgent(t, s, rt)
	go func() {
		for len(rt.appliedGens()) < 1 || !s.state("rn-40").started {
			if !pause(t) {
				return
			}
		}
		rt.fakeRuntime.mu.Lock()
		rt.applyErr = nil
		rt.fakeRuntime.mu.Unlock()
		rt.exit("rn-40", 0)
	}()
	runFor(t, a, func() bool { return finished(s, "rn-40")() && len(rt.appliedGens()) >= 2 })
	for _, g := range rt.appliedGens() {
		if g != 4 {
			t.Errorf("applied generations %v, want only 4", rt.appliedGens())
		}
	}
}

// An apply that held back only the app whose network a run is on (the
// others were applied) is applied again once the run ends.
func TestRunEndReappliesTheAppItHeld(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.held = map[string]string{"sg-shop-web": "container sg-shop-web: network sg-shop-default must be recreated (subnet changed) but run rn-42 uses it"}
	rt.runHolds = true
	s.assignment = asg(4, "sg-shop-web")
	s.add(nodeRun("rn-42", "sleep"))
	a, _ := newRunAgent(t, s, rt)
	go func() {
		for len(rt.appliedGens()) < 1 || !s.state("rn-42").started {
			if !pause(t) {
				return
			}
		}
		rt.fakeRuntime.mu.Lock()
		rt.held, rt.runHolds = nil, false
		rt.fakeRuntime.mu.Unlock()
		rt.exit("rn-42", 0)
	}()
	runFor(t, a, func() bool { return finished(s, "rn-42")() && len(rt.appliedGens()) >= 2 })
	for _, g := range rt.appliedGens() {
		if g != 4 {
			t.Errorf("applied generations %v, want only 4", rt.appliedGens())
		}
	}
}

// Without a held network, a run's end applies nothing.
func TestRunEndDoesNotReapply(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.assignment = asg(4, "sg-shop-web")
	s.add(nodeRun("rn-41", "print", "x", "0"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, both(finished(s, "rn-41"), removed(rt, "rn-41")))
	// Run has returned, so the run's goroutine has signalled its end. The
	// loop may have stopped before taking that signal: take it here, as
	// the loop's next turn would, so the end is always acted on.
	a.afterRunEnded(context.Background())
	if g := rt.appliedGens(); len(g) != 1 {
		t.Errorf("applied generations %v, want one apply", g)
	}
}

// drain takes every buffered byte, acknowledging each chunk.
func drain(o *runOutput) []byte {
	var b []byte
	for {
		c := o.take()
		if c == nil {
			return b
		}
		if len(c) > runChunk {
			panic("a chunk over runChunk")
		}
		b = append(b, c...)
		o.acked()
	}
}

// The chunk in flight counts against the cap, and Writes stay bounded.
func TestRunOutputBoundIncludesChunkInFlight(t *testing.T) {
	o := newRunOutput(true)
	o.Write([]byte(strings.Repeat("a", runChunk)))
	inflight := o.take() // not acknowledged: the server cannot be reached
	for range 40 {
		o.Write([]byte(strings.Repeat("b", 100<<10)))
		o.mu.Lock()
		used := o.size + o.inflight
		o.mu.Unlock()
		if used > runBufferCap {
			t.Fatalf("%d bytes held, cap %d", used, runBufferCap)
		}
	}
	o.Write([]byte("tail"))
	if len(inflight) != runChunk {
		t.Fatalf("chunk in flight %d bytes", len(inflight))
	}
	o.acked()
	rest := drain(o)
	if len(rest)+len(inflight) > runBufferCap || !strings.HasPrefix(string(rest), runDroppedNote) ||
		!strings.HasSuffix(string(rest), "tail") {
		t.Errorf("rest %d bytes, starts %q", len(rest), rest[:min(len(rest), 70)])
	}
}

// When the agent stops mid-run, the run goes on: nothing is stopped,
// removed or finished.
func TestRunWorkerAgentStopLeavesRunsRunning(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.add(nodeRun("rn-60", "sleep"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, func() bool { return s.state("rn-60").started })
	_, stops, removes := rt.calls()
	if len(stops) != 0 || len(removes) != 0 {
		t.Errorf("stops %v removes %v", stops, removes)
	}
	if r, ok := rt.get("rn-60"); !ok || !r.running {
		t.Error("the run did not outlive the agent")
	}
	if st := s.state("rn-60"); st.finishes != 0 {
		t.Errorf("finish posted %d times", st.finishes)
	}
}

// A run whose container disappears is finished as failed; a wait that
// fails otherwise leaves the container for the next adoption.
func TestRunWorkerWaitErrors(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.waitErr["rn-61"] = fmt.Errorf("run rn-61: wait: %w", runtime.ErrNoRunContainer)
	rt.waitErr["rn-62"] = errors.New("run rn-62: wait: engine unavailable")
	s.add(nodeRun("rn-61", "sleep"), nodeRun("rn-62", "sleep"))
	a, _ := newRunAgent(t, s, rt)
	go func() {
		// rn-62 is re-adopted after its failed wait; then it ends.
		for s.state("rn-62").finishes == 0 && !strings.Contains(string(s.state("rn-62").output), "may be missing") {
			if !pause(t) {
				return
			}
		}
		rt.exit("rn-62", 0)
	}()
	runFor(t, a, both(finished(s, "rn-61"), finished(s, "rn-62")))
	if f := s.state("rn-61").finish; f.State != "failed" || f.Error != "the run's container disappeared" {
		t.Errorf("rn-61 finish = %+v", f)
	}
	st := s.state("rn-62")
	if st.finish.State != "succeeded" || st.finishes != 1 {
		t.Errorf("rn-62 finish = %+v (%d)", st.finish, st.finishes)
	}
	if starts, _, _ := rt.calls(); len(starts) != 2 {
		t.Errorf("starts %v", starts)
	}
}

// A stop for a run the node has no container for finishes it as stopped.
func TestRunWorkerStopForARunNotOnTheNode(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.stop("rn-63")
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, finished(s, "rn-63"))
	if f := s.state("rn-63").finish; f.State != "stopped" || !strings.Contains(f.Error, "not found") {
		t.Errorf("finish = %+v", f)
	}
}

// When the server holds a different total than the agent expects, the
// chunk is sent again at the server's total.
func TestRunWorkerResendsAtServerTotal(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	s.setOutput("rn-64", []byte("12345"))
	s.add(nodeRun("rn-64", "print", "hello\n", "0"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, finished(s, "rn-64"))
	st := s.state("rn-64")
	if string(st.output) != "12345hello\n" {
		t.Errorf("output %q", st.output)
	}
	if len(st.offsets) < 2 || st.offsets[0] != 0 || st.offsets[1] != 5 {
		t.Errorf("offsets %v, want 0 then 5", st.offsets)
	}
}

// An adopted run is reported started, so a stop asked for afterwards
// reaches it; a refusal of that start stops and removes it.
func TestRunWorkerAdoptedRunReportsStarted(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.adopt(&fakeRun{id: "rn-65", running: true, startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
	rt.adopt(&fakeRun{id: "rn-66", running: true, startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
	s.refuse["rn-66"] = true
	a, _ := newRunAgent(t, s, rt)
	go func() {
		for !s.state("rn-65").started {
			if !pause(t) {
				return
			}
		}
		s.stop("rn-65")
	}()
	runFor(t, a, both(finished(s, "rn-65"), removed(rt, "rn-65"), removed(rt, "rn-66")))
	if f := s.state("rn-65").finish; f.State != "stopped" {
		t.Errorf("rn-65 finish = %+v", f)
	}
	if st := s.state("rn-66"); st.finishes != 0 {
		t.Errorf("rn-66 finished %d times", st.finishes)
	}
	_, stops, _ := rt.calls()
	if !slices.Contains(stops, "rn-66") {
		t.Errorf("stops %v: the refused adopted run was not stopped", stops)
	}
}

func TestExitedFinish(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Minute), now.Add(time.Hour)
	for _, c := range []struct {
		code     int
		deadline time.Time
		reason   string
		want     string
	}{
		{0, future, "", "succeeded"},
		{2, future, "", "failed"},
		{143, future, "", "failed"},
		{143, past, "", "timed_out"},
		{137, past, "", "timed_out"},
		{1, past, "", "failed"},
		{143, future, "stopped", "stopped"},
	} {
		f := exitedFinish(runtime.RunContainer{ID: "rn-1", ExitCode: c.code, StartedAt: past, Deadline: c.deadline}, c.reason, now)
		if f.State != c.want || f.ExitCode == nil || *f.ExitCode != c.code {
			t.Errorf("%+v: %+v", c, f)
		}
	}
}

// A run this agent stopped and then re-adopted is reported with the reason
// it was stopped for; reasons are forgotten once a run is given up.
func TestRunWorkerStopReasons(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	a, _ := newRunAgent(t, s, rt)
	w := newRunWorker(a)
	a.runs = w
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); w.wait() }()
	waitFor := func(cond func() bool) {
		t.Helper()
		testwait.For(t, "the run's condition", cond)
	}
	gone := func(id string) func() bool { return func() bool { return w.reason(id) == "" } }

	// Re-adopted running run, stopped earlier for its deadline: it exits 0
	// and is still reported timed_out.
	rt.adopt(&fakeRun{id: "rn-70", running: true, startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
	w.setReason("rn-70", runTimedOut)
	w.adopt(ctx, runtime.RunContainer{ID: "rn-70", Running: true, StartedAt: time.Now(), Deadline: time.Now().Add(time.Hour)})
	waitFor(func() bool { return s.state("rn-70").started })
	rt.exit("rn-70", 0)
	waitFor(finished(s, "rn-70"))
	if f := s.state("rn-70").finish; f.State != runTimedOut {
		t.Errorf("rn-70 finish = %+v, want timed_out", f)
	}
	waitFor(gone("rn-70"))

	// Refused start: forgotten.
	s.refuse["rn-71"] = true
	rt.adopt(&fakeRun{id: "rn-71", running: true, startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
	w.setReason("rn-71", runStopped)
	w.adopt(ctx, runtime.RunContainer{ID: "rn-71", Running: true, StartedAt: time.Now(), Deadline: time.Now().Add(time.Hour)})
	waitFor(removed(rt, "rn-71"))
	waitFor(gone("rn-71"))

	// Unknown, kept within the grace: forgotten too.
	s.unknown["rn-72"] = true
	rt.adopt(&fakeRun{id: "rn-72", startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
	w.setReason("rn-72", runStopped)
	w.adopt(ctx, runtime.RunContainer{ID: "rn-72", StartedAt: time.Now(), Deadline: time.Now().Add(time.Hour)})
	waitFor(gone("rn-72"))
	if removed(rt, "rn-72")() {
		t.Error("rn-72 removed within the grace")
	}
}

// pause waits a millisecond for a helper goroutine's poll; false once the
// test has ended, so a failed test leaves no poller behind.
func pause(t *testing.T) bool {
	select {
	case <-t.Context().Done():
		return false
	case <-time.After(time.Millisecond):
		return true
	}
}
