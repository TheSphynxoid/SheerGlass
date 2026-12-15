package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeRun is a run the fake server serves: its output, final record and
// the requests it received.
type fakeRun struct {
	mu      sync.Mutex
	started []api.RunRequest
	stopped int
	data    string // the output kept
	start   int64  // offset of data[0]
	done    bool
	info    api.RunInfo
	// hang makes an output request for from >= len(data) wait for the
	// client to go away instead of answering.
	hang bool
	hung atomic.Int32 // requests now waiting
	// chunks, when set, are served one per output poll, whatever from is.
	chunks   []string
	polls    int
	runFails int // GET /v1/runs/rn-1 answers 502 this many times first
}

func (fr *fakeRun) stops() int {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return fr.stopped
}

func intp(n int) *int { return &n }

func (h *harness) serveRuns(t *testing.T, fr *fakeRun) {
	t.Helper()
	h.mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Info{Registry: "registry.test/me", Domain: "example.test", Version: "test"})
	})
	h.mux.HandleFunc("POST /v1/apps/shop/runs", func(w http.ResponseWriter, r *http.Request) {
		var req api.RunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		fr.mu.Lock()
		fr.started = append(fr.started, req)
		fr.mu.Unlock()
		writeJSON(w, api.RunInfo{ID: "rn-1", App: "shop", Service: req.Service, State: "queued"})
	})
	h.mux.HandleFunc("GET /v1/apps/shop/runs", func(w http.ResponseWriter, r *http.Request) {
		fr.mu.Lock()
		defer fr.mu.Unlock()
		writeJSON(w, api.RunsResponse{Runs: []api.RunInfo{fr.info}})
	})
	h.mux.HandleFunc("GET /v1/runs/rn-1", func(w http.ResponseWriter, r *http.Request) {
		fr.mu.Lock()
		defer fr.mu.Unlock()
		if fr.runFails > 0 {
			fr.runFails--
			http.Error(w, `{"error":"bad gateway"}`, http.StatusBadGateway)
			return
		}
		writeJSON(w, fr.info)
	})
	h.mux.HandleFunc("POST /v1/runs/rn-1/stop", func(w http.ResponseWriter, r *http.Request) {
		fr.mu.Lock()
		fr.stopped++
		fr.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	h.mux.HandleFunc("GET /v1/runs/rn-1/output", func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
		fr.mu.Lock()
		if fr.chunks != nil {
			i := min(fr.polls, len(fr.chunks)-1)
			fr.polls++
			off := fr.start
			for _, c := range fr.chunks[:i] {
				off += int64(len(c))
			}
			out := api.RunOutput{Data: []byte(fr.chunks[i]), Start: off, Total: off + int64(len(fr.chunks[i])), Done: i == len(fr.chunks)-1}
			fr.mu.Unlock()
			writeJSON(w, out)
			return
		}
		total := fr.start + int64(len(fr.data))
		hang, done := fr.hang, fr.done
		out := api.RunOutput{Start: fr.start, Total: total, Done: done}
		if from < total {
			out.Start = max(from, fr.start)
			out.Data = []byte(fr.data[out.Start-fr.start:])
		} else {
			out.Start = total
		}
		fr.mu.Unlock()
		if hang && from >= total {
			fr.hung.Add(1)
			<-r.Context().Done()
			return
		}
		writeJSON(w, out)
	})
}

func finished(state string, code *int) api.RunInfo {
	return api.RunInfo{ID: "rn-1", App: "shop", Service: "api", State: state, ExitCode: code, Trigger: "manual"}
}

func TestRunFollowsAndExitsWithCode(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "hello\nworld\n", done: true, info: finished("failed", intp(3))}
	h.serveRuns(t, fr)
	code := h.run("run", "shop", "api", "--env", "A=b", "--secret", "TOKEN", "--timeout", "30m", "--", "ls", "-la")
	if code != 3 {
		t.Fatalf("exit %d, want 3; stderr %q", code, h.stderr.String())
	}
	if h.stdout.String() != "hello\nworld\n" {
		t.Errorf("stdout %q", h.stdout.String())
	}
	if strings.Contains(h.stderr.String(), "sheerglass:") {
		t.Errorf("an exit code is not an error message: %q", h.stderr.String())
	}
	got := fr.started[0]
	want := api.RunRequest{Service: "api", Command: []string{"ls", "-la"}, Env: map[string]string{"A": "b"},
		Secrets: []string{"TOKEN"}, Timeout: "30m"}
	if !slices.Equal(got.Command, want.Command) || got.Service != "api" || got.Env["A"] != "b" ||
		!slices.Equal(got.Secrets, want.Secrets) || got.Timeout != "30m" || got.Image != "" {
		t.Errorf("request %+v, want %+v", got, want)
	}
}

func TestRunSucceededExitsZero(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{data: "ok\n", done: true, info: finished("succeeded", intp(0))})
	if code := h.run("run", "shop", "api", "--", "true"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
}

func TestRunDetach(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{info: finished("running", nil)}
	h.serveRuns(t, fr)
	if code := h.run("run", "shop", "api", "--detach", "--", "sleep", "100"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
	out := h.stdout.String()
	if !strings.Contains(out, "rn-1") || !strings.Contains(out, "sheerglass runs logs rn-1 -f") {
		t.Errorf("stdout %q", out)
	}
	for _, r := range h.sent() {
		if strings.Contains(r, "/output") {
			t.Errorf("detach followed output: %s", r)
		}
	}
}

func TestRunBuildSendsDigestWithoutDeploy(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "x", done: true, info: finished("succeeded", intp(0))}
	h.serveRuns(t, fr)
	h.runner.head, h.runner.digests = testSHA, map[string]string{"registry.test/me/shop-api:abc1234": "sha256:feed"}
	dir := writeSpec(t, shopSpec)
	if code := h.run("run", "shop", "api", "--build", "--dir", dir, "--", "migrate"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
	if len(h.runner.builds) != 1 {
		t.Fatalf("builds %d, want 1 (only the run's service)", len(h.runner.builds))
	}
	if got := fr.started[0].Image; got != "registry.test/me/shop-api@sha256:feed" {
		t.Errorf("image %q", got)
	}
	for _, r := range h.sent() {
		if strings.Contains(r, "/deploy") {
			t.Errorf("run --build deployed: %s", r)
		}
	}
}

func TestRunBuildAndImageExclusive(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{})
	if code := h.run("run", "shop", "api", "--build", "--image", "x:1", "--", "true"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stderr.String(), "--build") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestRunCtrlCWithoutTerminalDetaches(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "partial\n", hang: true, info: finished("running", nil)}
	h.serveRuns(t, fr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for fr.hung.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	code := h.cli.Run(ctx, []string{"run", "shop", "api", "--", "sleep", "9"})
	if code != 130 {
		t.Fatalf("exit %d, want 130; stderr %q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "the run goes on: sheerglass runs logs rn-1 -f") {
		t.Errorf("stderr %q", h.stderr.String())
	}
	if fr.stops() != 0 {
		t.Error("the run was stopped without asking")
	}
	if h.stdout.String() != "partial\n" {
		t.Errorf("stdout %q", h.stdout.String())
	}
}

func TestRunCtrlCYesStops(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "partial\n", hang: true, info: finished("running", nil)}
	h.serveRuns(t, fr)
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	defer func() { stdinIsTerminal = old }()
	h.cli.Stdin = strings.NewReader("y\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for fr.hung.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	code := h.cli.Run(ctx, []string{"run", "shop", "api", "--", "sleep", "9"})
	if code != 130 {
		t.Fatalf("exit %d, want 130; stderr %q", code, h.stderr.String())
	}
	if fr.stops() != 1 {
		t.Errorf("stops %d, want 1", fr.stops())
	}
	if !strings.Contains(h.stderr.String(), "stop the run? [y/N]") || !strings.Contains(h.stderr.String(), "stopping run rn-1") {
		t.Errorf("stderr %q", h.stderr.String())
	}
	if strings.Contains(h.stderr.String(), "the run goes on") {
		t.Errorf("a stopped run does not go on: %q", h.stderr.String())
	}
	if h.stdout.String() != "partial\n" {
		t.Errorf("stdout %q", h.stdout.String())
	}
}

func TestRunCtrlCNoDetaches(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "partial\n", hang: true, info: finished("running", nil)}
	h.serveRuns(t, fr)
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	defer func() { stdinIsTerminal = old }()
	h.cli.Stdin = strings.NewReader("n\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for fr.hung.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	code := h.cli.Run(ctx, []string{"run", "shop", "api", "--", "sleep", "9"})
	if code != 130 || fr.stops() != 0 {
		t.Fatalf("exit %d stops %d", code, fr.stops())
	}
	if !strings.Contains(h.stderr.String(), "the run goes on") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestRunCtrlCAtThePromptDetaches(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "partial\n", hang: true, info: finished("running", nil)}
	h.serveRuns(t, fr)
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	defer func() { stdinIsTerminal = old }()
	stdin, w := io.Pipe() // nothing is ever typed
	defer w.Close()
	h.cli.Stdin = stdin
	var released atomic.Bool
	oldIntr := promptInterrupt
	promptInterrupt = func() (<-chan os.Signal, func()) {
		ch := make(chan os.Signal, 1)
		ch <- os.Interrupt // the second Ctrl-C, at the prompt
		return ch, func() { released.Store(true) }
	}
	defer func() { promptInterrupt = oldIntr }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for fr.hung.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	done := make(chan int, 1)
	go func() { done <- h.cli.Run(ctx, []string{"run", "shop", "api", "--", "sleep", "9"}) }()
	var code int
	select {
	case code = <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("a Ctrl-C at the prompt did not end run")
	}
	if code != 130 || fr.stops() != 0 {
		t.Fatalf("exit %d stops %d, want 130 and no stop", code, fr.stops())
	}
	if !strings.Contains(h.stderr.String(), "stop the run? [y/N]") || !strings.Contains(h.stderr.String(), "the run goes on: sheerglass runs logs rn-1 -f") {
		t.Errorf("stderr %q", h.stderr.String())
	}
	if !released.Load() {
		t.Error("the prompt kept catching Ctrl-C")
	}
}

func TestRunStartThatMayHaveQueuedSaysWhereToLook(t *testing.T) {
	const envValue = "start-env-plain-value"
	for _, c := range []struct {
		name   string
		status int
		hang   bool
		hint   bool
	}{
		{"server failure", http.StatusBadGateway, false, true},
		{"timeout", 0, true, true},
		{"refused", http.StatusBadRequest, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			if c.hang {
				// Only the hung start waits out the call's bound; the
				// others answer, and a short bound could cut a slow answer.
				h.cli.RunCall = 100 * time.Millisecond
			}
			release := make(chan struct{})
			t.Cleanup(func() { close(release) }) // before the server closes
			h.mux.HandleFunc("POST /v1/apps/shop/runs", func(w http.ResponseWriter, r *http.Request) {
				if c.hang {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				http.Error(w, `{"error":"no"}`, c.status)
			})
			code := h.run("run", "shop", "api", "--env", "FOO="+envValue, "--", "true")
			if code != 1 {
				t.Fatalf("exit %d", code)
			}
			hint := strings.Contains(h.stderr.String(), "the run may have been queued: sheerglass runs shop")
			if hint != c.hint {
				t.Errorf("hint shown %v, want %v; stderr %q", hint, c.hint, h.stderr.String())
			}
			if strings.Contains(h.stderr.String(), envValue) || strings.Contains(h.stdout.String(), envValue) {
				t.Errorf("an env value was printed: %q", h.stderr.String())
			}
		})
	}
}

func TestRunLostConnectionDetaches(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{info: finished("running", nil)})
	h.cli.RunRetry = 50 * time.Millisecond
	h.mux = http.NewServeMux() // every later request is a 502
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writeJSON(w, api.RunInfo{ID: "rn-1", State: "queued"})
			return
		}
		http.Error(w, `{"error":"bad gateway"}`, http.StatusBadGateway)
	})
	code := h.run("run", "shop", "api", "--", "true")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "the run goes on: sheerglass runs logs rn-1 -f") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestRunTimedOutExits124(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{data: "slow\n", done: true, info: finished("timed_out", nil)})
	if code := h.run("run", "shop", "api", "--", "sleep", "9"); code != 124 {
		t.Fatalf("exit %d, want 124", code)
	}
}

func TestRunStoppedExits130(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{done: true, info: finished("stopped", nil)})
	if code := h.run("run", "shop", "api", "--", "sleep", "9"); code != 130 {
		t.Fatalf("exit %d, want 130", code)
	}
}

func TestRunFailedStartExits1(t *testing.T) {
	h := newHarness(t)
	info := finished("failed", nil)
	info.Error = "image not found"
	h.serveRuns(t, &fakeRun{done: true, info: info})
	if code := h.run("run", "shop", "api", "--", "x"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stderr.String(), "image not found") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestRunsListShowLogsStop(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	end := now.Add(90 * time.Second)
	info := finished("failed", intp(2))
	info.Job, info.Trigger = "nightly", "schedule"
	info.StartedAt, info.FinishedAt = &now, &end
	info.EnvNames, info.SecretNames = []string{"A"}, []string{"TOKEN"}
	info.Command = []string{"echo", "hi"}
	fr := &fakeRun{data: "line\n", done: true, info: info}
	h.serveRuns(t, fr)

	if code := h.run("runs", "shop"); code != 0 {
		t.Fatalf("runs: exit %d; stderr %q", code, h.stderr.String())
	}
	for _, want := range []string{"ID", "STATE", "EXIT", "SERVICE", "JOB", "TRIGGER", "STARTED", "DURATION", "rn-1", "failed", "nightly", "schedule", "1m30s"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("runs output lacks %q: %q", want, h.stdout.String())
		}
	}
	h.stdout.Reset()
	if code := h.run("runs", "show", "rn-1"); code != 0 {
		t.Fatalf("show: exit %d; stderr %q", code, h.stderr.String())
	}
	for _, want := range []string{"rn-1", "A", "TOKEN", "echo hi"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("show lacks %q: %q", want, h.stdout.String())
		}
	}
	h.stdout.Reset()
	if code := h.run("runs", "logs", "rn-1"); code != 0 || h.stdout.String() != "line\n" {
		t.Fatalf("logs: exit %d out %q", code, h.stdout.String())
	}
	// stop asks unless --yes; without a terminal it does nothing.
	if code := h.run("runs", "stop", "rn-1"); code != 1 || fr.stops() != 0 {
		t.Errorf("stop without --yes: exit %d stops %d", code, fr.stops())
	}
	if code := h.run("runs", "stop", "rn-1", "--yes"); code != 0 || fr.stops() != 1 {
		t.Errorf("stop --yes: exit %d stops %d", code, fr.stops())
	}
}

func TestRunsListJobFilter(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{info: finished("succeeded", intp(0))})
	if code := h.run("runs", "shop", "--job", "nightly"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !slices.Contains(h.sent(), "GET /v1/apps/shop/runs?job=nightly") {
		t.Errorf("sent %v", h.sent())
	}
}

func TestRunsLogsTruncatedNote(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{data: "tail\n", start: 1000, done: true, info: finished("succeeded", intp(0))})
	if code := h.run("runs", "logs", "rn-1"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := h.stdout.String(); got != "[earlier output not kept]\ntail\n" {
		t.Errorf("stdout %q", got)
	}
}

func TestRunsLogsFollow(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{data: "all\n", done: true, info: finished("failed", intp(4))})
	if code := h.run("runs", "logs", "rn-1", "-f"); code != 0 {
		t.Fatalf("exit %d, want 0 (logs reports no exit code)", code)
	}
	if h.stdout.String() != "all\n" {
		t.Errorf("stdout %q", h.stdout.String())
	}
}

func TestRunArgsAfterDashDash(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{done: true, info: finished("succeeded", intp(0))}
	h.serveRuns(t, fr)
	if code := h.run("run", "shop", "api", "--detach", "--", "tool", "--detach", "--env", "X=1", "-f"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
	if got := fr.started[0]; !slices.Equal(got.Command, []string{"tool", "--detach", "--env", "X=1", "-f"}) || len(got.Env) != 0 {
		t.Errorf("request %+v", got)
	}
}

func TestRunNeedsDashDash(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{})
	if code := h.run("run", "shop", "api", "ls"); code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
	if !strings.Contains(h.stderr.String(), "usage: sheerglass run") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestRunEnvFlagParsing(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{done: true, info: finished("succeeded", intp(0))}
	h.serveRuns(t, fr)
	if code := h.run("run", "shop", "api", "--env", "hunter2secret", "--", "x"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stderr.String(), "--env needs NAME=value") || strings.Contains(h.stderr.String(), "hunter2secret") {
		t.Errorf("stderr %q", h.stderr.String())
	}
	if len(fr.started) != 0 {
		t.Error("a run started with a bad --env")
	}
	h.stderr.Reset()
	if code := h.run("run", "shop", "api", "--env", "A=x=y", "--env", "E=", "--", "x"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
	if got := fr.started[0].Env; got["A"] != "x=y" || got["E"] != "" || len(got) != 2 {
		t.Errorf("env %v", got)
	}
}

func TestRunJobFlag(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{data: "nightly done\n", done: true, info: finished("failed", intp(4))}
	h.serveRuns(t, fr)
	var jobs atomic.Int32
	h.mux.HandleFunc("POST /v1/apps/shop/jobs/nightly/run", func(w http.ResponseWriter, r *http.Request) {
		jobs.Add(1)
		writeJSON(w, api.RunInfo{ID: "rn-1", App: "shop", Service: "api", Job: "nightly", Trigger: "job", State: "queued"})
	})
	// It follows the run and exits with its code.
	if code := h.run("run", "shop", "--job", "nightly"); code != 4 {
		t.Fatalf("exit %d, want 4; stderr %q", code, h.stderr.String())
	}
	if h.stdout.String() != "nightly done\n" || jobs.Load() != 1 || len(fr.started) != 0 {
		t.Errorf("stdout %q, job runs %d, plain runs %d", h.stdout.String(), jobs.Load(), len(fr.started))
	}

	// --detach prints the id and leaves it.
	h = newHarness(t)
	h.serveRuns(t, &fakeRun{info: finished("running", nil)})
	h.mux.HandleFunc("POST /v1/apps/shop/jobs/nightly/run", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.RunInfo{ID: "rn-1", App: "shop", Service: "api", Job: "nightly", State: "queued"})
	})
	if code := h.run("run", "shop", "--job", "nightly", "--detach"); code != 0 {
		t.Fatalf("detach: exit %d; stderr %q", code, h.stderr.String())
	}
	if out := h.stdout.String(); !strings.Contains(out, "rn-1") || !strings.Contains(out, "sheerglass runs logs rn-1 -f") {
		t.Errorf("detach stdout %q", out)
	}

	// A job takes its command, env, secrets and timeout from the spec.
	for _, args := range [][]string{
		{"run", "shop", "--job", "nightly", "--", "ls"},
		{"run", "shop", "api", "--job", "nightly"},
		{"run", "shop", "--job", "nightly", "--env", "A=b"},
		{"run", "shop", "--job", "nightly", "--secret", "T"},
		{"run", "shop", "--job", "nightly", "--timeout", "1m"},
		{"run", "shop", "--job", "nightly", "--image", "x"},
		{"run", "shop", "--job", "nightly", "--build"},
	} {
		h := newHarness(t)
		if code := h.run(args...); code != 1 || !strings.Contains(h.stderr.String(), "come from its spec") {
			t.Errorf("%v: exit %d, stderr %q", args, code, h.stderr.String())
		}
		if len(h.sent()) != 0 {
			t.Errorf("%v: sent %v", args, h.sent())
		}
	}
}

func TestExitErrorIsNotPrinted(t *testing.T) {
	h := newHarness(t)
	h.cli.Stderr = h.stderr
	c := &CLI{Stdout: h.stdout, Stderr: h.stderr}
	if code := c.exitCode(ExitError{Code: 7}); code != 7 || h.stderr.Len() != 0 {
		t.Errorf("code %d stderr %q", code, h.stderr.String())
	}
}

func TestRunHungOutputCallTimesOutThenDetaches(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{hang: true, info: finished("running", nil)}
	h.serveRuns(t, fr)
	// Both bounds are on real time: each call's is a context timeout, which
	// a fake clock cannot drive without reshaping the follow (a follow-up),
	// and the retry window is time.Since. The call's bound also covers the
	// run's start, which must answer within it (3 s), and the first hung
	// call must end within the retry window for a second one to follow
	// (it ends at 3 s, against 8 s): margins of seconds, not milliseconds.
	h.cli.RunCall, h.cli.RunRetry = 3*time.Second, 8*time.Second
	done := make(chan int, 1)
	go func() { done <- h.run("run", "shop", "api", "--", "x") }()
	select {
	case code := <-done:
		if code != 1 {
			t.Errorf("exit %d, want 1", code)
		}
	case <-time.After(2 * testwait.Ceiling): // past the 9 s the windows take
		t.Fatal("a hung output call was never given up on")
	}
	if fr.hung.Load() < 2 {
		t.Errorf("hung calls %d: the timeout did not lead to a retry", fr.hung.Load())
	}
	if !strings.Contains(h.stderr.String(), "the run goes on: sheerglass runs logs rn-1 -f") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestRunOutputAcrossPollsWithStartNotePrintedOnce(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{chunks: []string{"aa", "bb", "cc"}, start: 1000, info: finished("succeeded", intp(0))})
	if code := h.run("run", "shop", "api", "--", "x"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
	if got := h.stdout.String(); got != "[earlier output not kept]\naabbcc" {
		t.Errorf("stdout %q", got)
	}
}

func TestRunFinalRecordIsRetried(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{data: "x", done: true, runFails: 2, info: finished("failed", intp(5))})
	if code := h.run("run", "shop", "api", "--", "x"); code != 5 {
		t.Fatalf("exit %d, want 5; stderr %q", code, h.stderr.String())
	}
}

func TestRunRefusesStrayWordsBeforeDashDash(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{}
	h.serveRuns(t, fr)
	if code := h.run("run", "shop", "api", "stray", "--", "x"); code != exitUsage || len(fr.started) != 0 {
		t.Fatalf("exit %d, started %d", code, len(fr.started))
	}
}

func TestRunDashDashAsFlagValueIsNotTheSeparator(t *testing.T) {
	h := newHarness(t)
	fr := &fakeRun{done: true, info: finished("succeeded", intp(0))}
	h.serveRuns(t, fr)
	// "--" is --env's value (refused, not echoed); it must not start the command.
	if code := h.run("run", "shop", "api", "--env", "--", "x"); code != exitUsage || len(fr.started) != 0 {
		t.Fatalf("exit %d, started %d", code, len(fr.started))
	}
}

// A follow asks from the answer's next offset when it has one (an agent's
// redacted read), not from start plus the length of its data.
func TestRunsLogsFollowsNext(t *testing.T) {
	h := newHarness(t)
	var froms []string
	h.mux.HandleFunc("GET /v1/runs/rn-1/output", func(w http.ResponseWriter, r *http.Request) {
		from := r.URL.Query().Get("from")
		froms = append(froms, from)
		switch from {
		case "0":
			writeJSON(w, api.RunOutput{Data: []byte("TOKEN=[redacted]"), Start: 0, Total: 30, Next: 26})
		case "26":
			writeJSON(w, api.RunOutput{Data: []byte(" ok\n"), Start: 26, Total: 30, Next: 30, Done: true})
		default:
			t.Errorf("asked from %s", from)
			writeJSON(w, api.RunOutput{Start: 30, Total: 30, Done: true})
		}
	})
	h.mux.HandleFunc("GET /v1/runs/rn-1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, finished("succeeded", intp(0)))
	})
	if code := h.run("runs", "logs", "-f", "rn-1"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, h.stderr.String())
	}
	if got := h.stdout.String(); got != "TOKEN=[redacted] ok\n" || strings.Contains(got, "not kept") {
		t.Errorf("stdout %q, froms %v", got, froms)
	}
}
