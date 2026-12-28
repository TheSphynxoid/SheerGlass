package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeRuntime records applies; running is what Running reports.
type fakeRuntime struct {
	mu         sync.Mutex
	applied    []int64 // generations passed to Apply
	running    []runtime.Observed
	applyErr   error
	runningErr error
	onApply    func(a *model.Assignment)
	logs       map[string][]string // ContainerLogs: container name -> text written
	block      chan struct{}       // if set, ContainerLogs waits for it to close
	readNames  []string            // containers ContainerLogs was asked for

	followEnd   map[string]chan struct{} // FollowLogs ends (nil) when its container's channel closes
	followNames []string                 // containers FollowLogs was asked for
	followSince map[string]time.Time     // the since FollowLogs was last given, by container
	lists       int                      // calls of Running

	// watch, when set, is Watch; unset, Watch blocks until ctx ends.
	// disks is what Disks returns.
	watch func(ctx context.Context, changed func()) error
	disks []runtime.Disk
	// conflicts is what Apply reports of the networks (nil: not read).
	conflicts []runtime.NetworkConflict
	// wedged makes Running wait for its ctx, as a hung engine does.
	wedged bool
	// images is what Images returns; untag, when set, is UntagImage.
	images []runtime.Image
	untag  func(ctx context.Context, id, ref string) (bool, error)
	// uses is the image uses Apply reports.
	uses []runtime.ImageUse
	// held is the containers Apply holds back, with why (Report.Held): it
	// observes them with that error, as the driver does.
	held map[string]string
	// runHolds is what Apply reports as Report.RunHolds.
	runHolds bool
	// wake is what Wake returns (runtime.Waker): nil never fires.
	wake chan struct{}
}

func (f *fakeRuntime) Wake() <-chan struct{} { return f.wake }

// BoundVolumeDirs: no container of the fake binds a volume.
func (f *fakeRuntime) BoundVolumeDirs(context.Context) ([]string, error) { return nil, nil }

func (f *fakeRuntime) Images(context.Context) ([]runtime.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.Image(nil), f.images...), nil
}

func (f *fakeRuntime) UntagImage(ctx context.Context, id, ref string) (bool, error) {
	if f.untag != nil {
		return f.untag(ctx, id, ref)
	}
	return false, runtime.ErrImageKept
}

func (f *fakeRuntime) Watch(ctx context.Context, changed func()) error {
	f.mu.Lock()
	w := f.watch
	f.mu.Unlock()
	if w != nil {
		return w(ctx, changed)
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeRuntime) Disks(context.Context) ([]runtime.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.Disk(nil), f.disks...), nil
}

func (f *fakeRuntime) Apply(_ context.Context, a *model.Assignment) (runtime.Report, error) {
	if f.onApply != nil {
		f.onApply(a)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, a.Generation)
	if f.applyErr != nil {
		// As the driver does: what runs is observed after a failure too.
		return runtime.Report{Containers: append([]runtime.Observed(nil), f.running...)}, f.applyErr
	}
	f.running = nil
	for _, c := range a.Containers {
		f.running = append(f.running, runtime.Observed{Name: c.Name, State: runtime.StateRunning, ConfigHash: c.ConfigHash})
	}
	obs := slices.Clone(f.running)
	for i := range obs {
		if why, ok := f.held[obs[i].Name]; ok {
			obs[i].Error = why
		}
	}
	return runtime.Report{Containers: obs, Images: f.uses, NetworkConflicts: f.conflicts, Held: f.held, RunHolds: f.runHolds}, nil
}

func (f *fakeRuntime) Exec(context.Context, string, []string, io.Writer) error { return nil }

func (f *fakeRuntime) ExecInput(_ context.Context, _ string, _ []string, stdin io.Reader, _ io.Writer) error {
	_, err := io.Copy(io.Discard, stdin)
	return err
}

func (f *fakeRuntime) ExportFrom(context.Context, string, []string, io.Writer) error { return nil }

func (f *fakeRuntime) StartRun(context.Context, runtime.RunSpec) error { return nil }

func (f *fakeRuntime) RunLogs(context.Context, string, time.Time, io.Writer) error { return nil }

// ContainerLogs writes the configured text of container name, or reports
// runtime.ErrNoContainer for a name not in f.logs.
func (f *fakeRuntime) ContainerLogs(ctx context.Context, name string, _ time.Time, w io.Writer) error {
	f.mu.Lock()
	lines, ok := f.logs[name]
	f.readNames = append(f.readNames, name)
	block := f.block
	f.mu.Unlock()
	if !ok {
		return fmt.Errorf("container %s: %w", name, runtime.ErrNoContainer)
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	for _, l := range lines {
		if _, err := io.WriteString(w, l); err != nil {
			return err
		}
	}
	return nil
}

// FollowLogs writes the configured text of container name, then waits until
// ctx ends or f.followEnd[name] is closed. A name not in f.logs reports
// runtime.ErrNoContainer.
func (f *fakeRuntime) FollowLogs(ctx context.Context, name string, since time.Time, w io.Writer) error {
	f.mu.Lock()
	lines, ok := f.logs[name]
	f.followNames = append(f.followNames, name)
	if f.followSince == nil {
		f.followSince = map[string]time.Time{}
	}
	f.followSince[name] = since
	end := f.followEnd[name]
	f.mu.Unlock()
	if !ok {
		return fmt.Errorf("container %s: %w", name, runtime.ErrNoContainer)
	}
	for _, l := range lines {
		if _, err := io.WriteString(w, l); err != nil {
			return err
		}
	}
	select {
	case <-end:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *fakeRuntime) WaitRun(context.Context, string) (int, error) { return 0, nil }

func (f *fakeRuntime) StopRun(context.Context, string) error { return nil }

func (f *fakeRuntime) RemoveRun(context.Context, string) error { return nil }

func (f *fakeRuntime) Runs(context.Context) ([]runtime.RunContainer, error) { return nil, nil }

func (f *fakeRuntime) Running(ctx context.Context) ([]runtime.Observed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	if f.wedged {
		// A wedged engine: the call returns only when ctx ends.
		f.mu.Unlock()
		<-ctx.Done()
		f.mu.Lock()
		return nil, ctx.Err()
	}
	if f.runningErr != nil {
		return nil, f.runningErr
	}
	return append([]runtime.Observed(nil), f.running...), nil
}

func (f *fakeRuntime) appliedGens() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.applied...)
}

// fakeServer serves queued assignments (each once, if newer than ?after)
// and records reports.
// rawReports returns a copy of the raw report bodies, taken under the lock:
// a handler may still be appending when a test reads.
func (fs *fakeServer) rawReports() []string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return append([]string(nil), fs.raw...)
}

type fakeServer struct {
	mu      sync.Mutex
	queue   []*model.Assignment
	reports []api.Report
	raw     []string
	afters  []int64
	pollAt  []time.Time // when each poll arrived
	srv     *httptest.Server
	// always, if set, is served on every poll (like a server whose stored
	// generation stays above after).
	always *model.Assignment
	// respectAfter makes always be served only when newer than ?after, as
	// the real server does.
	respectAfter bool
	// backupReqs are served to every backup-requests poll; results
	// collects posted backup results.
	backupReqs []api.BackupRequest
	reqPolls   int
	results    []api.BackupResult
	imports    []api.ImportResult
	// hangReport makes report requests hang until the client gives up.
	hangReport bool
	// target is the version every poll answer asks the agent to follow;
	// versions collects the version each poll sent.
	target   string
	versions []string
	// queries collects the raw query of every poll; challenge, if set, is
	// the sealed key challenge every poll answer carries; refuseKey makes
	// a report that carries a public key answer 400 (no proof).
	queries     []string
	failReports int    // the next this many reports answer 500 and are not recorded
	keyedPoll   []bool // per poll: had a report with a public key arrived before it
	challenge   string
	refuseKey   bool
	// noKeyField makes a report that carries a key answer 400 "unknown
	// field", as a server from before node keys does.
	noKeyField bool
	// hangPoll makes a poll with nothing to serve wait until the client
	// gives up, as a real long poll does.
	hangPoll bool
}

func (fs *fakeServer) reportCount() int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return len(fs.reports)
}

// wantPollGapsAtLeast fails unless every two polls were at least d apart.
func (fs *fakeServer) wantPollGapsAtLeast(t *testing.T, d time.Duration) {
	t.Helper()
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for i := 1; i < len(fs.pollAt); i++ {
		if gap := fs.pollAt[i].Sub(fs.pollAt[i-1]); gap < d {
			t.Errorf("polls %d and %d were %s apart, want a back-off of at least %s", i-1, i, gap, d)
		}
	}
}

func newFakeServer(t *testing.T, as ...*model.Assignment) *fakeServer {
	fs := &fakeServer{queue: as}
	fs.srv = httptest.NewServer(http.HandlerFunc(fs.handle))
	t.Cleanup(fs.srv.Close)
	return fs
}

func (fs *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/assignment"):
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		fs.mu.Lock()
		fs.afters = append(fs.afters, after)
		fs.pollAt = append(fs.pollAt, time.Now())
		fs.versions = append(fs.versions, r.URL.Query().Get("version"))
		fs.queries = append(fs.queries, r.URL.RawQuery)
		keyed := false
		for _, rp := range fs.reports {
			keyed = keyed || rp.PublicKey != ""
		}
		fs.keyedPoll = append(fs.keyedPoll, keyed)
		if fs.challenge != "" {
			w.Header().Set(api.KeyChallengeHeader, fs.challenge)
		}
		if fs.target != "" {
			w.Header().Set(api.TargetVersionHeader, fs.target)
		}
		var next *model.Assignment
		if len(fs.queue) > 0 {
			next, fs.queue = fs.queue[0], fs.queue[1:]
		} else if fs.always != nil && !(fs.respectAfter && fs.always.Generation <= after) {
			next = fs.always
		}
		hang := fs.hangPoll
		fs.mu.Unlock()
		if next == nil {
			if hang {
				<-r.Context().Done()
				return
			}
			select { // a short long-poll
			case <-time.After(20 * time.Millisecond):
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(next)
	case strings.HasSuffix(r.URL.Path, "/report"):
		b, _ := io.ReadAll(r.Body) // read first: then a client hang-up cancels r.Context()
		if fs.hangReport {
			<-r.Context().Done()
			return
		}
		var rep api.Report
		json.Unmarshal(b, &rep)
		fs.mu.Lock()
		if fs.failReports > 0 {
			fs.failReports--
			fs.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fs.reports = append(fs.reports, rep)
		fs.raw = append(fs.raw, string(b))
		refuse := fs.refuseKey && rep.PublicKey != ""
		oldServer := fs.noKeyField && rep.PublicKey != ""
		fs.mu.Unlock()
		if oldServer {
			http.Error(w, `{"error":"bad request body: json: unknown field \"public_key\""}`, http.StatusBadRequest)
			return
		}
		if refuse {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: api.ErrKeyProofRequired})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/backup-requests"):
		fs.mu.Lock()
		fs.reqPolls++
		body := api.BackupRequestsResponse{Requests: append([]api.BackupRequest{}, fs.backupReqs...)}
		fs.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(body)
	case strings.HasSuffix(r.URL.Path, "/imports"):
		var res api.ImportResult
		json.NewDecoder(r.Body).Decode(&res)
		fs.mu.Lock()
		fs.imports = append(fs.imports, res)
		fs.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/backups"):
		var res api.BackupResult
		json.NewDecoder(r.Body).Decode(&res)
		fs.mu.Lock()
		fs.results = append(fs.results, res)
		fs.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (fs *fakeServer) polls() int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return len(fs.afters)
}

func (fs *fakeServer) events() []api.Event {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var out []api.Event
	for _, r := range fs.reports {
		out = append(out, r.Events...)
	}
	return out
}

func newTestAgent(t *testing.T, url, stateDir string, rt runtime.Runtime) *Agent {
	a := New(api.NewClient(url, "node-token"), "n-1", stateDir, rt)
	a.Backoff = 5 * time.Millisecond
	a.MaxBackoff = 20 * time.Millisecond
	a.ReconcileEvery = 10 * time.Millisecond
	return a
}

// runFor runs a until cond holds (polled), or fails the test after
// testwait.Ceiling.
func runFor(t *testing.T, a *Agent, cond func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	deadline := time.Now().Add(testwait.Ceiling)
	for !cond() {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
}

func asg(gen int64, names ...string) *model.Assignment {
	a := &model.Assignment{Generation: gen, NodeID: "n-1"}
	for _, n := range names {
		a.Containers = append(a.Containers, model.Container{Name: n, Image: "img@sha256:1"})
	}
	return a
}

func count(gens []int64, g int64) int {
	n := 0
	for _, x := range gens {
		if x == g {
			n++
		}
	}
	return n
}

func TestKeepsRunningWhenServerDown(t *testing.T) {
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitFor(t, func() bool { return count(rt.appliedGens(), 1) >= 1 })
	fs.srv.Close() // control plane goes away
	// The agent keeps reconciling the last assignment.
	waitFor(t, func() bool { return count(rt.appliedGens(), 1) >= 4 })
	cancel()
	<-done
	for _, g := range rt.appliedGens() {
		if g != 1 {
			t.Fatalf("applied generation %d, want only 1", g)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	testwait.For(t, "the condition", cond)
}

// runPastPolls is runFor that, once cond holds, runs on until the agent
// polled n more times: what must not happen after cond is looked for over
// n polls, not over a span of time.
func runPastPolls(t *testing.T, a *Agent, fs *fakeServer, n int, cond func() bool) {
	t.Helper()
	at := -1
	runFor(t, a, func() bool {
		if at < 0 {
			if !cond() {
				return false
			}
			at = fs.polls()
		}
		return fs.polls() >= at+n
	})
}

func TestRejectsOlderGeneration(t *testing.T) {
	dir := t.TempDir()
	if err := persist(dir, asg(5, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t, asg(3, "sg-a-old"))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return len(fs.events()) > 0 })
	if got := rt.appliedGens(); count(got, 3) != 0 {
		t.Fatalf("applied %v, generation 3 must be rejected", got)
	}
	ev := fs.events()[0]
	if ev.Kind != "assignment.rejected" || !strings.Contains(ev.Message, "3") {
		t.Fatalf("event = %+v", ev)
	}
	kept, err := loadPersisted(dir)
	if err != nil || kept.Generation != 5 {
		t.Fatalf("persisted = %+v, %v; want generation 5 kept", kept, err)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.afters[0] != 5 {
		t.Errorf("first poll after=%d, want 5", fs.afters[0])
	}
}

func TestRejectsRemoveAllWithoutConfirm(t *testing.T) {
	fs := newFakeServer(t, asg(1, "sg-a-web"), asg(2))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	// Three more polls after the rejection: it is not fetched again.
	runPastPolls(t, a, fs, 3, func() bool { return len(fs.events()) > 0 })
	if got := rt.appliedGens(); count(got, 2) != 0 || count(got, 1) == 0 {
		t.Fatalf("applied %v; want 1 applied and 2 rejected", got)
	}
	ev := fs.events()[0]
	if ev.Kind != "assignment.rejected" || !strings.Contains(ev.Message, "confirm") {
		t.Fatalf("event = %+v", ev)
	}
	fs.mu.Lock()
	last := fs.reports[len(fs.reports)-1]
	fs.mu.Unlock()
	if last.Generation != 1 || last.Seen != 2 {
		t.Errorf("rejection report generation/seen = %d/%d, want 1/2", last.Generation, last.Seen)
	}
	// The rejected generation is not fetched again and again.
	if got := len(fs.events()); got != 1 {
		t.Errorf("%d rejection events after three more polls, want 1", got)
	}

	// With confirmation it is applied.
	fs2 := newFakeServer(t, asg(1, "sg-a-web"), &model.Assignment{Generation: 2, ConfirmRemoveAll: true})
	rt2 := &fakeRuntime{}
	a2 := newTestAgent(t, fs2.srv.URL, t.TempDir(), rt2)
	runFor(t, a2, func() bool { return count(rt2.appliedGens(), 2) == 1 })
}

func TestFirstEmptyAssignmentNotGuarded(t *testing.T) {
	fs := newFakeServer(t, asg(1))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	runFor(t, a, func() bool { return count(rt.appliedGens(), 1) == 1 })
	if ev := fs.events(); len(ev) != 0 {
		t.Fatalf("events = %+v", ev)
	}
}

func TestPersistsBeforeApply(t *testing.T) {
	dir := t.TempDir()
	fs := newFakeServer(t, asg(7, "sg-a-web"))
	// The first agent "crashes" inside Apply: the assignment must already
	// be on disk, and Apply never completes.
	ctx, crash := context.WithCancel(context.Background())
	var onDisk int64 = -1
	rt := &fakeRuntime{onApply: func(a *model.Assignment) {
		if p, err := loadPersisted(dir); err == nil {
			onDisk = p.Generation
		}
		crash()
		select {} // never returns: the process died here
	}}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	go a.Run(ctx)
	<-ctx.Done() // onApply read the file before it crashed
	if onDisk != 7 {
		t.Fatalf("persisted generation at apply = %d, want 7", onDisk)
	}

	// Next start, control plane down: the persisted assignment is applied.
	fs.srv.Close()
	rt2 := &fakeRuntime{}
	a2 := newTestAgent(t, fs.srv.URL, dir, rt2)
	runFor(t, a2, func() bool { return count(rt2.appliedGens(), 7) >= 1 })
}

func TestAssignmentFileMode(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := persist(dir, asg(1, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode = %v, %v", di, err)
	}
	fi, err := os.Stat(filepath.Join(dir, "assignment.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("assignment.json mode = %v, %v", fi, err)
	}
}

func TestPersistReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	for g := int64(1); g <= 3; g++ {
		if err := persist(dir, asg(g, "sg-a-web")); err != nil {
			t.Fatal(err)
		}
	}
	p, err := loadPersisted(dir)
	if err != nil || p.Generation != 3 {
		t.Fatalf("persisted = %+v, %v", p, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("state dir holds %d files, want only assignment.json", len(ents))
	}
}

// applyReport is the first report that follows an apply (the agent's first
// report of all may only announce its key).
func applyReport(rs []api.Report) *api.Report {
	for i := range rs {
		if rs[i].Generation != 0 {
			return &rs[i]
		}
	}
	return nil
}

func TestReportsNeverContainSecrets(t *testing.T) {
	const sentinel = "s3cr3t-SENTINEL-value"
	dir := t.TempDir()
	as := asg(1, "sg-a-web")
	as.Containers[0].Env = map[string]string{"DB_PASSWORD": sentinel}
	fs := newFakeServer(t, as)
	rt := &fakeRuntime{applyErr: errors.New("docker: pull access denied for img")}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return applyReport(fs.reports) != nil
	})
	fs.mu.Lock()
	raw := strings.Join(fs.raw, "\n")
	rep := *applyReport(fs.reports)
	fs.mu.Unlock()
	if strings.Contains(raw, sentinel) {
		t.Fatalf("report leaks secret: %s", raw)
	}
	if rep.Generation != 1 || len(rep.Containers) != 1 || rep.Containers[0].Name != "sg-a-web" ||
		!strings.Contains(rep.Containers[0].Error, "pull access denied") {
		t.Fatalf("report = %+v; want the apply error on sg-a-web at generation 1", rep)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() == "assignment.json" {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if strings.Contains(string(b), sentinel) {
			t.Errorf("%s leaks secret", e.Name())
		}
	}
}

func TestReportsAfterApply(t *testing.T) {
	fs := newFakeServer(t, asg(4, "sg-a-web", "sg-a-db"))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	// Wait for the report and for the poll after it: the agent polls again
	// only after applying, so stopping at the first report races that poll.
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return applyReport(fs.reports) != nil && len(fs.afters) > 0 && fs.afters[len(fs.afters)-1] == 4
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	rep := *applyReport(fs.reports)
	if rep.Generation != 4 || len(rep.Containers) != 2 || rep.Containers[0].State != api.StateRunning {
		t.Fatalf("report = %+v", rep)
	}
	if fs.afters[len(fs.afters)-1] != 4 {
		t.Errorf("later poll after=%d, want 4", fs.afters[len(fs.afters)-1])
	}
}

func TestFactsReportsArch(t *testing.T) {
	cfg := &config.Agent{NodeName: "n1", StateDir: t.TempDir(), DataRoot: t.TempDir(),
		Location: "home", Availability: "best-effort"}
	n, err := Facts(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n.Arch != goruntime.GOARCH || n.Name != "n1" || n.Location != "home" || n.Availability != "best-effort" {
		t.Fatalf("facts = %+v", n)
	}
	if n.CPUs < 1 {
		t.Errorf("cpus = %d", n.CPUs)
	}
	if goruntime.GOOS == "linux" || goruntime.GOOS == "windows" {
		if n.MemoryMB <= 0 {
			t.Errorf("memory = %d", n.MemoryMB)
		}
		if len(n.Disks) == 0 || n.Disks[0].SizeBytes <= 0 {
			t.Errorf("disks = %+v", n.Disks)
		}
	}
}

func TestParseNvidiaSMI(t *testing.T) {
	gpus := parseNvidiaSMI("NVIDIA GeForce RTX 3090, 24576\nTesla T4, 15360\n\n")
	if len(gpus) != 2 || gpus[0].Model != "NVIDIA GeForce RTX 3090" || gpus[0].MemoryMB != 24576 || gpus[1].MemoryMB != 15360 {
		t.Fatalf("gpus = %+v", gpus)
	}
}

func TestPendingEventsBounded(t *testing.T) {
	a := New(nil, "n-1", t.TempDir(), &fakeRuntime{})
	for i := 0; i < 3*maxPending; i++ {
		a.event(EventApplyFailed, strconv.Itoa(i))
	}
	if len(a.pending) != maxPending || a.pending[maxPending-1].Message != strconv.Itoa(3*maxPending-1) {
		t.Fatalf("pending = %d, last %+v", len(a.pending), a.pending[len(a.pending)-1])
	}
}

func TestBacksOffWhenRunningFails(t *testing.T) {
	fs := newFakeServer(t)
	fs.always = asg(2) // empty: the guard must list running containers
	rt := &fakeRuntime{runningErr: errors.New("cannot connect to the Docker daemon")}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.Backoff, a.MaxBackoff = 20*time.Millisecond, 40*time.Millisecond
	a.keyAcked = true // the key is known; only the runtime fails
	runFor(t, a, func() bool { return fs.polls() >= 3 && fs.reportCount() >= 1 })
	fs.wantPollGapsAtLeast(t, a.Backoff)
	if got := rt.appliedGens(); len(got) != 0 {
		t.Fatalf("applied %v while containers are unknown", got)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.reports) == 0 {
		t.Fatal("no report")
	}
	rep, raw := fs.reports[0], fs.raw[0]
	if !rep.ContainersUnknown || rep.Containers != nil || !strings.Contains(raw, `"containers":null`) {
		t.Fatalf("report = %s; want containers_unknown and no containers", raw)
	}
}

func TestBacksOffWhenPersistFails(t *testing.T) {
	fs := newFakeServer(t)
	fs.always = asg(2, "sg-a-web")
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.Backoff, a.MaxBackoff = 20*time.Millisecond, 40*time.Millisecond
	a.persist = func(string, *model.Assignment) error { return errors.New("no space left on device") }
	a.keyAcked = true
	runFor(t, a, func() bool { return fs.polls() >= 3 })
	fs.wantPollGapsAtLeast(t, a.Backoff)
	if got := rt.appliedGens(); len(got) != 0 {
		t.Fatalf("applied %v without persisting", got)
	}
}

func TestReportTimeoutKeepsLoopGoing(t *testing.T) {
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	fs.hangReport = true
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.ReportTimeout = 50 * time.Millisecond
	a.keyAcked = true // the key is known; only reports hang
	runFor(t, a, func() bool { return fs.polls() >= 3 })
}

func TestHTTPClientTimeouts(t *testing.T) {
	c := HTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", c.Transport)
	}
	if tr.TLSHandshakeTimeout <= 0 || tr.TLSHandshakeTimeout > 10*time.Second {
		t.Errorf("TLS handshake timeout = %s", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout <= api.DefaultPollTimeout {
		t.Errorf("response header timeout %s must exceed the server's long-poll %s", tr.ResponseHeaderTimeout, api.DefaultPollTimeout)
	}
	if c.Timeout != 0 {
		t.Errorf("client timeout %s would cut long-polls; use contexts", c.Timeout)
	}
	if tr.DialContext == nil {
		t.Error("no dialer with a timeout")
	}
	if New(nil, "n", t.TempDir(), &fakeRuntime{}).ReportTimeout <= 0 {
		t.Error("no report timeout")
	}
}

func TestRunLogsStartGeneration(t *testing.T) {
	dir := t.TempDir()
	if err := persist(dir, asg(5, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	var mu sync.Mutex
	var lines []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(f, args...))
		mu.Unlock()
	}
	runFor(t, a, func() bool { return fs.polls() >= 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(lines) == 0 || !strings.Contains(lines[0], "persisted generation 5") || !strings.Contains(lines[0], "after=5") {
		t.Fatalf("first log line = %q", lines)
	}
}

func TestPrepareJoin(t *testing.T) {
	dir := t.TempDir()
	if err := PrepareJoin(dir, "n-new", false, time.Now()); err != nil {
		t.Fatalf("empty state dir: %v", err)
	}
	a := asg(3, "sg-a-web")
	a.NodeID = "n-old" // no node-id file: the id comes from the assignment
	if err := persist(dir, a); err != nil {
		t.Fatal(err)
	}
	if err := PrepareJoin(dir, "n-old", false, time.Now()); err != nil {
		t.Fatalf("same id: %v", err)
	}
	if err := PrepareJoin(dir, "n-new", false, time.Now()); !errors.Is(err, ErrStateBelongsToOtherNode) {
		t.Fatalf("new id without reset: %v", err)
	}
	if err := PrepareJoin(dir, "n-new", true, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, AssignmentFile+".bak-1700000000")); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if p, err := loadPersisted(dir); p != nil || err != nil {
		t.Fatalf("persisted after reset = %+v, %v", p, err)
	}
}

func (fs *fakeServer) reportList() []api.Report {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return append([]api.Report(nil), fs.reports...)
}

// lastVolumes is the Volumes of the latest report, by name.
func (fs *fakeServer) lastVolumes() map[string]api.VolumeUsage {
	rs := fs.reportList()
	out := map[string]api.VolumeUsage{}
	if len(rs) == 0 {
		return out
	}
	for _, v := range rs[len(rs)-1].Volumes {
		out[v.Name] = v
	}
	return out
}

func writeSized(t *testing.T, p string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	// Written outside the folder it goes in, synced and renamed into
	// place: the agent may measure that folder meanwhile, and sees the old
	// file or the new one, never one half written.
	f, err := os.CreateTemp(filepath.Dir(filepath.Dir(p)), "sized-*")
	if err != nil {
		t.Fatal(err)
	}
	tmp := f.Name()
	if _, err := f.Write(make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
}

func usageOf(t *testing.T, dir string) int64 {
	t.Helper()
	n, err := volume.Usage(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReportsVolumeUsage(t *testing.T) {
	root := t.TempDir()
	vols := filepath.Join(root, "volumes")
	media := filepath.Join(vols, "default", "a", "media")
	abs := filepath.Join(vols, "elsewhere", "b", "abs")
	outside := t.TempDir() // a tree the runtime would refuse
	writeSized(t, filepath.Join(abs, "y"), 40)
	writeSized(t, filepath.Join(outside, "z"), 50_000)

	gen1 := asg(1, "sg-a-web")
	gen1.Volumes = []model.VolumeSpec{
		{Name: "sg-a-media", Path: "default/a/media", CapBytes: 1 << 30},
		{Name: "sg-a-abs", Path: abs},
		{Name: "sg-a-new", Path: "default/a/new"}, // not created yet: 0
		{Name: "sg-a-escape", Path: "../../etc"},  // outside: never measured
		{Name: "sg-a-outside", Path: outside},     // outside: never measured
	}
	for _, tc := range []struct {
		name    string
		every   time.Duration
		remeasd bool // media is measured again after it grows
	}{
		{"cached within the interval", time.Hour, false},
		{"measured again after the interval", time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeSized(t, filepath.Join(media, "x"), 300)
			before := usageOf(t, media)
			fs := newFakeServer(t, gen1)
			fs.always = gen1 // re-served: rejected as not newer, and reported
			a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
			a.DataRoot = root
			a.VolumeInterval = tc.every
			var after int64
			grown, at := false, 0
			runFor(t, a, func() bool {
				vs := fs.lastVolumes()
				if !grown {
					if len(vs) == 0 {
						return false
					}
					want := map[string]api.VolumeUsage{
						"sg-a-media": {Name: "sg-a-media", UsedBytes: before, CapBytes: 1 << 30},
						"sg-a-abs":   {Name: "sg-a-abs", UsedBytes: usageOf(t, abs)},
						"sg-a-new":   {Name: "sg-a-new"},
					}
					if len(vs) != len(want) {
						t.Fatalf("volumes = %+v", vs)
					}
					for k, w := range want {
						if vs[k] != w {
							t.Fatalf("%s = %+v, want %+v", k, vs[k], w)
						}
					}
					writeSized(t, filepath.Join(media, "x"), 300_000)
					after = usageOf(t, media)
					grown, at = true, len(fs.reportList())
					return false
				}
				return len(fs.reportList()) >= at+3
			})
			want := before
			if tc.remeasd {
				want = after
			}
			if got := fs.lastVolumes()["sg-a-media"].UsedBytes; got != want || before == after {
				t.Errorf("media after growth = %d, want %d (before %d, after %d)", got, want, before, after)
			}
		})
	}
}

func TestReportCarriesRegistryHosts(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "config.json")
	const pw = "pw-SENTINEL"
	cfg := `{"auths":{"https://ghcr.io":{"auth":"` + pw + `"}}}`
	if err := os.WriteFile(auth, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	a.RegistryAuthFile = auth
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return len(fs.reports) > 0
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if got := fs.reports[0].RegistryHosts; len(got) != 1 || got[0] != "ghcr.io" {
		t.Fatalf("registry_hosts = %v, want [ghcr.io]", got)
	}
	if strings.Contains(fs.raw[0], pw) {
		t.Fatalf("report leaks registry credentials: %s", fs.raw[0])
	}
}

func TestReportRegistryHostsEmptyAndUnreadable(t *testing.T) {
	// No file: logged in nowhere, which the report says as an empty list.
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	a.RegistryAuthFile = filepath.Join(t.TempDir(), "missing.json")
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return len(fs.reports) > 0
	})
	fs.mu.Lock()
	if !strings.Contains(fs.raw[0], `"registry_hosts":[]`) {
		t.Errorf("missing auth file: report = %s; want registry_hosts []", fs.raw[0])
	}
	fs.mu.Unlock()

	// A read error leaves the field out (unknown), and is logged.
	fs2 := newFakeServer(t, asg(1, "sg-a-web"))
	a2 := newTestAgent(t, fs2.srv.URL, t.TempDir(), &fakeRuntime{})
	a2.RegistryAuthFile = t.TempDir() // a directory
	runFor(t, a2, func() bool {
		fs2.mu.Lock()
		defer fs2.mu.Unlock()
		return len(fs2.reports) > 0
	})
	fs2.mu.Lock()
	defer fs2.mu.Unlock()
	if !strings.Contains(fs2.raw[0], `"registry_hosts":null`) {
		t.Errorf("unreadable auth file: report = %s; want registry_hosts null", fs2.raw[0])
	}
}

func TestHTTPClientWithPinsIsPinned(t *testing.T) {
	// No pins: the timeouts client as before.
	if _, ok := HTTPClient().Transport.(*http.Transport); !ok {
		t.Fatal("an unpinned client changed its transport")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	good := api.Pin(srv.Certificate())
	other := "sha256:" + strings.Repeat("ab", 32)
	ok := HTTPClient(other, good)
	resp, err := ok.Get(srv.URL)
	if err != nil {
		t.Fatalf("a listed pin: %v", err)
	}
	resp.Body.Close()
	_, err = HTTPClient(other).Get(srv.URL)
	var pm *api.PinMismatchError
	if !errors.As(err, &pm) {
		t.Fatalf("err = %v, want a pin mismatch", err)
	}
	// A pin that is not one fails closed.
	if _, err := HTTPClient("nonsense").Get(srv.URL); err == nil {
		t.Error("a malformed pin trusted the server")
	}
}

// TestPollSendsRollingCapability: every poll says the agent can roll a
// container (rolling=1), so the server turns U1 on for its node, and that
// it runs the verifier (verify=1) and asks the tailnet (tailnet=1).
func TestPollSendsRollingCapability(t *testing.T) {
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool { return fs.polls() >= 2 })
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, q := range fs.queries {
		if !strings.Contains(q, "rolling=1") || !strings.Contains(q, "verify=1") || !strings.Contains(q, "tailnet=1") {
			t.Errorf("poll query %q: want rolling=1, verify=1 and tailnet=1", q)
		}
	}
}

func TestToStatesCarriesBuildVersion(t *testing.T) {
	got := toStates([]runtime.Observed{
		{Name: "one", State: "running", Labels: map[string]string{resolve.LabelBuildVersion: "1"}},
		{Name: "two", State: "running", Labels: map[string]string{resolve.LabelBuildVersion: "2"}},
		{Name: "none", State: "running"}, // built before U1: build 1
		{Name: "bad", State: "running", Labels: map[string]string{resolve.LabelBuildVersion: "x"}},
	}, noScrub)
	want := map[string]int{"one": 1, "two": 2, "none": 1, "bad": 0}
	if len(got) != len(want) {
		t.Fatalf("states %v", got)
	}
	for _, s := range got {
		if s.BuildVersion != want[s.Name] {
			t.Errorf("%s: build version %d, want %d", s.Name, s.BuildVersion, want[s.Name])
		}
	}
}

// buildRuntime reports one container labelled with build version 1.
type buildRuntime struct{ fakeRuntime }

func (b *buildRuntime) Running(context.Context) ([]runtime.Observed, error) {
	return []runtime.Observed{{Name: "sg-a-web", State: "running",
		Labels: map[string]string{resolve.LabelBuildVersion: "1"}}}, nil
}

// A server older than build_version (a box rolled back from U1) decodes
// reports strictly and refuses the field: the report must still arrive,
// without it, and the field is not sent again: a later report goes out
// without it, at once.
func TestAnOlderServerRefusingBuildVersionStillGetsReports(t *testing.T) {
	var mu sync.Mutex
	var raw []string
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			select {
			case <-time.After(20 * time.Millisecond):
			case <-r.Context().Done():
			}
			// Each poll asks for a report, so a second one follows.
			w.Header().Set(api.ReportRequestHeader, "1")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(b), `"build_version"`) {
			// What a pre-U1 server's strict readJSON answers.
			refused++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "build_version"`})
			return
		}
		raw = append(raw, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &buildRuntime{})
	runFor(t, a, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(raw) >= 2
	})
	mu.Lock()
	defer mu.Unlock()
	if len(raw) < 2 {
		t.Fatalf("%d reports arrived, want a second one", len(raw))
	}
	if refused != 1 {
		t.Errorf("%d reports refused, want 1 (the same report sent again without the field)", refused)
	}
	if !a.buildRefused {
		t.Error("the field would be sent to this server again")
	}
	for _, b := range raw {
		if !strings.Contains(b, "sg-a-web") {
			t.Errorf("a report lacks the container: %s", b)
		}
	}
}

// Every assignment poll says the agent can rename a running container,
// beside its other capabilities.
func TestPollSendsRenameCapability(t *testing.T) {
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool { return fs.polls() >= 2 })
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, q := range fs.queries {
		v, err := url.ParseQuery(q)
		if err != nil {
			t.Fatalf("poll query %q: %v", q, err)
		}
		for _, k := range []string{"rename", "rolling", "seal"} {
			if v.Get(k) != "1" {
				t.Errorf("poll query %q: want %s=1", q, k)
			}
		}
	}
}

// startedRuntime reports a running container started at started, and a
// stopped one (whose start the engine still knows, but which is not
// running: reported as zero).
type startedRuntime struct {
	fakeRuntime
	started time.Time
}

func (s *startedRuntime) Running(context.Context) ([]runtime.Observed, error) {
	return []runtime.Observed{
		{Name: "sg-a-web", State: runtime.StateRunning, StartedAt: s.started},
		{Name: "sg-a-worker", State: "exited", StartedAt: s.started.Add(-time.Hour)},
		{Name: "sg-a-cron", State: runtime.StateRunning}, // its start could not be read
	}, nil
}

// A report gives each running container its start time, as the runtime
// read it, and none for a stopped one or one whose start could not be
// read: the report goes out either way.
func TestReportCarriesStartedAt(t *testing.T) {
	started := time.Date(2026, 12, 13, 9, 30, 15, 123456789, time.UTC)
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &startedRuntime{started: started})
	a.report(context.Background(), nil)
	if fs.reportCount() != 1 {
		t.Fatalf("%d reports, want 1", fs.reportCount())
	}
	fs.mu.Lock()
	rep, raw := fs.reports[0], fs.raw[0]
	fs.mu.Unlock()
	got := map[string]time.Time{}
	for _, c := range rep.Containers {
		got[c.Name] = c.StartedAt
	}
	if len(got) != 3 {
		t.Fatalf("containers %+v", rep.Containers)
	}
	if !got["sg-a-web"].Equal(started) {
		t.Errorf("sg-a-web started_at = %v, want %v", got["sg-a-web"], started)
	}
	if !got["sg-a-worker"].IsZero() {
		t.Errorf("stopped sg-a-worker started_at = %v, want zero", got["sg-a-worker"])
	}
	if !got["sg-a-cron"].IsZero() {
		t.Errorf("sg-a-cron started_at = %v, want zero", got["sg-a-cron"])
	}
	if n := strings.Count(raw, `"started_at"`); n != 1 {
		t.Errorf("started_at sent %d times, want once (zero is left out): %s", n, raw)
	}
	// From a runtime's report (an apply), the same.
	states := toStates([]runtime.Observed{{Name: "x", State: runtime.StateRunning, StartedAt: started}, {Name: "y", State: "created", StartedAt: started}}, noScrub)
	if !states[0].StartedAt.Equal(started) || !states[1].StartedAt.IsZero() {
		t.Errorf("toStates = %+v", states)
	}
}

// A server older than started_at (a box rolled back from A2b) refuses it:
// the report still arrives, without it, and it is not sent again.
func TestAnOlderServerRefusingStartedAtStillGetsReports(t *testing.T) {
	var mu sync.Mutex
	var raw []string
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(b), `"started_at"`) {
			refused++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "started_at"`})
			return
		}
		raw = append(raw, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &startedRuntime{started: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)})
	a.report(context.Background(), nil)
	a.report(context.Background(), nil)
	mu.Lock()
	defer mu.Unlock()
	if len(raw) != 2 || refused != 1 || !a.startedRefused {
		t.Fatalf("%d reports arrived, %d refused, startedRefused %v; want 2, 1, true", len(raw), refused, a.startedRefused)
	}
	for _, b := range raw {
		if !strings.Contains(b, "sg-a-web") {
			t.Errorf("a report lacks the container: %s", b)
		}
	}
}
