package agent

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Runs. After each poll the agent adopts the run containers it finds with
// no worker (Runtime.Runs) and then fetches from the control plane at most
// as many new runs as it has free slots, and the running ones to stop. Each
// run has its own goroutine: start the container, report it started,
// stream its output in chunks at their byte offset, wait for its exit,
// report how it ended, then remove it. Deadlines and stop requests use
// StopRun, which never waits for an Apply. When the agent stops, its runs
// go on; the next agent adopts them. The agent's own log names runs, apps
// and states only: never a command's output or env.

const (
	// maxActiveRuns is how many runs a node runs at once; the others stay
	// queued on the control plane until a slot is free.
	maxActiveRuns = 8
	// runChunk caps one output POST.
	runChunk = 64 << 10
	// runBufferCap caps the output a run keeps in memory, the chunk in
	// flight included, while the control plane cannot take it; older
	// bytes are dropped first.
	runBufferCap = 1 << 20
	// defaultRunFlush is how often buffered output is sent.
	defaultRunFlush = time.Second
	// runUnknownGrace is how long past its deadline a run container whose
	// run the control plane does not know is kept.
	runUnknownGrace = 10 * time.Minute
	// runLogsGrace bounds the wait for the output stream once the
	// container has exited.
	runLogsGrace = 10 * time.Second

	runMissingNote = "[output may be missing while the agent restarted]\n"
	runDroppedNote = "[older output dropped: the control plane could not be reached]\n"
)

// Run states the agent reports (api.RunFinish.State).
const (
	runSucceeded = "succeeded"
	runFailed    = "failed"
	runTimedOut  = "timed_out"
	runStopped   = "stopped"
)

// runWorker tracks the node's runs. Its methods are safe for concurrent use.
type runWorker struct {
	a       *Agent
	clk     clock.Clock // deadlines, grace periods and back-offs; the output flush ticker stays on package time
	mu      sync.Mutex
	active  map[string]*runTask // runs with a goroutine
	reasons map[string]string   // why this agent stopped a run (timed_out, stopped), until its end is reported
	wg      sync.WaitGroup
	ended   chan struct{} // a run's goroutine ended (cap 1)
}

// runTask is one run's goroutine.
type runTask struct {
	id, app  string
	scrub    *redact.Set // the run's env values, kept out of its errors (redact.EnvSet); nil when adopted
	stopOnce sync.Once
	stop     chan struct{} // closed when the control plane asks for a stop
}

func (t *runTask) String() string {
	if t.app == "" {
		return "run " + t.id
	}
	return "run " + t.id + " (" + t.app + ")"
}

// redact removes the run's env values from an engine or server error.
func (t *runTask) redact(err error) string { return t.scrub.Text(err.Error()) }

func (t *runTask) requestStop() { t.stopOnce.Do(func() { close(t.stop) }) }

func newRunWorker(a *Agent) *runWorker {
	clk := a.runClock
	if clk == nil {
		clk = clock.Real
	}
	return &runWorker{a: a, clk: clk, active: map[string]*runTask{}, reasons: map[string]string{}, ended: make(chan struct{}, 1)}
}

// claimLocked registers a goroutine for id; false if it has one already.
// Callers hold w.mu.
func (w *runWorker) claimLocked(id, app string, scrub *redact.Set) (*runTask, bool) {
	if _, ok := w.active[id]; ok {
		return nil, false
	}
	t := &runTask{id: id, app: app, scrub: scrub, stop: make(chan struct{})}
	w.active[id] = t
	w.wg.Add(1)
	return t, true
}

// done releases t and signals that a run ended.
func (w *runWorker) done(t *runTask) {
	w.mu.Lock()
	delete(w.active, t.id)
	w.mu.Unlock()
	select {
	case w.ended <- struct{}{}:
	default:
	}
	w.wg.Done()
}

// free is how many more runs the node may take now.
func (w *runWorker) free() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return max(0, maxActiveRuns-len(w.active))
}

// add starts a run the control plane handed out, unless its id has a
// goroutine (an adopted container): a run is never started twice. The
// control plane hands out no more than the free slots asked for.
func (w *runWorker) add(ctx context.Context, nr api.NodeRun) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	// The container's sealed env is opened here, so the task's redaction set
	// is the opened values. A value that cannot be opened ends the run as
	// failed, naming the container and env name only.
	c := nr.Container
	// A sealed value is secret, also where SecretEnv does not name it.
	secret := slices.Concat(c.SecretEnv, c.Sealed)
	if err := w.a.openRunContainer(&c); err != nil {
		if t, ok := w.claimLocked(nr.ID, c.Labels[resolve.LabelApp], nil); ok {
			go w.finishOnly(ctx, t, api.RunFinish{State: runFailed, Error: err.Error()})
		}
		return
	}
	nr.Container = c
	if t, ok := w.claimLocked(nr.ID, nr.Container.Labels[resolve.LabelApp], redact.EnvSet(nr.Container.Env, secret)); ok {
		go w.runNew(ctx, t, nr)
	}
}

// adopt gives a run container found on the engine a goroutine, unless it
// has one.
func (w *runWorker) adopt(ctx context.Context, rc runtime.RunContainer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if t, ok := w.claimLocked(rc.ID, "", nil); ok {
		go w.runAdopted(ctx, t, rc)
	}
}

// stop acts on the control plane's request to stop run id. A run with no
// goroutine and, by the engine's list (listed), no container is finished
// as stopped.
func (w *runWorker) stop(ctx context.Context, id string, listed bool, onEngine map[string]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.active[id]; ok {
		t.requestStop()
		return
	}
	if !listed || onEngine[id] || ctx.Err() != nil {
		return
	}
	if t, ok := w.claimLocked(id, "", nil); ok {
		go w.finishOnly(ctx, t, api.RunFinish{State: runStopped, Error: "the run's container was not found on the node"})
	}
}

func (w *runWorker) setReason(id, r string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reasons[id] = r
}

func (w *runWorker) reason(id string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.reasons[id]
}

func (w *runWorker) forgetReason(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.reasons, id)
}

// wait waits for every run goroutine to return (after ctx ended).
func (w *runWorker) wait() { w.wg.Wait() }

// syncRuns adopts the engine's run containers that have no goroutine, then
// fetches the control plane's runs, at most as many as there are free
// slots: it starts the new ones and stops those it is asked to. It also
// starts the copy-outs handed out with them (copy.go). Adoption
// comes first, so a run whose container exists is never started a second
// time.
func (a *Agent) syncRuns(ctx context.Context) {
	onEngine, listed := a.adoptRuns(ctx)
	fctx := ctx
	if a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		fctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		defer cancel()
	}
	nr, err := a.Client.NodeRuns(fctx, a.NodeID, a.runs.free())
	if err != nil {
		if ctx.Err() == nil {
			a.logf("sheerglass-agent: fetch runs: %v", err)
		}
		return
	}
	for _, r := range nr.Runs {
		a.runs.add(ctx, r)
	}
	for _, id := range nr.Stops {
		a.runs.stop(ctx, id, listed, onEngine)
	}
	a.startCopies(ctx, nr.Copies)
	a.startLogReads(ctx, nr.Logs)
}

// adoptRuns lists the engine's run containers and adopts those without a
// goroutine. listed is false when the engine could not list them.
func (a *Agent) adoptRuns(ctx context.Context) (onEngine map[string]bool, listed bool) {
	rcs, err := a.Runtime.Runs(ctx)
	if err != nil {
		if ctx.Err() == nil {
			a.logf("sheerglass-agent: list run containers: %v", err)
		}
		return nil, false
	}
	onEngine = map[string]bool{}
	for _, rc := range rcs {
		onEngine[rc.ID] = true
		a.runs.adopt(ctx, rc)
	}
	return onEngine, true
}

// runNew starts a fetched run and sees it through.
//
// It holds the work lock shared from before StartRun (which pulls the
// image) until the run container is removed and the goroutine ends, so
// image cleanup never runs while a run does. It takes no other lock
// before it (worklock.go's order).
func (w *runWorker) runNew(ctx context.Context, t *runTask, nr api.NodeRun) {
	defer w.done(t)
	release := w.a.work.shared()
	defer release()
	a := w.a
	if !w.clk.Now().Before(nr.Deadline) {
		a.logf("sheerglass-agent: %s: timed_out before it started", t)
		w.finishAndRemove(ctx, t, api.RunFinish{State: runTimedOut, Error: "the run's deadline passed before it could start"}, nr.Deadline)
		return
	}
	spec := runtime.RunSpec{ID: nr.ID, Container: nr.Container, Networks: nr.Networks, Volumes: nr.Volumes, Deadline: nr.Deadline,
		// Under the shared hold, so cleanup never sees the image unrecorded.
		OnImage: func(u runtime.ImageUse) { a.noteImages([]runtime.ImageUse{u}) }}
	if err := a.Runtime.StartRun(ctx, spec); err != nil {
		if ctx.Err() != nil {
			return
		}
		msg := "could not start the container: " + t.redact(err)
		a.logf("sheerglass-agent: %s: failed: %s", t, msg)
		w.finishAndRemove(ctx, t, api.RunFinish{State: runFailed, Error: msg}, nr.Deadline)
		return
	}
	a.logf("sheerglass-agent: %s: started", t)
	exited, reason := w.watch(ctx, t, nr.Deadline)
	if !w.reportStarted(ctx, t, nr.Deadline, false) {
		close(exited)
		return
	}
	w.follow(ctx, t, nr.Deadline, time.Time{}, newRunOutput(true), exited, reason)
}

// reportStarted reports t's start, retrying. It returns false when t must
// not be followed: ctx ended, or the control plane refused the start (the
// run finished meanwhile, or it does not know the run), and the container
// was then stopped and removed. An adopted run (adopted) the control plane
// does not know is kept, and followed, until its deadline plus
// runUnknownGrace.
func (w *runWorker) reportStarted(ctx context.Context, t *runTask, deadline time.Time, adopted bool) bool {
	a := w.a
	status, err := w.post(ctx, t, "report the start", func(c context.Context) error {
		return a.Client.RunStarted(c, a.NodeID, t.id)
	})
	switch {
	case err == nil:
		return true
	case status == 0: // ctx ended
		return false
	case adopted && status == http.StatusNotFound && w.clk.Now().Before(deadline.Add(runUnknownGrace)):
		a.logf("sheerglass-agent: %s: unknown to the control plane; followed until 10 minutes past its deadline", t)
		return true
	}
	a.logf("sheerglass-agent: %s: the control plane refused its start (%d); stopping and removing it", t, status)
	w.forgetReason(t.id)
	if err := a.Runtime.StopRun(ctx, t.id); err != nil && ctx.Err() == nil {
		a.logf("sheerglass-agent: %s: stop: %s", t, t.redact(err))
	}
	w.remove(ctx, t)
	return false
}

// runAdopted sees through a run container this agent did not start (it
// restarted, or a worker gave the container up). An exited one is finished
// from its exit code; a running one is reported started and followed from
// now. Like runNew, it holds the work lock shared until its container is
// removed and the goroutine ends.
func (w *runWorker) runAdopted(ctx context.Context, t *runTask, rc runtime.RunContainer) {
	defer w.done(t)
	release := w.a.work.shared()
	defer release()
	a := w.a
	if !rc.Running {
		f := exitedFinish(rc, w.reason(rc.ID), w.clk.Now())
		a.logf("sheerglass-agent: %s: found exited; %s", t, f.State)
		w.finishAndRemove(ctx, t, f, rc.Deadline)
		return
	}
	a.logf("sheerglass-agent: %s: adopted", t)
	// since goes to the engine, which compares it with its own wall clock:
	// it stays on package time.
	since := time.Now()
	exited, reason := w.watch(ctx, t, rc.Deadline)
	if !w.reportStarted(ctx, t, rc.Deadline, true) {
		close(exited)
		return
	}
	out := newRunOutput(false)
	_, _ = out.Write([]byte(runMissingNote))
	w.follow(ctx, t, rc.Deadline, since, out, exited, reason)
}

// exitedFinish is how an exited run container ended: from why this agent
// stopped it (reason, if it did), else from its exit code. A container
// killed (137) or terminated (143) after its deadline timed out: the agent
// stopped it before a restart. One that never started failed.
func exitedFinish(rc runtime.RunContainer, reason string, now time.Time) api.RunFinish {
	if rc.StartedAt.IsZero() {
		return api.RunFinish{State: runFailed, Error: "the container never started"}
	}
	code := rc.ExitCode
	f := api.RunFinish{State: runSucceeded, ExitCode: &code}
	switch {
	case reason != "":
		f.State = reason
	case (code == 137 || code == 143) && !now.Before(rc.Deadline):
		f.State = runTimedOut
	case code != 0:
		f.State = runFailed
	}
	return f
}

// watch stops t's container at deadline or when the control plane asks,
// until exited is closed; reason then tells which happened ("" for
// neither). StopRun never waits for an Apply.
func (w *runWorker) watch(ctx context.Context, t *runTask, deadline time.Time) (exited chan struct{}, reason func() string) {
	exited = make(chan struct{})
	var mu sync.Mutex
	why := ""
	go func() {
		timer := w.clk.NewTimer(deadline.Sub(w.clk.Now()))
		defer timer.Stop()
		var r string
		select {
		case <-timer.C():
			r = runTimedOut
		case <-t.stop:
			r = runStopped
		case <-exited:
			return
		case <-ctx.Done():
			return
		}
		mu.Lock()
		why = r
		mu.Unlock()
		w.setReason(t.id, r)
		w.a.logf("sheerglass-agent: %s: stopping (%s)", t, r)
		backoff := w.backoff()
		for {
			err := w.a.Runtime.StopRun(ctx, t.id)
			if err == nil || errors.Is(err, runtime.ErrNoRunContainer) {
				return
			}
			if ctx.Err() == nil {
				w.a.logf("sheerglass-agent: %s: stop: %s (retrying)", t, t.redact(err))
			}
			select {
			case <-exited:
				return
			case <-ctx.Done():
				return
			case <-w.clk.After(backoff):
			}
			backoff = min(backoff*2, w.maxBackoff())
		}
	}()
	return exited, func() string {
		mu.Lock()
		defer mu.Unlock()
		return why
	}
}

// follow streams t's output into out from since, waits for its exit,
// sends every byte, then reports the end and removes the container. When
// ctx ends first, nothing is reported, stopped or removed: the run goes on
// and the next agent adopts it. It closes exited.
func (w *runWorker) follow(ctx context.Context, t *runTask, deadline, since time.Time, out *runOutput, exited chan struct{}, reason func() string) {
	a := w.a
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		w.sendOutput(ctx, t, out)
	}()
	lctx, stopLogs := context.WithCancel(ctx)
	defer stopLogs()
	logsDone := make(chan struct{})
	go func() {
		defer close(logsDone)
		err := a.Runtime.RunLogs(lctx, t.id, since, out)
		if err != nil && lctx.Err() == nil && !errors.Is(err, runtime.ErrNoRunContainer) {
			a.logf("sheerglass-agent: %s: reading output: %s", t, t.redact(err))
		}
	}()
	code, werr := a.Runtime.WaitRun(ctx, t.id)
	close(exited)
	if werr != nil {
		stopLogs() // gone, or left for the next adoption: no more output here
	}
	select {
	case <-logsDone:
	case <-w.clk.After(runLogsGrace):
		stopLogs()
		<-logsDone
	}
	out.close()
	<-sent
	if ctx.Err() != nil {
		return
	}
	var f api.RunFinish
	r := reason()
	if r == "" {
		r = w.reason(t.id) // stopped by an earlier goroutine of this agent (a re-adopted run)
	}
	switch {
	case errors.Is(werr, runtime.ErrNoRunContainer):
		f = api.RunFinish{State: runFailed, Error: "the run's container disappeared"}
		if r != "" {
			f.State = r
		}
	case werr != nil:
		// Unknown whether it still runs: leave it for the next adoption
		// rather than kill it.
		a.logf("sheerglass-agent: %s: wait: %s; left for the next check", t, t.redact(werr))
		return
	default:
		f = api.RunFinish{State: runSucceeded, ExitCode: &code}
		switch {
		case r != "":
			f.State = r
		case code != 0:
			f.State = runFailed
		}
	}
	if f.ExitCode != nil {
		a.logf("sheerglass-agent: %s: %s (exit code %d)", t, f.State, *f.ExitCode)
	} else {
		a.logf("sheerglass-agent: %s: %s", t, f.State)
	}
	w.finishAndRemove(ctx, t, f, deadline)
}

// finishOnly reports how a run with no container ended.
func (w *runWorker) finishOnly(ctx context.Context, t *runTask, f api.RunFinish) {
	defer w.done(t)
	w.a.logf("sheerglass-agent: %s: %s", t, f.State)
	_, _ = w.post(ctx, t, "report the end", func(c context.Context) error {
		return w.a.Client.FinishRun(c, w.a.NodeID, t.id, f)
	})
}

// finishAndRemove reports how t ended, then removes its container. A run
// the control plane does not know (404) is kept until its deadline plus
// runUnknownGrace, then removed; another refusal (it was finished
// already) removes it at once. When ctx ends first, the container stays
// for the next agent to finish.
func (w *runWorker) finishAndRemove(ctx context.Context, t *runTask, f api.RunFinish, deadline time.Time) {
	status, err := w.post(ctx, t, "report the end", func(c context.Context) error {
		return w.a.Client.FinishRun(c, w.a.NodeID, t.id, f)
	})
	if err != nil && status == 0 {
		return
	}
	if status == http.StatusNotFound && w.clk.Now().Before(deadline.Add(runUnknownGrace)) {
		w.a.logf("sheerglass-agent: %s: unknown to the control plane; container kept until 10 minutes past its deadline", t)
		w.forgetReason(t.id)
		return
	}
	if err != nil {
		w.a.logf("sheerglass-agent: %s: the control plane refused its end (%d); removing it", t, status)
	}
	w.forgetReason(t.id)
	w.remove(ctx, t)
}

// remove removes t's container. A failure is logged; the next adoption
// finds the container and finishes it again.
func (w *runWorker) remove(ctx context.Context, t *runTask) {
	if err := w.a.Runtime.RemoveRun(ctx, t.id); err != nil && ctx.Err() == nil {
		w.a.logf("sheerglass-agent: %s: remove: %s", t, t.redact(err))
	}
}

// post calls fn until it succeeds, the control plane refuses it for good
// (a 4xx other than 408 and 429: status is set) or ctx ends (status 0),
// backing off between tries.
func (w *runWorker) post(ctx context.Context, t *runTask, what string, fn func(context.Context) error) (status int, err error) {
	backoff := w.backoff()
	for logged := false; ; {
		pctx, cancel := ctx, context.CancelFunc(func() {})
		if w.a.ReportTimeout > 0 {
			pctx, cancel = context.WithTimeout(ctx, w.a.ReportTimeout)
		}
		err = fn(pctx)
		cancel()
		if err == nil {
			return 0, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if s := refused(err); s != 0 {
			return s, err
		}
		if !logged {
			w.a.logf("sheerglass-agent: %s: %s: %s (retrying)", t, what, t.redact(err))
			logged = true
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-w.clk.After(backoff):
		}
		backoff = min(backoff*2, w.maxBackoff())
	}
}

// refused returns the status of a refusal for good (a 4xx other than 408
// and 429), else 0.
func refused(err error) int {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 &&
		ae.Status != http.StatusRequestTimeout && ae.Status != http.StatusTooManyRequests {
		return ae.Status
	}
	return 0
}

func (w *runWorker) backoff() time.Duration {
	if w.a.Backoff > 0 {
		return w.a.Backoff
	}
	return time.Second
}

func (w *runWorker) maxBackoff() time.Duration {
	if w.a.MaxBackoff > 0 {
		return w.a.MaxBackoff
	}
	return 30 * time.Second
}

// sendOutput sends out's bytes in chunks of at most runChunk, at least
// every flush interval, until out is closed and empty, the control plane
// refuses the output, or ctx ends. Each chunk goes at the offset the
// control plane holds: on a mismatch the same chunk is sent again at the
// control plane's total. A chunk whose answer was lost is taken as stored
// when the total says so.
func (w *runWorker) sendOutput(ctx context.Context, t *runTask, out *runOutput) {
	a := w.a
	every := a.runFlush
	if every <= 0 {
		every = defaultRunFlush
	}
	// A flush interval, not a deadline: it stays on package time, as the
	// clock has no ticker and a timer re-armed per tick would drift.
	tick := time.NewTicker(every)
	defer tick.Stop()
	var base int64 // the control plane's total, as last known
	known := out.synced
	var chunk []byte
	backoff := w.backoff()
	postChunk := func(off int64, b []byte) (int64, error) {
		pctx, cancel := ctx, context.CancelFunc(func() {})
		if a.ReportTimeout > 0 {
			pctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		}
		defer cancel()
		return a.Client.AppendRunOutput(pctx, a.NodeID, t.id, off, b)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-out.kick:
		case <-tick.C:
		}
		for {
			if chunk == nil {
				chunk = out.take()
			}
			if len(chunk) == 0 {
				chunk = nil
				if out.isClosed() {
					return
				}
				break
			}
			var total int64
			var err error
			if !known {
				total, err = postChunk(0, nil) // learn the total
			} else {
				total, err = postChunk(base, chunk)
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if s := refused(err); s != 0 {
					a.logf("sheerglass-agent: %s: the control plane refused its output (%d); output dropped", t, s)
					out.refuse()
					return
				}
				a.logf("sheerglass-agent: %s: send output: %s (retrying)", t, t.redact(err))
				select {
				case <-ctx.Done():
					return
				case <-w.clk.After(backoff):
				}
				backoff = min(backoff*2, w.maxBackoff())
				continue
			}
			backoff = w.backoff()
			switch {
			case !known:
				base, known = total, true
			case total == base+int64(len(chunk)):
				base, chunk = total, nil
				out.acked()
			default:
				base = total // resend the chunk where the control plane is
			}
		}
	}
}

// runOutput buffers a run's output between the engine and the control
// plane, in segments of at most runChunk bytes (a segment is sent as one
// chunk). Writes never block or fail, so the engine's stream is always
// drained. The buffer and the chunk in flight together never pass
// runBufferCap: the oldest unsent bytes are dropped first, and one note
// takes their place.
type runOutput struct {
	synced   bool          // the control plane's total is known (0 for a new run)
	kick     chan struct{} // a full chunk is waiting, or the output ended
	mu       sync.Mutex
	segs     [][]byte // unsent, oldest first
	size     int      // bytes in segs
	inflight int      // bytes taken and not yet acknowledged
	noted    bool     // segs[0] is runDroppedNote, unsent
	closed   bool
	refused  bool
}

func newRunOutput(synced bool) *runOutput {
	return &runOutput{synced: synced, kick: make(chan struct{}, 1)}
}

func (o *runOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := len(p)
	if o.refused {
		return n, nil
	}
	for len(p) > 0 {
		o.makeRoomLocked(min(len(p), runChunk))
		last := len(o.segs) - 1
		if last < 0 || len(o.segs[last]) >= runChunk || (o.noted && last == 0) {
			o.segs = append(o.segs, make([]byte, 0, runChunk))
			last++
		}
		k := min(runChunk-len(o.segs[last]), len(p))
		o.segs[last] = append(o.segs[last], p[:k]...)
		o.size += k
		p = p[k:]
	}
	if o.size >= runChunk {
		o.signal()
	}
	return n, nil
}

// makeRoomLocked drops the oldest unsent bytes (after the note, which it
// adds first) until k more bytes fit within runBufferCap.
func (o *runOutput) makeRoomLocked(k int) {
	for o.inflight+o.size+k > runBufferCap {
		if !o.noted {
			o.segs = append([][]byte{[]byte(runDroppedNote)}, o.segs...)
			o.size += len(runDroppedNote)
			o.noted = true
			continue
		}
		if len(o.segs) < 2 {
			return // only the note is left; cannot happen with runChunk << runBufferCap
		}
		d := min(o.inflight+o.size+k-runBufferCap, len(o.segs[1]))
		o.segs[1] = o.segs[1][d:]
		o.size -= d
		if len(o.segs[1]) == 0 {
			o.segs = append(o.segs[:1], o.segs[2:]...)
		}
	}
}

func (o *runOutput) signal() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// take removes and returns the oldest segment (nil if none); it stays
// counted against the cap until acked.
func (o *runOutput) take() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.segs) == 0 {
		return nil
	}
	b := o.segs[0]
	o.segs[0] = nil
	o.segs = o.segs[1:]
	o.size -= len(b)
	o.inflight = len(b)
	o.noted = false
	return b
}

// acked marks the chunk last taken as stored.
func (o *runOutput) acked() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.inflight = 0
}

// close marks the end of the output.
func (o *runOutput) close() {
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
	o.signal()
}

func (o *runOutput) isClosed() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closed
}

// refuse drops the output for good.
func (o *runOutput) refuse() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refused, o.segs, o.size, o.inflight = true, nil, 0, 0
}
