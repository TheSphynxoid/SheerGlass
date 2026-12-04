package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Runs. After each poll the agent adopts the run containers it finds with
// no worker (Runtime.Runs) and then fetches its runs from the control
// plane: new ones to start and running ones to stop. Each run has its own
// goroutine: start the container, report it started, stream its output in
// chunks at their byte offset, wait for its exit, report how it ended, then
// remove it. Deadlines and stop requests use StopRun, which never waits for
// an Apply. The agent's own log names runs, apps and states only: never a
// command's output or env.

const (
	// maxActiveRuns is how many runs a node runs at once; runs fetched
	// beyond it wait in the agent, in order, for a free slot.
	maxActiveRuns = 8
	// runChunk caps one output POST.
	runChunk = 64 << 10
	// runBufferCap caps the output a run keeps in memory while the
	// control plane cannot take it; older bytes are dropped first.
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
	a      *Agent
	mu     sync.Mutex
	active map[string]*runTask // runs with a goroutine
	held   []api.NodeRun       // fetched, waiting for a free slot
	wg     sync.WaitGroup
	ended  chan struct{} // a run's goroutine ended (cap 1)
}

// runTask is one run's goroutine.
type runTask struct {
	id, app  string
	stopOnce sync.Once
	stop     chan struct{} // closed when the control plane asks for a stop
}

func (t *runTask) String() string {
	if t.app == "" {
		return "run " + t.id
	}
	return "run " + t.id + " (" + t.app + ")"
}

func (t *runTask) requestStop() { t.stopOnce.Do(func() { close(t.stop) }) }

func newRunWorker(a *Agent) *runWorker {
	return &runWorker{a: a, active: map[string]*runTask{}, ended: make(chan struct{}, 1)}
}

// claim registers a goroutine for id; false if it has one already.
// Callers hold w.mu.
func (w *runWorker) claimLocked(id, app string) (*runTask, bool) {
	if _, ok := w.active[id]; ok {
		return nil, false
	}
	t := &runTask{id: id, app: app, stop: make(chan struct{})}
	w.active[id] = t
	w.wg.Add(1)
	return t, true
}

// done releases t, starts the next held run if a slot is free, and
// signals that a run ended.
func (w *runWorker) done(ctx context.Context, t *runTask) {
	w.mu.Lock()
	delete(w.active, t.id)
	w.startHeldLocked(ctx)
	w.mu.Unlock()
	select {
	case w.ended <- struct{}{}:
	default:
	}
	w.wg.Done()
}

// startHeldLocked starts held runs while slots are free; none once ctx
// has ended.
func (w *runWorker) startHeldLocked(ctx context.Context) {
	for ctx.Err() == nil && len(w.held) > 0 && len(w.active) < maxActiveRuns {
		nr := w.held[0]
		w.held = w.held[1:]
		if t, ok := w.claimLocked(nr.ID, nr.Container.Labels[resolve.LabelApp]); ok {
			go w.runNew(ctx, t, nr)
		}
	}
}

// add takes a run the control plane handed out: started now if a slot is
// free, else held. An id with a goroutine (an adopted container) or
// already held is never started again.
func (w *runWorker) add(ctx context.Context, nr api.NodeRun) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.active[nr.ID]; ok {
		return
	}
	for _, h := range w.held {
		if h.ID == nr.ID {
			return
		}
	}
	w.held = append(w.held, nr)
	w.startHeldLocked(ctx)
}

// adopt gives a run container found on the engine a goroutine, unless it
// has one.
func (w *runWorker) adopt(ctx context.Context, rc runtime.RunContainer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.claimLocked(rc.ID, ""); ok {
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
	for i, h := range w.held {
		if h.ID == id {
			w.held = append(w.held[:i:i], w.held[i+1:]...)
			if t, ok := w.claimLocked(id, h.Container.Labels[resolve.LabelApp]); ok {
				go w.finishOnly(ctx, t, api.RunFinish{State: runStopped, Error: "stopped before it started"})
			}
			return
		}
	}
	if !listed || onEngine[id] {
		return
	}
	if t, ok := w.claimLocked(id, ""); ok {
		go w.finishOnly(ctx, t, api.RunFinish{State: runStopped, Error: "the run's container was not found on the node"})
	}
}

// wait waits for every run goroutine to return (after ctx ended).
func (w *runWorker) wait() { w.wg.Wait() }

// syncRuns adopts the engine's run containers that have no goroutine, then
// fetches the control plane's runs: it starts the new ones and stops those
// it is asked to. Adoption comes first, so a run whose container exists is
// never started a second time.
func (a *Agent) syncRuns(ctx context.Context) {
	onEngine, listed := a.adoptRuns(ctx)
	fctx := ctx
	if a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		fctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		defer cancel()
	}
	nr, err := a.Client.NodeRuns(fctx, a.NodeID)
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
func (w *runWorker) runNew(ctx context.Context, t *runTask, nr api.NodeRun) {
	defer w.done(ctx, t)
	a := w.a
	if !time.Now().Before(nr.Deadline) {
		a.logf("sheerglass-agent: %s: timed_out before it started", t)
		w.finishAndRemove(ctx, t, api.RunFinish{State: runTimedOut, Error: "the run's deadline passed before it could start"}, nr.Deadline)
		return
	}
	spec := runtime.RunSpec{ID: nr.ID, Container: nr.Container, Networks: nr.Networks, Volumes: nr.Volumes, Deadline: nr.Deadline}
	if err := a.Runtime.StartRun(ctx, spec); err != nil {
		if ctx.Err() != nil {
			return
		}
		msg := "could not start the container: " + redact(err.Error(), nr.Container.Env)
		a.logf("sheerglass-agent: %s: failed: %s", t, msg)
		w.finishAndRemove(ctx, t, api.RunFinish{State: runFailed, Error: msg}, nr.Deadline)
		return
	}
	a.logf("sheerglass-agent: %s: started", t)
	stopped, reason := w.watch(ctx, t, nr.Deadline)
	status, err := w.post(ctx, t, "report the start", func(c context.Context) error {
		return a.Client.RunStarted(c, a.NodeID, t.id)
	})
	if err != nil && status == 0 { // ctx ended
		close(stopped)
		return
	}
	if err != nil {
		// Refused: the run was stopped (or is unknown) meanwhile.
		a.logf("sheerglass-agent: %s: the control plane refused its start (%d); stopping and removing it", t, status)
		close(stopped)
		if err := a.Runtime.StopRun(ctx, t.id); err != nil && ctx.Err() == nil {
			a.logf("sheerglass-agent: %s: stop: %v", t, redact(err.Error(), nr.Container.Env))
		}
		w.remove(ctx, t)
		return
	}
	w.follow(ctx, t, nr.Deadline, time.Time{}, newRunOutput(true), stopped, reason)
}

// runAdopted sees through a run container this agent did not start (it
// restarted, or a worker gave the container up). An exited one is finished
// from its exit code; a running one is followed from now.
func (w *runWorker) runAdopted(ctx context.Context, t *runTask, rc runtime.RunContainer) {
	defer w.done(ctx, t)
	a := w.a
	if !rc.Running {
		f := api.RunFinish{State: runSucceeded}
		switch {
		case rc.StartedAt.IsZero():
			f = api.RunFinish{State: runFailed, Error: "the container never started"}
		case rc.ExitCode != 0:
			f.State = runFailed
		}
		if !rc.StartedAt.IsZero() {
			code := rc.ExitCode
			f.ExitCode = &code
		}
		a.logf("sheerglass-agent: %s: found exited; %s", t, f.State)
		w.finishAndRemove(ctx, t, f, rc.Deadline)
		return
	}
	a.logf("sheerglass-agent: %s: adopted", t)
	since := time.Now()
	out := newRunOutput(false)
	_, _ = out.Write([]byte(runMissingNote))
	stopped, reason := w.watch(ctx, t, rc.Deadline)
	w.follow(ctx, t, rc.Deadline, since, out, stopped, reason)
}

// watch stops t's container at deadline or when the control plane asks,
// until exited is closed; reason then tells which happened ("" for
// neither). StopRun never waits for an Apply.
func (w *runWorker) watch(ctx context.Context, t *runTask, deadline time.Time) (exited chan struct{}, reason func() string) {
	exited = make(chan struct{})
	var mu sync.Mutex
	why := ""
	go func() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		var r string
		select {
		case <-timer.C:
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
		w.a.logf("sheerglass-agent: %s: stopping (%s)", t, r)
		backoff := w.backoff()
		for {
			err := w.a.Runtime.StopRun(ctx, t.id)
			if err == nil {
				return
			}
			if ctx.Err() == nil {
				w.a.logf("sheerglass-agent: %s: stop: %v (retrying)", t, err)
			}
			select {
			case <-exited:
				return
			case <-ctx.Done():
				return
			case <-time.After(backoff):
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
// ctx ends first, nothing is reported or removed: the next agent adopts it.
// It closes exited.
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
		if err := a.Runtime.RunLogs(lctx, t.id, since, out); err != nil && lctx.Err() == nil {
			a.logf("sheerglass-agent: %s: reading output: %v", t, err)
		}
	}()
	code, werr := a.Runtime.WaitRun(ctx, t.id)
	close(exited)
	select {
	case <-logsDone:
	case <-time.After(runLogsGrace):
		stopLogs()
		<-logsDone
	}
	out.close()
	<-sent
	if ctx.Err() != nil {
		return
	}
	if werr != nil {
		// Unknown whether it still runs: leave it for the next adoption
		// rather than kill it.
		a.logf("sheerglass-agent: %s: wait: %v; left for the next check", t, werr)
		return
	}
	f := api.RunFinish{State: runSucceeded, ExitCode: &code}
	switch r := reason(); {
	case r != "":
		f.State = r
	case code != 0:
		f.State = runFailed
	}
	a.logf("sheerglass-agent: %s: %s (exit code %d)", t, f.State, code)
	w.finishAndRemove(ctx, t, f, deadline)
}

// finishOnly reports how a run with no container ended.
func (w *runWorker) finishOnly(ctx context.Context, t *runTask, f api.RunFinish) {
	defer w.done(ctx, t)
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
	if status == http.StatusNotFound && time.Now().Before(deadline.Add(runUnknownGrace)) {
		w.a.logf("sheerglass-agent: %s: unknown to the control plane; container kept until 10 minutes past its deadline", t)
		return
	}
	if err != nil {
		w.a.logf("sheerglass-agent: %s: the control plane refused its end (%d); removing it", t, status)
	}
	w.remove(ctx, t)
}

// remove removes t's container. A failure is logged; the next adoption
// finds the container and finishes it again.
func (w *runWorker) remove(ctx context.Context, t *runTask) {
	if err := w.a.Runtime.RemoveRun(ctx, t.id); err != nil && ctx.Err() == nil {
		w.a.logf("sheerglass-agent: %s: remove: %v", t, err)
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
			w.a.logf("sheerglass-agent: %s: %s: %v (retrying)", t, what, err)
			logged = true
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(backoff):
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
				chunk = out.take(runChunk)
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
				a.logf("sheerglass-agent: %s: send output: %v (retrying)", t, err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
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
			default:
				base = total // resend the chunk where the control plane is
			}
		}
	}
}

// runOutput buffers a run's output between the engine and the control
// plane. Writes never block or fail, so the engine's stream is always
// drained; past runBufferCap the oldest unsent bytes are dropped and
// replaced by one note.
type runOutput struct {
	synced  bool          // the control plane's total is known (0 for a new run)
	kick    chan struct{} // a full chunk is waiting, or the output ended
	mu      sync.Mutex
	buf     []byte
	noted   bool // buf starts with runDroppedNote, unsent
	closed  bool
	refused bool
}

func newRunOutput(synced bool) *runOutput {
	return &runOutput{synced: synced, kick: make(chan struct{}, 1)}
}

func (o *runOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.refused {
		return len(p), nil
	}
	o.buf = append(o.buf, p...)
	if over := len(o.buf) - runBufferCap; over > 0 {
		keep := 0
		if o.noted {
			keep = len(runDroppedNote)
		} else {
			over += len(runDroppedNote)
		}
		rest := o.buf[min(keep+over, len(o.buf)):]
		nb := make([]byte, 0, runBufferCap)
		nb = append(nb, runDroppedNote...)
		o.buf = append(nb, rest...)
		o.noted = true
	}
	if len(o.buf) >= runChunk {
		o.signal()
	}
	return len(p), nil
}

func (o *runOutput) signal() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// take removes and returns up to n buffered bytes.
func (o *runOutput) take(n int) []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	n = min(n, len(o.buf))
	if n == 0 {
		return nil
	}
	b := append([]byte(nil), o.buf[:n]...)
	o.buf = o.buf[n:]
	o.noted = false
	return b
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
	o.refused, o.buf = true, nil
}

// redact replaces every env value in s: errors from the engine should name
// keys only, and this is a second guard.
func redact(s string, env map[string]string) string {
	for _, v := range env {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}
