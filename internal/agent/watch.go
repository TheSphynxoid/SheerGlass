package agent

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// The watcher's intervals. A change of a container (an exit, a start, a
// restart, a health change) is reported at once, then at most once every
// watchDebounce: a crash-looping container costs at most four reports a
// minute. The backstop compares what runs with what was last reported every
// backstopEvery, so a change the event stream missed (it broke, or the
// engine restarted) is reported within a minute. The heartbeat reports
// every heartbeatEvery whatever changed, and measures the disks first.
const (
	watchDebounce  = 15 * time.Second
	backstopEvery  = 60 * time.Second
	heartbeatEvery = 10 * time.Minute
	disksTimeout   = 30 * time.Second
)

// runWatch starts the watcher (the runtime's container events) and the
// reporter (debounce, backstop and heartbeat) in their own goroutines; the
// returned func stops them and waits. A report they ask for is sent with
// a.mu held, so never while Run's loop applies an assignment or reports:
// a change seen during an apply is in the apply's own report, and then
// none is sent for it.
func (a *Agent) runWatch(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	w := &watcher{a: a, clk: a.watchClk(), dirty: make(chan struct{}, 1)}
	a.watching.Store(w)
	done := make(chan struct{}, 2)
	go func() { defer func() { done <- struct{}{} }(); w.watch(ctx) }()
	go func() { defer func() { done <- struct{}{} }(); w.reports(ctx) }()
	return func() { cancel(); <-done; <-done }
}

// watchClk is the watcher's clock: clock.Real unless a test set one.
func (a *Agent) watchClk() clock.Clock {
	if a.watchClock != nil {
		return a.watchClock
	}
	return clock.Real
}

type watcher struct {
	a     *Agent
	clk   clock.Clock
	dirty chan struct{} // a change waits to be reported (never blocks the sender)
	// mark is a.reportStarts when the latest change was seen: a report
	// that started after it, and reached the server, carried the change.
	mark      atomic.Int64
	disksErr  string // the last disk measure error logged
	engineErr string // the last listing error logged
}

// changed is the runtime's callback: it never blocks.
func (w *watcher) changed() {
	w.mark.Store(w.a.reportStarts.Load())
	select {
	case w.dirty <- struct{}{}:
	default:
	}
}

// watch runs Runtime.Watch until ctx ends. When the stream breaks it
// watches again after the agent's back-off (Backoff doubling up to
// MaxBackoff; a stream that held at least MaxBackoff starts it over). An
// error is logged once until it changes; a panic in the runtime is caught
// and treated as a break, so the agent never stops for it.
func (w *watcher) watch(ctx context.Context) {
	base, top := w.a.Backoff, w.a.MaxBackoff
	if base <= 0 {
		base = time.Second
	}
	if top < base {
		top = max(base, 30*time.Second)
	}
	backoff, lastErr := base, ""
	for {
		start := w.clk.Now()
		err := w.watchOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if w.clk.Now().Sub(start) >= top {
			backoff, lastErr = base, ""
		}
		if err == nil {
			err = fmt.Errorf("the event stream ended")
		}
		if msg := err.Error(); msg != lastErr {
			lastErr = msg
			w.a.logf("sheerglass-agent: container events: %v (watching again; the 60 s check covers the gap)", err)
		}
		if w.clk.Sleep(ctx, backoff) != nil {
			return
		}
		backoff = min(backoff*2, top)
	}
}

func (w *watcher) watchOnce(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("the runtime's watch panicked: %v", p)
		}
	}()
	return w.a.Runtime.Watch(ctx, w.changed)
}

// reports turns changes into reports: the first change after a quiet
// watchDebounce is reported at once, later ones together once watchDebounce
// has passed since the last report the watcher sent. The backstop and the
// heartbeat run here too.
func (w *watcher) reports(ctx context.Context) {
	w.measureDisks(ctx)
	var (
		last     time.Time   // when the watcher last sent a report (zero: never)
		debounce clock.Timer // armed while a change waits for the window
	)
	backstop := w.clk.NewTimer(backstopEvery)
	heartbeat := w.clk.NewTimer(heartbeatEvery)
	defer backstop.Stop()
	defer heartbeat.Stop()
	debounced := func() <-chan time.Time {
		if debounce == nil {
			return nil
		}
		return debounce.C()
	}
	// last is taken after the report, sent or not: a report that waited
	// out ReportTimeout (the server down) is followed by the window, not
	// by the next at once, so a crash loop during an outage does not keep
	// the lock held back to back.
	send := func() {
		w.report(ctx, false)
		last = w.clk.Now()
	}
	asked := func() {
		if debounce != nil {
			return // already waiting for the window
		}
		if wait := last.Add(watchDebounce).Sub(w.clk.Now()); !last.IsZero() && wait > 0 {
			debounce = w.clk.NewTimer(wait)
			return
		}
		send()
	}
	for {
		select {
		case <-ctx.Done():
			if debounce != nil {
				debounce.Stop()
			}
			return
		case <-w.dirty:
			asked()
		case <-debounced():
			debounce = nil
			send()
		case <-backstop.C():
			if w.differs(ctx) {
				w.mark.Store(w.a.reportStarts.Load())
				asked()
			}
			backstop.Reset(backstopEvery)
		case <-heartbeat.C():
			w.measureDisks(ctx)
			w.report(ctx, true)
			heartbeat.Reset(heartbeatEvery)
		}
	}
}

// report sends a report under a.mu. Unless force, it is skipped when a
// report that started after the latest change reached the server (an
// apply's own, or Run's). The containers are listed before the lock is
// taken, within engineTimeout: an engine that does not answer in time skips
// the report (logged once until it answers), so a wedged engine never holds
// the lock Run's loop needs to poll.
func (w *watcher) report(ctx context.Context, force bool) {
	a := w.a
	carried := func() bool { return !force && a.reportOK.Load() > w.mark.Load() }
	if carried() {
		a.watchSkipped.Add(1)
		return
	}
	applies := a.applies.Load()
	obs, err := w.running(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		a.watchSkipped.Add(1)
		if msg := err.Error(); msg != w.engineErr {
			w.engineErr = msg
			a.logf("sheerglass-agent: list containers for a report: %v (report skipped; the next change, backstop or heartbeat tries again)", err)
		}
		return
	}
	w.engineErr = ""
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if carried() {
		a.watchSkipped.Add(1)
		return
	}
	// An apply ran between the listing and the lock (its report did not
	// reach the server): the listing may predate it, and must not go out
	// with its generation. The report lists again, bounded (nil).
	var states []api.ContainerState
	if a.applies.Load() == applies {
		// Under a.mu: the scrubber opens the held assignment with the ring.
		states = a.markFailure(a.statesOf(obs), obs)
	}
	if a.report(ctx, states) {
		a.watchSent.Add(1)
	}
}

// running lists the containers within engineTimeout.
func (w *watcher) running(ctx context.Context) ([]runtime.Observed, error) {
	ctx, cancel := context.WithTimeout(ctx, w.a.engineWait())
	defer cancel()
	return w.a.Runtime.Running(ctx)
}

// differs lists the containers and says whether any differs from the last
// report that reached the server, by name, state, health or restart count.
// When the runtime cannot list them it says no: the report would say only
// containers_unknown.
func (w *watcher) differs(ctx context.Context) bool {
	obs, err := w.running(ctx)
	if err != nil {
		return false
	}
	prev := w.a.reported.Load()
	if prev == nil {
		return true
	}
	return !sameShape(*prev, shapeOf(toStates(obs, noScrub)))
}

// shape is what the backstop compares: each container's state, health and
// restart count, by name.
type shape map[string]shapeEntry

type shapeEntry struct {
	state, health string
	restarts      int
}

func shapeOf(states []api.ContainerState) shape {
	s := make(shape, len(states))
	for _, c := range states {
		s[c.Name] = shapeEntry{c.State, c.Health, c.RestartCount}
	}
	return s
}

func sameShape(a, b shape) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// measureDisks measures the disks within disksTimeout and keeps the result
// for every report after. A measurement that gives nothing keeps the last
// one; an error is logged once until it changes.
func (w *watcher) measureDisks(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, disksTimeout)
	defer cancel()
	disks, err := w.measure(ctx)
	if err != nil {
		if msg := err.Error(); msg != w.disksErr {
			w.disksErr = msg
			w.a.logf("sheerglass-agent: %v", err)
		}
	} else {
		w.disksErr = ""
	}
	if len(disks) == 0 {
		return
	}
	out := make([]api.DiskUsage, 0, len(disks))
	for _, d := range disks {
		out = append(out, api.DiskUsage{Name: d.Name, UsedBytes: d.UsedBytes, TotalBytes: d.TotalBytes})
	}
	w.a.disks.Store(&out)
}

func (w *watcher) measure(ctx context.Context) (d []runtime.Disk, err error) {
	defer func() {
		if p := recover(); p != nil {
			d, err = nil, fmt.Errorf("the runtime's disk measure panicked: %v", p)
		}
	}()
	return w.a.Runtime.Disks(ctx)
}

// lastDisks is the last measured disks, nil before any.
func (a *Agent) lastDisks() []api.DiskUsage {
	if p := a.disks.Load(); p != nil {
		return *p
	}
	return nil
}
