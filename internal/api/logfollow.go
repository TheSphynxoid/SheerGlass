package api

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// The live part of a log follow. Each node holding the app is asked to
// follow (NodeLogs.Follow) and answers with one upload that lasts as long
// as the follow: LogFollowHello, then its lines as they come, keep-alives
// (LogKeepAlive) when quiet, and "# " notices. The server merges the
// nodes' lines in arrival order, line by line, so a quiet node holds back
// no other. Control lines ("#!") are dropped. A node whose first line is
// not LogFollowHello (or that ends before one) runs an agent older than
// follows: its answer is dropped whole and the reader is told once (it is
// asked again once the version it polls with changes). A
// node's part ending shows a marker ("its follow ended" at its upload's
// end, today's markers for a refusal, a cut, no answer in time); the
// others go on. The follow itself ends only
// when its reader goes (Close), which ends every node's upload at once.

// liveLogs is the live part of one follow: the nodes' lines merged in
// arrival order. Its lines are read with Read; Close ends it. The caller
// (the follow's tracker) asks nodes with ask and drops them with leave,
// and reads nodes' state under mu.
type liveLogs struct {
	s        *Service
	org, app string
	idle     time.Duration
	wait     time.Duration
	gate     <-chan struct{} // nothing is written before it closes (nil: open)
	ctx      context.Context // ends with Close, or a reader cut as idle
	cancel   context.CancelFunc
	out      *io.PipeReader
	merged   *io.PipeWriter
	wmu      sync.Mutex // one line at a time into merged
	wg       sync.WaitGroup

	mu    sync.Mutex
	nodes map[string]*liveNode // by node ID; guarded by mu
	// sent is, by node ID, the largest line time the follow showed from the
	// node, kept when it leaves (a node rejoining resumes after it);
	// guarded by mu.
	sent map[string]time.Time
}

// liveNode is one node's part of a follow, guarded by its liveLogs' mu.
type liveNode struct {
	id       string
	name     string
	pl       *pendingLogs // the node's current follow (nil before its first)
	lastLine time.Time    // the largest line time it sent in this follow (sent)
	endedAt  time.Time    // when its last follow ended (zero while active)
	version  string       // the agent version the server knew when it was last asked
	old      bool         // its agent answered its last follow as one that cannot follow
	oldShown bool         // the "cannot follow" notice was shown (once per node)
	active   bool         // its follow is asked or running
	left     bool         // leave closed it: its end shows "# node <name> left"
}

// newLiveLogs returns the live part of a follow of org's app. It asks no
// node yet. It ends only with Close. Until gate closes (a nil gate is
// open) no line is written, so none waits on the reader and the idle time
// does not run: the nodes' uploads wait (the follow's past part is read
// first).
func newLiveLogs(s *Service, org, app string, gate <-chan struct{}) *liveLogs {
	ctx, cancel := context.WithCancel(context.Background())
	out, merged := io.Pipe()
	wait := s.logsWait
	if wait <= 0 {
		wait = defaultLogsWait
	}
	l := &liveLogs{
		s: s, org: org, app: app, idle: s.idle(), wait: wait, gate: gate,
		ctx: ctx, cancel: cancel, out: out, merged: merged, nodes: map[string]*liveNode{}, sent: map[string]time.Time{},
	}
	context.AfterFunc(ctx, func() {
		l.mu.Lock()
		for _, n := range l.nodes {
			if n.pl != nil {
				n.pl.stop(errLogsReaderGone)
			}
		}
		l.mu.Unlock()
		merged.CloseWithError(errLogsReaderGone)
	})
	return l
}

func (l *liveLogs) Read(p []byte) (int, error) { return l.out.Read(p) }

// Close ends the follow: every node's upload is answered at once (410),
// nothing is left pending, and every goroutine of the follow has ended
// when it returns.
func (l *liveLogs) Close() error {
	err := l.out.Close()
	l.cancel()
	l.mu.Lock() // an ask or leave in progress has added to wg: wait for it too
	l.mu.Unlock()
	l.wg.Wait()
	return err
}

// ask asks node (shown as name) to follow from since with the selector
// sel (its Service or Resource; both empty for all the app's
// containers), the containers cs first (the agent adds any other sel
// admits). With joined the reader is told "# node <name> joined" first.
// It does nothing while the node's follow is active, or once the follow
// ended.
func (l *liveLogs) ask(node, name string, sel NodeLogs, cs []NodeLogsContainer, since time.Time, joined bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil {
		return
	}
	n := l.nodes[node]
	if n == nil {
		n = &liveNode{id: node, lastLine: l.sent[node]}
		l.nodes[node] = n
	}
	if n.active {
		return
	}
	n.name = name
	id, err := newPendingID("lg-")
	if err != nil {
		n.endedAt = l.s.waitClock().Now()
		return
	}
	req := NodeLogs{ID: id, Org: l.org, App: l.app, Service: sel.Service, Resource: sel.Resource, Containers: cs, Since: since, Follow: true}
	// An agent older than follows refuses a read without a max, and would
	// never answer as one that cannot follow; with a small max it answers a
	// past read, told apart by its first line. A follow ignores Max, and
	// the server caps no follow's upload.
	req.Max = logsSlack
	pl := newPending[NodeLogs, outsideText](l.org, node, id, req)
	n.pl, n.active, n.left, n.endedAt = pl, true, false, time.Time{}
	n.version = l.s.follow.version(nodeKey(node))
	n.old = false // read sets it again only when this ask is answered as a past read
	l.s.logReads.add(pl)
	l.s.wake.notify(nodeKey(node))
	l.wg.Add(1)
	go l.source(n, pl, name, joined)
}

// leave closes node's part of the follow: "# node <name> left" is shown
// once its follow ended (at once when none is active). The node is
// forgotten: asking it again later is a join.
func (l *liveLogs) leave(node string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.nodes[node]
	if n == nil || l.ctx.Err() != nil {
		return
	}
	delete(l.nodes, node)
	if n.active {
		n.left = true
		n.pl.stop(errLogsReaderGone)
		return
	}
	name := n.name
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		l.notice("# node %s left\n", name)
	}()
}

// source reads one node's follow into the merge until it ends, then marks
// the node inactive and drops its pending entry.
func (l *liveLogs) source(n *liveNode, pl *pendingLogs, name string, joined bool) {
	defer l.wg.Done()
	if joined {
		l.notice("# node %s joined\n", name)
	}
	marker := l.read(n, pl, name)
	l.s.logReads.drop(pl)
	pl.stop(errLogsReaderGone) // an upload still going is answered now
	if marker != "" {
		l.notice("# node %s%s\n", name, marker)
	}
	l.mu.Lock()
	n.active, n.endedAt = false, l.s.waitClock().Now()
	left := n.left
	l.mu.Unlock()
	if left {
		l.notice("# node %s left\n", name)
	}
}

// read waits for the node's answer and passes its lines on. It returns
// the marker its end shows after "# node <name>" ("" for none).
func (l *liveLogs) read(n *liveNode, pl *pendingLogs, name string) string {
	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	var refusal outsideText
	select {
	case refusal = <-pl.answer:
	case <-l.ctx.Done():
		return ""
	case <-pl.gone: // leave: no marker, the source shows "left"
		return ""
	case <-timer.C:
		if !l.s.logReads.drop(pl) {
			return fmt.Sprintf(" did not answer within %s", l.wait)
		}
		refusal = <-pl.answer
	}
	if refusal.given() {
		return ": " + l.s.takeRefusal(l.ctx, l.org, l.app, refusal)
	}
	br := bufio.NewReaderSize(pl.pr, logsLineBuf)
	line, err := br.ReadSlice('\n')
	if string(line) != LogFollowHello {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return l.cutMarker(err)
		}
		// An older agent answered as a past read: drop the rest unread.
		l.mu.Lock()
		shown := n.oldShown
		n.old, n.oldShown = true, true
		l.mu.Unlock()
		if shown {
			return ""
		}
		return ": its agent cannot follow logs; upgrade it"
	}
	l.mu.Lock()
	n.old = false // upgraded: its ends are re-asked as any node's
	l.mu.Unlock()
	for {
		line, err = br.ReadSlice('\n')
		more := errors.Is(err, bufio.ErrBufferFull)
		if len(line) > 0 && !bytes.HasPrefix(line, []byte("#!")) {
			if t, ok := LogLineTime(line); ok {
				// The largest, not the last: a node's containers' lines
				// come in arrival order, and a re-ask resumes after it.
				l.mu.Lock()
				if t.After(n.lastLine) {
					n.lastLine = t
				}
				if t.After(l.sent[n.id]) {
					l.sent[n.id] = t
				}
				l.mu.Unlock()
			}
			if l.write(line) != nil {
				return ""
			}
		}
		for more { // past the buffer: longer than any line a node sends; cut
			_, err = br.ReadSlice('\n')
			more = errors.Is(err, bufio.ErrBufferFull)
		}
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			return ": its follow ended"
		default:
			return l.cutMarker(err)
		}
	}
}

// cutMarker is the marker of a node's answer that failed with err: none
// when the follow's own end (Close, leave) failed it.
func (l *liveLogs) cutMarker(err error) string {
	if errors.Is(err, errLogsReaderGone) || errors.Is(err, io.ErrClosedPipe) || l.ctx.Err() != nil {
		return ""
	}
	return ": its answer was cut short"
}

// write sends line to the reader whole, ending in a newline. A reader
// that takes nothing for the idle time, or left, ends the follow. It waits
// for the gate first, without the idle time running.
func (l *liveLogs) write(line []byte) error {
	if l.gate != nil {
		select {
		case <-l.gate:
		case <-l.ctx.Done():
			return errLogsReaderGone
		}
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	w := idleWriter{pw: l.merged, idle: l.idle}
	_, err := w.Write(line)
	if err == nil && line[len(line)-1] != '\n' {
		_, err = io.WriteString(w, "\n")
	}
	if err != nil {
		l.cancel()
	}
	return err
}

// notice sends a "# " line of the server's own (format ends in "\n").
func (l *liveLogs) notice(format string, args ...any) {
	_ = l.write(fmt.Appendf(nil, format, args...))
}

// states is a copy of the nodes' states, by node ID.
func (l *liveLogs) states() map[string]liveNode {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]liveNode, len(l.nodes))
	for id, n := range l.nodes {
		out[id] = *n
	}
	return out
}

// resumeFrom is where node's next follow starts: just past the largest
// line time this follow showed from it (before it left, too), or t0 when
// it showed none. Nothing is shown twice, and nothing from t0 on is lost.
func (l *liveLogs) resumeFrom(node string, t0 time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := l.sent[node]; !t.IsZero() {
		return t.Add(time.Nanosecond)
	}
	return t0
}

// A follow's caps and tracking.
const (
	// maxOrgLogFollows is how many follows an organisation may have open.
	maxOrgLogFollows = 16
	// maxNodeLogFollows is how many follows a node serves at most (the
	// agent's own limit, which stays as a backstop).
	maxNodeLogFollows = 8
	// defaultFollowEvery is how often a follow checks which nodes hold its
	// app, unless the service sets followEvery.
	defaultFollowEvery = 10 * time.Second
	// defaultFollowBackoff is how long a node whose follow ended waits
	// before it is asked again, unless the service sets followBase. It
	// doubles, up to maxFollowBackoff, while the node's follows last less
	// than followSettled, and starts again once one lasts that long.
	defaultFollowBackoff = 10 * time.Second
	maxFollowBackoff     = time.Minute
	followSettled        = time.Minute
)

// followLogs opens a follow of org's app (of service, or all with ""):
// the past part, from since before T0 (now) to T0 (pastLogs: the store
// for the telemetry node when q is not nil), then the live part from T0,
// every node holding the app following it (liveLogs), the telemetry node
// included. The live requests go out with the past read; their lines are
// taken only once the past part ended. The follow tracks the app's nodes
// every followEvery (followTracker) and ends only when ctx ends or the
// caller closes it. It is refused (KindConflict) when org already has
// maxOrgLogFollows open, or a node it would ask already serves
// maxNodeLogFollows.
func (s *Service) followLogs(ctx context.Context, snap *settings.Snapshot, q *telemetry.Query, sc *store.Scoped, app, service string, since time.Duration) (io.ReadCloser, error) {
	org := sc.Org()
	cs, _, sel, err := s.logContainers(ctx, sc, app, service)
	if err != nil {
		return nil, err
	}
	names, err := s.nodeNames(ctx, org)
	if err != nil {
		return nil, err
	}
	var holding []string
	for node, c := range cs {
		if len(c) > 0 {
			holding = append(holding, node)
		}
	}
	slices.Sort(holding)
	if err := s.admitFollow(org, holding, names); err != nil {
		return nil, err
	}
	t0 := s.waitClock().Now()
	past, err := s.pastLogs(ctx, snap, q, sc, app, service, since, t0)
	if err != nil {
		s.releaseFollow(org)
		return nil, err
	}
	pastEnded := make(chan struct{})
	live := newLiveLogs(s, org, app, pastEnded)
	every := s.followEvery
	if every <= 0 {
		every = defaultFollowEvery
	}
	base := s.followBase
	if base <= 0 {
		base = defaultFollowBackoff
	}
	tr := &followTracker{s: s, live: live, sc: sc, org: org, app: app, service: service, t0: t0, base: base, nodes: map[string]*trackedNode{}}
	for _, node := range holding {
		live.ask(node, names.of(node), sel, cs[node], t0, false)
		tr.nodes[node] = &trackedNode{askedAt: t0, delay: base}
	}
	tctx, stopTrack := context.WithCancel(context.WithoutCancel(ctx))
	f := &followReader{
		Reader: io.MultiReader(&pastPart{Reader: past, ended: pastEnded}, live),
		past:   past, live: live, stopTrack: stopTrack, tracked: make(chan struct{}),
		release: func() { s.releaseFollow(org) },
	}
	go tr.run(tctx, every, f.tracked)
	f.hook(context.AfterFunc(ctx, func() { f.Close() }))
	return f, nil
}

// admitFollow counts a new follow of org that asks nodes, or refuses it
// when org has maxOrgLogFollows open or a node already serves
// maxNodeLogFollows, counted over every organisation: the cap is the
// node's, as its agent keeps it, and the refusal names no organisation.
// releaseFollow undoes it.
func (s *Service) admitFollow(org string, nodes []string, names nodeNames) error {
	s.followMu.Lock()
	defer s.followMu.Unlock()
	if s.followsOpen[org] >= maxOrgLogFollows {
		return serviceErr(KindConflict, "too many log streams are open; close one")
	}
	follows := func(r NodeLogs) bool { return r.Follow }
	for _, node := range nodes {
		if s.logReads.count(node, follows) >= maxNodeLogFollows {
			return serviceErr(KindConflict, "node %s is already following %d log streams; close one", names.of(node), maxNodeLogFollows)
		}
	}
	s.followsOpen[org]++
	return nil
}

// releaseFollow ends the count of a follow admitFollow admitted.
func (s *Service) releaseFollow(org string) {
	s.followMu.Lock()
	defer s.followMu.Unlock()
	if s.followsOpen[org]--; s.followsOpen[org] <= 0 {
		delete(s.followsOpen, org)
	}
}

// nodeNames is org's node names by node ID.
type nodeNames map[string]string

// of is node's name, or its ID when it has none (a node since removed).
func (n nodeNames) of(node string) string {
	if name := n[node]; name != "" {
		return name
	}
	return node
}

func (s *Service) nodeNames(ctx context.Context, org string) (nodeNames, error) {
	known, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	names := nodeNames{}
	for _, n := range known {
		names[n.ID] = n.Name
	}
	return names, nil
}

// pastPart is a follow's past part; ended closes once it ended (its first
// error, io.EOF included), opening the live part's gate.
type pastPart struct {
	io.Reader
	ended chan struct{}
	once  sync.Once
}

func (p *pastPart) Read(b []byte) (int, error) {
	k, err := p.Reader.Read(b)
	if err != nil {
		p.once.Do(func() { close(p.ended) })
	}
	return k, err
}

// followReader is a follow: its past part, then its live part. Close
// ends both and the tracking, once.
type followReader struct {
	io.Reader
	past      io.Closer
	live      *liveLogs
	stopTrack context.CancelFunc
	tracked   chan struct{} // closed when the tracking ended
	release   func()        // the follow's count
	once      sync.Once

	hookMu sync.Mutex
	unhook func() bool // stops the request context's call of Close
	closed bool        // Close ran: a hook set later is stopped at once
}

// hook keeps stop, the request context's call of Close, for Close to
// stop: a closed follow is then not kept by a context that never ends.
func (f *followReader) hook(stop func() bool) {
	f.hookMu.Lock()
	defer f.hookMu.Unlock()
	if f.closed {
		stop()
		return
	}
	f.unhook = stop
}

func (f *followReader) Close() error {
	f.once.Do(func() {
		f.stopTrack()
		<-f.tracked // no ask after this
		f.live.Close()
		f.past.Close()
		f.release()
		f.hookMu.Lock()
		f.closed = true
		if f.unhook != nil {
			f.unhook()
		}
		f.hookMu.Unlock()
	})
	return nil
}

// followTracker keeps a follow's live part on the nodes holding its app.
// Only its run goroutine uses it once the follow started.
type followTracker struct {
	s    *Service
	live *liveLogs
	// sc is the reader's handle: the app's nodes are tracked through it.
	sc                *store.Scoped
	org, app, service string
	t0                time.Time
	base              time.Duration
	nodes             map[string]*trackedNode // by node ID: the nodes asked and not left
}

// trackedNode is when a node was last asked, and its backoff.
type trackedNode struct {
	askedAt time.Time
	delay   time.Duration
}

// run checks the app's nodes every every until ctx ends, then closes
// done. The tick is a timer re-armed as it fires, before the check, so
// checks stay every apart as with a ticker.
func (tr *followTracker) run(ctx context.Context, every time.Duration, done chan<- struct{}) {
	defer close(done)
	tick := tr.s.waitClock().NewTimer(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C():
			tick.Reset(every)
			tr.check(ctx)
			if tr.s.followChecked != nil {
				tr.s.followChecked()
			}
		}
	}
}

// check matches the live part to the nodes holding the app now: a node
// no longer holding it leaves; a node newly holding it joins; a node
// whose follow ended is asked again once its backoff passed, unless its
// agent cannot follow and still polls with the version it had when it was
// asked (an upgraded agent is asked again; the "cannot follow" notice is
// shown once per node). A join or re-ask starts past the largest line time the
// follow showed from the node, or from T0 when it showed none (a first
// deploy's startup lines are kept). Each ask takes the selector the
// app's nodes call for now: a service named before it was deployed is a
// service's. A failed lookup waits for the next check.
func (tr *followTracker) check(ctx context.Context) {
	cs, _, sel, err := tr.s.logContainers(ctx, tr.sc, tr.app, tr.service)
	if err != nil {
		return
	}
	names, err := tr.s.nodeNames(ctx, tr.org)
	if err != nil {
		return
	}
	now := tr.s.waitClock().Now()
	states := tr.live.states()
	for node := range states {
		if len(cs[node]) == 0 {
			tr.live.leave(node)
			delete(tr.nodes, node)
		}
	}
	for node, c := range cs {
		if len(c) == 0 {
			continue
		}
		st, known := states[node]
		if !known {
			tr.live.ask(node, names.of(node), sel, c, tr.live.resumeFrom(node, tr.t0), true)
			tr.nodes[node] = &trackedNode{askedAt: now, delay: tr.base}
			continue
		}
		tn := tr.nodes[node]
		if tn == nil { // not expected: the two maps change together
			tn = &trackedNode{askedAt: st.endedAt, delay: tr.base}
			tr.nodes[node] = tn
		}
		if st.active {
			continue
		}
		// An agent that cannot follow is asked again only once the version
		// it polls with changed (it was upgraded).
		if st.old && tr.s.follow.version(nodeKey(node)) == st.version {
			continue
		}
		short := st.endedAt.Sub(tn.askedAt) < followSettled
		if !short {
			tn.delay = tr.base
		}
		if now.Before(st.endedAt.Add(tn.delay)) {
			continue
		}
		tr.live.ask(node, names.of(node), sel, c, tr.live.resumeFrom(node, tr.t0), false)
		if short {
			tn.delay = min(2*tn.delay, maxFollowBackoff)
		}
		tn.askedAt = now
	}
}
