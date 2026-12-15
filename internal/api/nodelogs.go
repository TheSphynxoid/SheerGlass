package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// Node log reads. A past read of an app's logs asks each node holding the
// app for its lines, as copy-out does (copy.go): the server keeps one
// request per node in memory only, wakes the node, and waits up to 60 s
// for it to answer. The node fetches the read with its runs and answers
// with one POST of "<RFC3339Nano time> <service> <message>" lines, which
// the server merges by time with the other nodes' as they arrive: each
// node's answer is read through a small buffer, nothing is held whole and
// nothing is stored. A node that does not answer, refuses, or is cut off
// shows as one "# node ..." marker line, and the others still show.
// Markers never carry log content.

const (
	// MaxLogsSince is how far back a log read may start.
	MaxLogsSince = 24 * time.Hour
	// MaxLogsRead is what one log read carries at most, in all; each node
	// read gets an equal share, applied on the node.
	MaxLogsRead int64 = 10 << 20
	// defaultLogsWait is how long a read waits for each node to answer.
	defaultLogsWait = defaultCopyWait
	// logsSlack is what a node's answer may carry past its share (the
	// node's own cut marker, a line's framing).
	logsSlack = 64 << 10
	// logsLineBuf is the buffer each source of a merge is read through: a
	// line's head (a node caps a line at 64 KiB). A past read passes a
	// longer line through in pieces; a follow cuts it at the buffer.
	logsLineBuf = 64<<10 + 4<<10
)

// Control lines of a follow's answer start with "#!" (an app's line starts
// with its time): the server reads them and never shows them.
const (
	// LogFollowHello is a follow's first line, saying the node follows. An
	// agent older than follows answers a follow as a past read, without it.
	LogFollowHello = "#! follow\n"
	// LogKeepAlive is written when a follow wrote nothing for a while, so
	// a quiet follow is not cut as idle.
	LogKeepAlive = "#!\n"
)

var (
	// errLogsReaderGone ends a node's upload when the reader stopped
	// reading (or the read ended).
	errLogsReaderGone = errors.New("the reader stopped reading")
	// errLogsReaderIdle ends a read whose reader took nothing for the idle
	// time.
	errLogsReaderIdle = errors.New("the reader took nothing for too long")
)

// checkLogsSince checks how far back a log read starts: a positive
// duration of at most MaxLogsSince (never clamped).
func checkLogsSince(since time.Duration) error {
	if since <= 0 {
		return serviceErr(KindInvalid, "since must be a positive duration")
	}
	if since > MaxLogsSince {
		return serviceErr(KindInvalid, "since must be at most %s", MaxLogsSince)
	}
	return nil
}

// logsTable holds the pending node log reads. Only readNodeLogs adds
// and removes them.
type logsTable = pendingTable[NodeLogs, outsideText]

func newLogsTable() *logsTable { return newPendingTable[NodeLogs, outsideText]() }

// pendingLogs is one node's part of a log read between the request and
// the node's answer (its refusal, "" for lines). The node's handler
// writes the lines into pw; the merge reads pr.
type pendingLogs = pending[NodeLogs, outsideText]

// AppLogContainers is the containers of a node's assignment a read of
// org's app's logs names: its own (managed, labelled with org and app,
// of service when one is given), never a run's, a platform one, or one
// of another organisation's app of the same name on a shared node. A
// resource's container has Service "" and is named when no service is
// given. It is exported so the agent's tests can check the agent reads
// what the server names.
func AppLogContainers(a model.Assignment, org, app, service string) []NodeLogsContainer {
	return appLogContainers(a, org, app, resolve.LabelService, service)
}

// appLogContainers is AppLogContainers of the containers whose label key
// is name (all of app's with name "").
func appLogContainers(a model.Assignment, org, app, key, name string) []NodeLogsContainer {
	if org == "" || app == resolve.PlatformApp {
		return nil
	}
	var out []NodeLogsContainer
	for _, c := range a.Containers {
		l := c.Labels
		if l[resolve.LabelManaged] != "true" || l[resolve.LabelOrg] != org || l[resolve.LabelApp] != app {
			continue
		}
		if _, run := l[resolve.LabelRun]; run {
			continue
		}
		if name != "" && l[key] != name {
			continue
		}
		out = append(out, NodeLogsContainer{Name: c.Name, Service: l[resolve.LabelService]})
	}
	return out
}

// logSelection is, by node, the containers of frags (the nodes'
// assignments of org's app) a read of name reads, and the store's filter for
// the same lines. name "" is all of app's containers; otherwise it is a
// service's, or, when no node has a service of that name, a resource's
// (a service wins a name it shares). The store has no resource label, so
// a resource's lines are filtered there by its containers' names. sel is
// the agent's selector for a follow of the same lines: Service or
// Resource set to name, both empty for all.
func logSelection(frags map[string]model.Assignment, org, app, name string) (map[string][]NodeLogsContainer, telemetry.LogsFilter, NodeLogs) {
	key, lf := resolve.LabelService, telemetry.LogsFilter{Service: name}
	if name != "" {
		key = resolve.LabelResource
		for _, a := range frags {
			if len(appLogContainers(a, org, app, resolve.LabelService, name)) > 0 {
				key = resolve.LabelService
				break
			}
		}
	}
	out := map[string][]NodeLogsContainer{}
	var names []string
	for node, a := range frags {
		out[node] = appLogContainers(a, org, app, key, name)
		for _, c := range out[node] {
			names = append(names, c.Name)
		}
	}
	if key == resolve.LabelResource && len(names) > 0 {
		slices.Sort(names)
		lf = telemetry.LogsFilter{Containers: names}
	}
	var sel NodeLogs
	switch {
	case name == "":
	case key == resolve.LabelService:
		sel.Service = name
	default:
		sel.Resource = name
	}
	return out, lf, sel
}

// logContainers is logSelection of app's stored fragments, read through
// sc (the reader's handle): by node ID, the containers a read of name
// reads on each node holding app, the store's filter, and a follow's
// selector. An app outside sc's apps holds none.
func (s *Service) logContainers(ctx context.Context, sc *store.Scoped, app, name string) (map[string][]NodeLogsContainer, telemetry.LogsFilter, NodeLogs, error) {
	rows, err := appFragments(ctx, sc, app)
	if err != nil {
		return nil, telemetry.LogsFilter{}, NodeLogs{}, err
	}
	pending, err := pendingRenames(ctx, sc, app)
	if err != nil {
		return nil, telemetry.LogsFilter{}, NodeLogs{}, err
	}
	frags := map[string]model.Assignment{}
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return nil, telemetry.LogsFilter{}, NodeLogs{}, fmt.Errorf("fragment %s on %s: %w", app, r.node, err)
		}
		// A container is read under the name it runs under: its old one
		// until its rename is confirmed.
		keepUnconfirmedNames(&f, pending)
		frags[r.node] = f
	}
	cs, lf, sel := logSelection(frags, sc.Org(), app, name)
	return cs, lf, sel, nil
}

// readNodeLogs reads app's logs (of service, or all with "") from since
// before until to until (since at most MaxLogsSince, else KindInvalid) on
// nodes (node IDs), and returns their lines merged by time (mergeLogs) as
// they arrive. A node with none of app's containers is not asked; each
// node asked gets an equal share of MaxLogsRead and one wait to answer.
// One that does not, or refuses, or whose answer is cut, shows as a
// "# node <name> ..." line. The read ends when ctx ends or the caller
// closes it; the caller must do one of the two (or read to the end).
func (s *Service) readNodeLogs(ctx context.Context, sc *store.Scoped, app, service string, since time.Duration, until time.Time, nodes []string) (io.ReadCloser, error) {
	org := sc.Org()
	if err := checkLogsTarget(app, service); err != nil {
		return nil, err
	}
	if err := checkLogsSince(since); err != nil {
		return nil, err
	}
	var uniq []string
	for _, n := range nodes {
		if !slices.Contains(uniq, n) {
			uniq = append(uniq, n)
		}
	}
	if len(uniq) == 0 {
		return io.NopCloser(strings.NewReader("")), nil
	}
	cs, _, _, err := s.logContainers(ctx, sc, app, service)
	if err != nil {
		return nil, err
	}
	names, err := s.nodeNames(ctx, org)
	if err != nil {
		return nil, err
	}
	wait := s.logsWait
	if wait <= 0 {
		wait = defaultLogsWait
	}
	from := until.Add(-since)

	var asked []string // the nodes read: those holding any of the containers
	for _, node := range uniq {
		if len(cs[node]) > 0 {
			asked = append(asked, node)
		}
	}
	if len(asked) == 0 {
		return io.NopCloser(strings.NewReader("")), nil
	}
	share := MaxLogsRead / int64(len(asked))
	var pls []*pendingLogs
	for _, node := range asked {
		id, err := newPendingID("lg-")
		if err != nil {
			return nil, err
		}
		pls = append(pls, newPending[NodeLogs, outsideText](org, node, id,
			NodeLogs{ID: id, App: app, Containers: cs[node], Since: from, Max: share, Org: org, Until: until}))
	}

	rctx, cancel := context.WithCancel(ctx)
	clk := s.waitClock()
	// The deadline is taken before the nodes can see the reads, so a test
	// on a fake clock that steps past it once they are answered or fetched
	// steps past this deadline, not a later one.
	deadline := clk.Now().Add(wait)
	s.logReads.add(pls...)
	srcs := make([]io.Reader, len(pls))
	for i, pl := range pls {
		srcs[i] = &nodeLogSource{ctx: rctx, t: s.logReads, pl: pl, name: names.of(pl.node), wait: wait, deadline: deadline, clk: clk,
			says: func(refusal outsideText) string { return s.takeRefusal(ctx, org, app, refusal) }}
		s.wake.notify(nodeKey(pl.node))
	}

	out, merged := io.Pipe()
	// The reader leaving (ctx, or Close) fails the nodes' uploads and
	// unblocks the merge at once, wherever it waits.
	context.AfterFunc(rctx, func() {
		for _, pl := range pls {
			pl.stop(errLogsReaderGone)
		}
		merged.CloseWithError(errLogsReaderGone) // no-op once the merge ended
	})
	idle := s.idle()
	go func() {
		defer cancel()
		err := mergeLogs(srcs, idleWriter{pw: merged, idle: idle})
		// The reads leave the table before the reader can see the end, so
		// a caller that has read to EOF finds none of them pending.
		s.logReads.drop(pls...)
		merged.CloseWithError(err) // nil: the reader gets EOF
		for _, pl := range pls {
			pl.stop(errLogsReaderGone) // an upload still going fails now
		}
	}()
	return &logsReader{PipeReader: out, cancel: cancel}, nil
}

// logsStoreDown is the first line of a past read whose telemetry store
// did not answer: the telemetry node's own lines are then read from the
// node. It carries no detail of the failure (the server log does).
const logsStoreDown = "# the telemetry store did not answer; reading its node instead\n"

// pastLogs reads app's past logs, from since before until to until: every
// node holding it through readNodeLogs; with telemetry on (q not nil) the
// telemetry node's lines come from the store instead, merged by time with
// the other nodes'. The store is asked even when the telemetry node holds
// none of the app now, for its history (an app removed or moved off the
// node). A store that cannot be opened is logged, and the telemetry node
// is read like the others, after logsStoreDown.
func (s *Service) pastLogs(ctx context.Context, snap *settings.Snapshot, q *telemetry.Query, sc *store.Scoped, app, service string, since time.Duration, until time.Time) (io.ReadCloser, error) {
	org := sc.Org()
	cs, lf, _, err := s.logContainers(ctx, sc, app, service)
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
	if q == nil {
		return s.readNodeLogs(ctx, sc, app, service, since, until, holding)
	}
	// The store is read by what belongs to the app's id (its containers
	// and runs), never by the org and app labels its running containers
	// were created with.
	ref, err := appTelemetryRef(ctx, sc, app, true, until.Add(-since), until)
	if err != nil {
		return nil, err
	}
	store, err := q.Logs(ctx, ref, lf, since, until)
	if err != nil {
		storeError(err) // logged; the output carries no detail
		rc, err := s.readNodeLogs(ctx, sc, app, service, since, until, holding)
		if err != nil {
			return nil, err
		}
		return &prefixedLogs{Reader: io.MultiReader(strings.NewReader(logsStoreDown), rc), Closer: rc}, nil
	}
	others := holding
	nodes, err := s.st.Nodes(ctx, org)
	if err == nil {
		nodes, err = s.platformNodes(ctx, s.st, nodes)
	}
	if err != nil {
		store.Close()
		return nil, err
	}
	if tp := telemetryNode(snap, nodes); tp != nil {
		others = slices.DeleteFunc(slices.Clone(holding), func(n string) bool { return n == tp.nodeID })
	}
	nodeLines, err := s.readNodeLogs(ctx, sc, app, service, since, until, others)
	if err != nil {
		store.Close()
		return nil, err
	}
	return s.mergeStreams(ctx, &storeSource{ReadCloser: store, ctx: ctx}, nodeLines), nil
}

// logsStoreStopped ends the store's lines when it fails after it opened.
const logsStoreStopped = "# the telemetry store stopped answering; its lines may be incomplete\n"

// storeSource is the telemetry store's lines in a merge. A failure after
// the store opened is logged (storeError) and shows as one marker line,
// without detail, ending the store's lines only: the nodes' go on.
type storeSource struct {
	io.ReadCloser
	ctx  context.Context
	next []byte // the marker still to give
	last byte   // the last byte given
	over bool   // the store's lines ended
}

func (s *storeSource) Read(p []byte) (int, error) {
	if len(s.next) > 0 {
		k := copy(p, s.next)
		s.next = s.next[k:]
		return k, nil
	}
	if s.over {
		return 0, io.EOF
	}
	k, err := s.ReadCloser.Read(p)
	if k > 0 {
		s.last = p[k-1]
	}
	if err == nil || errors.Is(err, io.EOF) || s.ctx.Err() != nil || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, errLogsReaderGone) {
		return k, err
	}
	storeError(err) // logged; the output carries no detail
	s.over = true
	if s.last != 0 && s.last != '\n' {
		s.next = append(s.next, '\n')
	}
	s.next = append(s.next, logsStoreStopped...)
	return k, nil
}

// prefixedLogs is a read with a line given before it.
type prefixedLogs struct {
	io.Reader
	io.Closer
}

// mergeStreams merges the line streams srcs by time (mergeLogs) as they
// arrive. It owns them: closing the result, or ctx ending, closes them
// all; a reader that takes nothing for the idle time is cut as in
// readNodeLogs.
func (s *Service) mergeStreams(ctx context.Context, srcs ...io.ReadCloser) io.ReadCloser {
	rctx, cancel := context.WithCancel(ctx)
	out, merged := io.Pipe()
	context.AfterFunc(rctx, func() {
		for _, r := range srcs {
			r.Close()
		}
		merged.CloseWithError(errLogsReaderGone) // no-op once the merge ended
	})
	rs := make([]io.Reader, len(srcs))
	for i, r := range srcs {
		rs[i] = r
	}
	idle := s.idle()
	go func() {
		defer cancel()
		merged.CloseWithError(mergeLogs(rs, idleWriter{pw: merged, idle: idle}))
	}()
	return &logsReader{PipeReader: out, cancel: cancel}
}

// logsReader is a node log read's merged lines; Close ends the read.
type logsReader struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (r *logsReader) Close() error {
	err := r.PipeReader.Close()
	r.cancel()
	return err
}

// idleWriter writes the merge into its pipe, failing a write the reader
// takes nothing of for idle: a reader that stops reading without leaving
// does not hold the nodes' uploads.
type idleWriter struct {
	pw   *io.PipeWriter
	idle time.Duration
}

func (w idleWriter) Write(p []byte) (int, error) {
	t := time.AfterFunc(w.idle, func() { w.pw.CloseWithError(errLogsReaderIdle) })
	defer t.Stop()
	return w.pw.Write(p)
}

// nodeLogSource is one node's lines in a merge. Its first Read waits for
// the node's answer until the read's deadline; a node that does not
// answer, refuses, or is cut off gives one marker line instead of (or
// after) its lines. It fails only when the reader left.
type nodeLogSource struct {
	ctx      context.Context
	t        *logsTable
	pl       *pendingLogs
	name     string
	wait     time.Duration
	deadline time.Time
	clk      clock.Clock                      // the deadline's clock
	says     func(refusal outsideText) string // what the reader is told
	started  bool
	next     []byte // a marker line still to give
	ended    bool   // nothing after next
	last     byte   // the last byte given
}

func (n *nodeLogSource) Read(p []byte) (int, error) {
	if !n.started {
		n.started = true
		if err := n.await(); err != nil {
			return 0, err
		}
	}
	if len(n.next) > 0 {
		k := copy(p, n.next)
		n.next = n.next[k:]
		return k, nil
	}
	if n.ended {
		return 0, io.EOF
	}
	k, err := n.pl.pr.Read(p)
	if k > 0 {
		n.last = p[k-1]
	}
	if err == nil || errors.Is(err, io.EOF) {
		return k, err
	}
	if errors.Is(err, errLogsReaderGone) || errors.Is(err, io.ErrClosedPipe) || n.ctx.Err() != nil {
		// The reader left: our own close of pr reads as ErrClosedPipe.
		// No marker; the merge ends.
		return k, errLogsReaderGone
	}
	// The node's answer was cut (stalled, over its share, or broken off).
	n.marker("its answer was cut short")
	return k, nil
}

// await waits for the node's answer: lines, a refusal (a marker), or
// none by the deadline (a marker; the read is dropped so a late answer is
// refused).
func (n *nodeLogSource) await() error {
	timer := n.clk.NewTimer(n.deadline.Sub(n.clk.Now()))
	defer timer.Stop()
	var refusal outsideText
	select {
	case refusal = <-n.pl.answer:
	case <-n.ctx.Done():
		return errLogsReaderGone
	case <-timer.C():
		if !n.t.drop(n.pl) {
			n.next = fmt.Appendf(nil, "# node %s did not answer within %s\n", n.name, n.wait)
			n.ended = true
			return nil
		}
		refusal = <-n.pl.answer
	}
	if refusal.given() {
		n.marker(n.says(refusal))
	}
	return nil
}

// marker ends the node's lines with "# node <name>: <msg>", on a line of
// its own.
func (n *nodeLogSource) marker(msg string) {
	if n.last != 0 && n.last != '\n' {
		n.next = append(n.next, '\n')
	}
	n.next = fmt.Appendf(n.next, "# node %s: %s\n", n.name, msg)
	n.ended = true
}

// mergeLogs merges srcs' lines into w by time: each line's first field,
// parsed as time.RFC3339Nano, earliest first (ties in srcs' order). A line
// that does not parse, a "# " marker among them, goes out at once, ahead
// of the timestamped lines still waiting. Every line goes out ending in a
// newline. Each source is read through a small buffer; a line longer than
// it is passed through in pieces. A source's read error ends the merge
// with it.
func mergeLogs(srcs []io.Reader, w io.Writer) error {
	hs := make([]*mergeSource, len(srcs))
	for i, r := range srcs {
		hs[i] = &mergeSource{br: bufio.NewReaderSize(r, logsLineBuf)}
	}
	for {
		best := -1
		for i, h := range hs {
			if !h.ready && !h.done {
				if err := h.fill(w); err != nil {
					return err
				}
			}
			if h.ready && (best < 0 || h.t.Before(hs[best].t)) {
				best = i
			}
		}
		if best < 0 {
			return nil
		}
		hs[best].ready = false
		if err := hs[best].emit(w); err != nil {
			return err
		}
	}
}

// mergeSource is one source of mergeLogs and its head line.
type mergeSource struct {
	br    *bufio.Reader
	line  []byte    // the head line (in br's buffer)
	more  bool      // line goes on past the buffer
	err   error     // the source's end, met after line
	t     time.Time // line's time, when ready
	ready bool      // line is timestamped and waits its turn
	done  bool
}

// fill reads h's next timestamped line, sending every other line it meets
// on the way to w at once.
func (h *mergeSource) fill(w io.Writer) error {
	for {
		if h.err != nil {
			if errors.Is(h.err, io.EOF) {
				h.done = true
				return nil
			}
			return h.err
		}
		h.read()
		if len(h.line) == 0 {
			continue
		}
		if t, ok := LogLineTime(h.line); ok {
			h.t, h.ready = t, true
			return nil
		}
		if err := h.emit(w); err != nil {
			return err
		}
	}
}

// read reads the next line (or its head) into h.line.
func (h *mergeSource) read() {
	line, err := h.br.ReadSlice('\n')
	h.line, h.more = line, errors.Is(err, bufio.ErrBufferFull)
	if err != nil && !h.more {
		h.err = err
	}
}

// emit sends h's head line to w, the rest of a long one included.
func (h *mergeSource) emit(w io.Writer) error {
	for {
		if _, err := w.Write(h.line); err != nil {
			return err
		}
		if !h.more {
			break
		}
		h.read()
	}
	if n := len(h.line); n == 0 || h.line[n-1] != '\n' {
		_, err := io.WriteString(w, "\n")
		return err
	}
	return nil
}

// LogLineTime parses a line's first field as time.RFC3339Nano: false for
// a marker ("# ...") or a line without a time. The UI resumes a stream
// after the time of the last line it sent.
func LogLineTime(line []byte) (time.Time, bool) {
	f := bytes.TrimRight(line, "\r\n")
	if i := bytes.IndexByte(f, ' '); i >= 0 {
		f = f[:i]
	}
	if len(f) == 0 || f[0] == '#' {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, string(f))
	return t, err == nil
}

// handleLogsAnswer answers POST /v1/nodes/{id}/logs/{req}: the node's
// answer to a log read it was handed, either X-SheerGlass-Error (no
// body) or its lines: a past read's at most its max plus 64 KiB, a
// follow's without limit. The lines go straight into the merge; 204 once
// all of them went. 404 for a read that is not this node's, not handed
// out or already answered; 410 when the reader stopped reading, at once
// (even while the node sends nothing, as a quiet follow does) and without
// reading the rest of the upload; 413 past the limit.
func (s *Server) handleLogsAnswer(w http.ResponseWriter, r *http.Request, p principal) {
	refusal := refusalHeader(r)
	orgs, err := s.nodeScope(p).Orgs(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	pl := s.logReads.claim(orgs, p.nodeID, r.PathValue("req"), refusal)
	if pl == nil {
		// Close the connection after the answer rather than drain the
		// upload: a follow's (one the reader left before it came) never
		// ends by itself. The connection is not reused, so its read
		// deadline stays in the past and the server's drain fails at once.
		w.Header().Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		writeError(w, http.StatusNotFound, "no such log read")
		return
	}
	if refusal.given() {
		pl.pw.Close()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rc := http.NewResponseController(w)
	var upload io.Reader = r.Body
	if !pl.req.Follow {
		upload = http.MaxBytesReader(w, r.Body, pl.req.Max+logsSlack)
	}
	body := &idleReader{r: upload, rc: rc, idle: s.idle()}
	defer func() {
		// A cut upload keeps its read deadline in the past: the server then
		// closes the connection after the answer instead of first draining
		// the upload, which a quiet follow would hold until the idle cut.
		// finish may already have been called (a whole upload): it then
		// reports the same.
		if !body.finish() {
			_ = rc.SetReadDeadline(time.Time{})
		}
	}()
	watched := make(chan struct{})
	defer close(watched)
	go func() {
		select {
		case <-pl.gone: // the reader stopped reading: stop waiting for the node
			body.cut(errLogsReaderGone)
		case <-watched:
		}
	}()
	_, err = io.Copy(pl.pw, body)
	var tooBig *http.MaxBytesError
	switch {
	case err == nil:
		body.finish() // all read: a reader leaving now must not cut the connection
		pl.pw.Close()
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errLogsReaderGone), errors.Is(err, io.ErrClosedPipe):
		// A cut moved the read deadline: the connection is not reused, whether
		// the server's background read saw the deadline or not (it cancels the
		// connection's context, which every later request on it would inherit).
		w.Header().Set("Connection", "close")
		body.cut(errLogsReaderGone) // a write that failed first: do not drain
		writeError(w, http.StatusGone, "the reader stopped reading")
	case errors.As(err, &tooBig):
		w.Header().Set("Connection", "close")
		pl.pw.CloseWithError(err)
		writeError(w, http.StatusRequestEntityTooLarge, "the answer is over the read's max")
	default:
		w.Header().Set("Connection", "close")
		pl.pw.CloseWithError(err)
		writeError(w, http.StatusBadRequest, "could not read the answer (stalled, or cut short)")
	}
}
