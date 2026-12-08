package api

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// The live part of a log follow. Each node holding the app is asked to
// follow (NodeLogs.Follow) and answers with one upload that lasts as long
// as the follow: LogFollowHello, then its lines as they come, keep-alives
// (LogKeepAlive) when quiet, and "# " notices. The server merges the
// nodes' lines in arrival order, line by line, so a quiet node holds back
// no other. Control lines ("#!") are dropped. A node whose first line is
// not LogFollowHello (or that ends before one) runs an agent older than
// follows: its answer is dropped whole and the reader is told once. A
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
	sel      NodeLogs // the follow's selector: Org, App, Service or Resource
	idle     time.Duration
	wait     time.Duration
	ctx      context.Context // ends with Close, or a reader cut as idle
	cancel   context.CancelFunc
	out      *io.PipeReader
	merged   *io.PipeWriter
	wmu      sync.Mutex // one line at a time into merged
	wg       sync.WaitGroup

	mu    sync.Mutex
	nodes map[string]*liveNode // by node ID; guarded by mu
}

// liveNode is one node's part of a follow, guarded by its liveLogs' mu.
type liveNode struct {
	name     string
	pl       *pendingLogs // the node's current follow (nil before its first)
	lastLine time.Time    // the time of the last timed line it sent
	endedAt  time.Time    // when its last follow ended (zero while active)
	old      bool         // its agent cannot follow (its notice was shown)
	active   bool         // its follow is asked or running
	left     bool         // leave closed it: its end shows "# node <name> left"
}

// newLiveLogs returns the live part of a follow of org's app, with the
// selector sel (Org, App, and Service or Resource: both empty for all the
// app's containers). It asks no node yet. It ends only with Close.
func newLiveLogs(s *Service, org, app string, sel NodeLogs) *liveLogs {
	ctx, cancel := context.WithCancel(context.Background())
	out, merged := io.Pipe()
	wait := s.logsWait
	if wait <= 0 {
		wait = defaultLogsWait
	}
	l := &liveLogs{
		s: s, org: org, app: app, sel: sel, idle: s.idle(), wait: wait,
		ctx: ctx, cancel: cancel, out: out, merged: merged, nodes: map[string]*liveNode{},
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

// ask asks node (shown as name) to follow from since, the containers cs
// first (the agent adds any other its selector admits). With joined the
// reader is told "# node <name> joined" first. It does nothing while the
// node's follow is active, or once the follow ended.
func (l *liveLogs) ask(node, name string, cs []NodeLogsContainer, since time.Time, joined bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil {
		return
	}
	n := l.nodes[node]
	if n == nil {
		n = &liveNode{}
		l.nodes[node] = n
	}
	if n.active {
		return
	}
	n.name = name
	id, err := newPendingID("lg-")
	if err != nil {
		n.endedAt = l.s.now()
		return
	}
	req := l.sel
	req.ID, req.Org, req.App, req.Containers, req.Since, req.Follow = id, l.org, l.app, cs, since, true
	// An agent older than follows refuses a read without a max, and would
	// never answer as one that cannot follow; with a small max it answers a
	// past read, told apart by its first line. A follow ignores Max, and
	// the server caps no follow's upload.
	req.Max, req.Until = logsSlack, time.Time{}
	pl := newPending[NodeLogs, string](l.org, node, id, req)
	n.pl, n.active, n.left, n.endedAt = pl, true, false, time.Time{}
	l.s.logReads.add(pl)
	l.s.wake.notify(nodeKey(l.org, node))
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
	n.active, n.endedAt = false, l.s.now()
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
	var refusal string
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
	if refusal != "" {
		return ": " + refusal
	}
	br := bufio.NewReaderSize(pl.pr, logsLineBuf)
	line, err := br.ReadSlice('\n')
	if string(line) != LogFollowHello {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return l.cutMarker(err)
		}
		// An older agent answered as a past read: drop the rest unread.
		l.mu.Lock()
		shown := n.old
		n.old = true
		l.mu.Unlock()
		if shown {
			return ""
		}
		return ": its agent cannot follow logs; upgrade it"
	}
	for {
		line, err = br.ReadSlice('\n')
		more := errors.Is(err, bufio.ErrBufferFull)
		if len(line) > 0 && !bytes.HasPrefix(line, []byte("#!")) {
			if t, ok := LogLineTime(line); ok {
				l.mu.Lock()
				n.lastLine = t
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
// that takes nothing for the idle time, or left, ends the follow.
func (l *liveLogs) write(line []byte) error {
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
