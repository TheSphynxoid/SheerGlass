package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeFollower is a fake node of a follow test: its client and ID.
type fakeFollower struct {
	c    *Client
	id   string
	name string
}

// startFollow opens a live read of galerie and asks nodes to follow from
// now.
func startFollow(t *testing.T, f *fixture, nodes ...fakeFollower) *liveLogs {
	t.Helper()
	svc := f.srv.Service()
	cs, _, sel, err := svc.logContainers(context.Background(), allApps(f.st, org), "galerie", "")
	if err != nil {
		t.Fatal(err)
	}
	l := newLiveLogs(svc, org, "galerie", nil)
	t.Cleanup(func() { l.Close() })
	for _, n := range nodes {
		l.ask(n.id, n.name, sel, cs[n.id], svc.now(), false)
	}
	return l
}

// followLines reads r's lines as they come.
func followLines(r io.Reader) <-chan string {
	ch := make(chan string, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	return ch
}

// nextLine waits for l's next line.
func nextLine(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case s, ok := <-ch:
		if !ok {
			t.Fatal("the follow ended")
		}
		return s
	case <-time.After(testwait.Ceiling):
		t.Fatal("no line from the follow")
		return ""
	}
}

// noLineYet checks that no line of ch is there now. It does not wait.
func noLineYet(t *testing.T, ch <-chan string) {
	t.Helper()
	select {
	case s, ok := <-ch:
		if ok {
			t.Errorf("unexpected line %q", s)
		}
	default:
	}
}

// noMoreLines closes the follow c and checks that its lines, ch, end with
// none after those already read. A line written before the close has
// passed the pipe the follow is read from, so it comes out before the end:
// a line no wait would have caught is not missed.
func noMoreLines(t *testing.T, c io.Closer, ch <-chan string) {
	t.Helper()
	c.Close()
	timeout := time.After(testwait.Ceiling)
	for {
		select {
		case s, ok := <-ch:
			if !ok {
				return
			}
			t.Errorf("unexpected line %q", s)
		case <-timeout:
			t.Fatal("the follow did not end after Close")
		}
	}
}

// waitAnswered waits until n log reads are answered: their nodes'
// uploads are claimed, and wait on their node.
func waitAnswered(t *testing.T, f *fixture, n int) {
	t.Helper()
	svc := f.srv.Service()
	testwait.For(t, fmt.Sprintf("%d answered log reads", n), func() bool {
		svc.logReads.mu.Lock()
		defer svc.logReads.mu.Unlock()
		k := 0
		for _, p := range svc.logReads.m {
			if p.answered {
				k++
			}
		}
		return k >= n
	})
}

// onFakeClock puts the service's waits (waitClock) on a fake clock of the
// test's own, started at the real time, and returns it.
func onFakeClock(f *fixture) *clock.Fake {
	fk := clock.NewFake(time.Now())
	f.srv.Service().clk = fk
	return fk
}

// followTicker steps a follow's tracking on the fake clock fk. Set before
// the follow opens; each tick fires the tracker's next check and returns
// once that check ended, so what it did or did not ask is settled.
func followTicker(t *testing.T, f *fixture, fk *clock.Fake, every time.Duration) (tick func()) {
	t.Helper()
	svc := f.srv.Service()
	checked := make(chan struct{})
	svc.followEvery = every
	svc.followChecked = func() { checked <- struct{}{} }
	return func() {
		t.Helper()
		fk.BlockUntil(1) // the tracker's tick: the only timer on fk once the past read is answered
		fk.Advance(every)
		select {
		case <-checked:
		case <-time.After(testwait.Ceiling):
			t.Fatal("the follow's check did not run")
		}
	}
}

// liveUpload is a node's follow answer the test writes as it goes.
type liveUpload struct {
	pw   *io.PipeWriter
	done <-chan error
}

// answerLive fetches the node's follow and starts its answer, writing
// first.
func answerLive(t *testing.T, n fakeFollower, first string) *liveUpload {
	t.Helper()
	return answerLiveTo(t, n, nextLogs(t, n.c, n.id), first)
}

// answerLiveTo starts the node's answer to its follow r, writing first.
func answerLiveTo(t *testing.T, n fakeFollower, r NodeLogs, first string) *liveUpload {
	t.Helper()
	if !r.Follow || r.Org != org || r.App != "galerie" || r.Since.IsZero() {
		t.Fatalf("follow request %+v", r)
	}
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	u := &liveUpload{pw: pw, done: answerAsync(n.c, n.id, r.ID, pr)}
	if first != "" {
		u.write(t, first)
	}
	return u
}

func (u *liveUpload) write(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(u.pw, s); err != nil {
		t.Fatalf("upload write: %v", err)
	}
}

// ended waits for the upload to end and returns its error. The wait is
// testwait.Ceiling: an end that waited for the node's next write (a
// keep-alive, none of which these tests send) or the idle time (2 min)
// would not come within it.
func (u *liveUpload) ended(t *testing.T) error {
	t.Helper()
	select {
	case err := <-u.done:
		return err
	case <-time.After(testwait.Ceiling):
		t.Fatalf("the node's upload did not end within %s", testwait.Ceiling)
		return nil
	}
}

func liveNodeState(l *liveLogs, node string) liveNode {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := l.nodes[node]; n != nil {
		return *n
	}
	return liveNode{}
}

func TestFollowMergesInArrivalOrder(t *testing.T) {
	f, other, otherID := twoNodes(t)
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	l := startFollow(t, f, a, b)
	ch := followLines(l)
	ua := answerLive(t, a, LogFollowHello)
	answerLive(t, b, LogFollowHello) // quiet
	// A later line of A's goes out though B, quiet, may still send an
	// earlier one.
	ua.write(t, "2026-12-08T10:00:05Z web a1\n")
	if got := nextLine(t, ch); got != "2026-12-08T10:00:05Z web a1" {
		t.Fatalf("line %q", got)
	}
	ua.write(t, "2026-12-08T10:00:06Z web a2\n")
	if got := nextLine(t, ch); got != "2026-12-08T10:00:06Z web a2" {
		t.Fatalf("line %q", got)
	}
	if st := liveNodeState(l, f.nodeID); !st.active || !st.lastLine.Equal(time.Date(2026, 12, 8, 10, 0, 6, 0, time.UTC)) {
		t.Errorf("node A %+v", st)
	}
}

func TestFollowDropsControlLines(t *testing.T) {
	f := deployedGalerie(t)
	a := fakeFollower{f.node, f.nodeID, "box"}
	l := startFollow(t, f, a)
	ch := followLines(l)
	u := answerLive(t, a, LogFollowHello+LogKeepAlive+"2026-12-08T10:00:00Z web l1\n"+LogKeepAlive+"#! later\n# following sg-galerie-web\n2026-12-08T10:00:01Z web l2")
	u.write(t, "\n")
	for _, want := range []string{"2026-12-08T10:00:00Z web l1", "# following sg-galerie-web", "2026-12-08T10:00:01Z web l2"} {
		if got := nextLine(t, ch); got != want {
			t.Fatalf("line %q, want %q", got, want)
		}
	}
	// Nothing of the control lines shows: the next line out is the one
	// written after them.
	u.write(t, LogKeepAlive+LogFollowHello+"2026-12-08T10:00:02Z web l3\n")
	if got := nextLine(t, ch); got != "2026-12-08T10:00:02Z web l3" {
		t.Errorf("line %q after the control lines, want l3", got)
	}
}

// olderAgent answers the node's next log read as a released agent (v0.9.0
// to v0.11.2) does: it knows nothing of Follow or Until, refuses a read
// without a max, and otherwise answers a past read from Since with body.
func olderAgent(t *testing.T, n fakeFollower, body string) <-chan error {
	t.Helper()
	r := nextLogs(t, n.c, n.id)
	if r.Max <= 0 {
		done := make(chan error, 1)
		done <- n.c.RefuseLogs(context.Background(), n.id, r.ID, "the read has no max")
		return done
	}
	return answerAsync(n.c, n.id, r.ID, strings.NewReader(body))
}

func TestFollowOlderAgentNotice(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"lines", "2026-12-08T10:00:00Z web old1\n2026-12-08T10:00:01Z web old2\n"},
		{"no lines", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, other, otherID := twoNodes(t)
			a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
			l := startFollow(t, f, a, b)
			ch := followLines(l)
			da := olderAgent(t, a, tc.body)
			ub := answerLive(t, b, LogFollowHello+"2026-12-08T10:00:02Z web b1\n")
			got := []string{nextLine(t, ch), nextLine(t, ch)}
			ub.write(t, "2026-12-08T10:00:03Z web b2\n")
			got = append(got, nextLine(t, ch))
			// box's part ended: its lines are all out. Nothing more of it
			// shows before box2's next line.
			st := waitInactive(t, l, f.nodeID)
			ub.write(t, "2026-12-08T10:00:04Z web b3\n")
			if next := nextLine(t, ch); next != "2026-12-08T10:00:04Z web b3" {
				t.Errorf("line %q, want b3", next)
			}
			joined := strings.Join(got, "\n")
			if n := strings.Count(joined, "# node box: its agent cannot follow logs; upgrade it"); n != 1 {
				t.Errorf("notice %d times in %q", n, joined)
			}
			if strings.Contains(joined, "old") || !strings.Contains(joined, "b1") || !strings.Contains(joined, "b2") {
				t.Errorf("lines %q", joined)
			}
			if !st.old {
				t.Errorf("older node %+v", st)
			}
			select {
			case <-da:
			case <-time.After(testwait.Ceiling):
				t.Error("the older agent's answer did not end")
			}
		})
	}
}

// A follow whose upload ends (the agent stopped it) shows that it ended.
func TestFollowEndShown(t *testing.T) {
	f := deployedGalerie(t)
	a := fakeFollower{f.node, f.nodeID, "box"}
	l := startFollow(t, f, a)
	ch := followLines(l)
	u := answerLive(t, a, LogFollowHello+"2026-12-08T10:00:00Z web a1\n")
	if got := nextLine(t, ch); got != "2026-12-08T10:00:00Z web a1" {
		t.Fatalf("line %q", got)
	}
	u.pw.Close()
	if got := nextLine(t, ch); got != "# node box: its follow ended" {
		t.Errorf("line %q", got)
	}
	if err := u.ended(t); err != nil {
		t.Errorf("upload: %v", err)
	}
	waitInactive(t, l, f.nodeID)
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
}

// Leaving a node that has not answered yet shows only that it left, and
// leaves nothing to hand out.
func TestFollowLeaveBeforeAnswer(t *testing.T) {
	f := deployedGalerie(t)
	l := startFollow(t, f, fakeFollower{f.node, f.nodeID, "box"}) // never polls
	ch := followLines(l)
	l.leave(f.nodeID)
	if got := nextLine(t, ch); got != "# node box left" {
		t.Errorf("line %q", got)
	}
	noMoreLines(t, l, ch)
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
}

// The idle time is a read deadline on the node's connection, on real time
// (no clock seam reaches it; a follow-up): 5 s against keep-alives 20 ms
// apart, a hundredfold margin, and the follow lasts past it.
func TestFollowQuietNodeIsNotCut(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 5 * time.Second
	a := fakeFollower{f.node, f.nodeID, "box"}
	l := startFollow(t, f, a)
	ch := followLines(l)
	u := answerLive(t, a, LogFollowHello)
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
		u.write(t, LogKeepAlive)
	}
	select {
	case err := <-u.done:
		t.Fatalf("the quiet follow was cut: %v", err)
	default:
	}
	noLineYet(t, ch)
	if st := liveNodeState(l, f.nodeID); !st.active {
		t.Errorf("node %+v", st)
	}
	u.write(t, "2026-12-08T10:00:00Z web after\n")
	if got := nextLine(t, ch); got != "2026-12-08T10:00:00Z web after" {
		t.Errorf("line %q", got)
	}
}

// The reader leaving ends every node's upload at once, quiet ones
// included (without waiting for their next keep-alive), and leaves
// nothing pending.
func TestFollowReaderLeavingEndsEveryNode(t *testing.T) {
	f, other, otherID := twoNodes(t)
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	l := startFollow(t, f, a, b)
	ch := followLines(l)
	ua := answerLive(t, a, LogFollowHello+"2026-12-08T10:00:00Z web a1\n")
	ub := answerLive(t, b, LogFollowHello)
	nextLine(t, ch)
	waitAnswered(t, f, 2) // both uploads now wait for their node
	// A Close that waited for the quiet node's next keep-alive would wait
	// for ever: this one sends none.
	closed := make(chan struct{})
	go func() { l.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(testwait.Ceiling):
		t.Fatal("Close waited on a quiet node")
	}
	for _, u := range []*liveUpload{ua, ub} {
		wantStatus(t, u.ended(t), http.StatusGone)
	}
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
	select {
	case _, ok := <-ch:
		if ok {
			t.Error("a line after Close")
		}
	case <-time.After(testwait.Ceiling):
		t.Error("the reader still reads after Close")
	}
}

// A node that does not take its follow within the wait is marked and
// ends; nothing stays pending.
func TestFollowNodeNotAnsweringMarked(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().logsWait = 100 * time.Millisecond
	l := startFollow(t, f, fakeFollower{f.node, f.nodeID, "box"})
	ch := followLines(l)
	if got := nextLine(t, ch); got != "# node box did not answer within 100ms" {
		t.Errorf("line %q", got)
	}
	waitInactive(t, l, f.nodeID)
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
}

// waitInactive waits for node's part of l to end (its marker goes out
// first).
func waitInactive(t *testing.T, l *liveLogs, node string) liveNode {
	t.Helper()
	var st liveNode
	testwait.For(t, "node "+node+"'s part to end", func() bool {
		st = liveNodeState(l, node)
		return !st.active && !st.endedAt.IsZero()
	})
	return st
}

// leave closes a node's follow with a notice; the node's upload ends.
func TestFollowLeaveEndsTheNode(t *testing.T) {
	f, other, otherID := twoNodes(t)
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	l := startFollow(t, f, a, b)
	ch := followLines(l)
	answerLive(t, a, LogFollowHello)
	ub := answerLive(t, b, LogFollowHello)
	waitAnswered(t, f, 2)
	l.leave(otherID)
	if got := nextLine(t, ch); got != "# node box2 left" {
		t.Errorf("line %q", got)
	}
	wantStatus(t, ub.ended(t), http.StatusGone)
	if n := pendingLogReads(f); n != 1 {
		t.Errorf("%d reads pending, want box's only", n)
	}
}

// A node's follows are counted over every organisation it is granted to:
// the cap is the node's.
func TestPendingCountsFollowsPerNode(t *testing.T) {
	tb := newLogsTable()
	add := func(o, node string, follow bool) {
		id, _ := newPendingID("lg-")
		tb.add(newPending[NodeLogs, outsideText](o, node, id, NodeLogs{ID: id, Follow: follow}))
	}
	add(org, "n1", true)
	add(org, "n1", true)
	add(org, "n1", false)
	add(org, "n2", true)
	add("other", "n1", true)
	follows := func(r NodeLogs) bool { return r.Follow }
	if n := tb.count("n1", follows); n != 3 {
		t.Errorf("n1: %d follows, want 3 (two of org's, one of other's)", n)
	}
	if n := tb.count("n2", follows); n != 1 {
		t.Errorf("n2: %d follows, want 1", n)
	}
	if n := tb.count("n3", follows); n != 0 {
		t.Errorf("n3: %d follows, want 0", n)
	}
}

func TestPastReadUntilGoesToNodes(t *testing.T) {
	f := deployedGalerie(t)
	until := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan error, 1)
	go func() {
		rc, err := f.srv.Service().readNodeLogs(ctx, allApps(f.st, org), "galerie", "", time.Hour, until, []string{f.nodeID})
		if err == nil {
			_, err = io.ReadAll(rc)
			rc.Close()
		}
		ch <- err
	}()
	r := nextLogs(t, f.node, f.nodeID)
	if !r.Until.Equal(until) || !r.Since.Equal(until.Add(-time.Hour)) || r.Org != org || r.Follow {
		t.Errorf("read %+v", r)
	}
	cancel()
	<-ch
}

// openFollow follows galerie's logs (all its containers, the past hour
// first) through Service.Logs; the test's end closes it.
func openFollow(t *testing.T, f *fixture) io.ReadCloser {
	t.Helper()
	return openFollowOf(t, f, "")
}

// openFollowOf is openFollow of galerie's service or resource name.
func openFollowOf(t *testing.T, f *fixture, name string) io.ReadCloser {
	t.Helper()
	rc, err := f.srv.Service().Logs(context.Background(), OwnerActor(org, SourceCLI), "galerie", name, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rc.Close() })
	return rc
}

// nodeReads waits for the node's past read and its follow, which a
// follow's start asks for together.
func nodeReads(t *testing.T, c *Client, nodeID string) (past, live NodeLogs) {
	t.Helper()
	var havePast, haveLive bool
	testwait.ForErr(t, "the past read and the follow handed to the node", func() error {
		nr, err := c.NodeRuns(context.Background(), nodeID, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range nr.Logs {
			switch {
			case r.Follow && !haveLive:
				live, haveLive = r, true
			case !r.Follow && !havePast:
				past, havePast = r, true
			default:
				t.Fatalf("another read %+v", r)
			}
		}
		if havePast && haveLive {
			return nil
		}
		return fmt.Errorf("past read handed out: %v, follow: %v", havePast, haveLive)
	})
	return past, live
}

// lineAt is a node's line of web at tm.
func lineAt(tm time.Time, msg string) string {
	return tm.UTC().Format(time.RFC3339Nano) + " web " + msg
}

func openFollows(f *fixture) int {
	s := f.srv.Service()
	s.followMu.Lock()
	defer s.followMu.Unlock()
	return s.followsOpen[org]
}

// startFollowOf opens a follow and answers the node's past read with
// past; it returns the follow's lines and the node's follow request.
func startFollowOf(t *testing.T, f *fixture, n fakeFollower, past string) (<-chan string, NodeLogs) {
	t.Helper()
	_, ch, live := startFollowLive(t, f, n, past)
	return ch, live
}

// startFollowLive is startFollowOf that also returns the follow's live
// part.
func startFollowLive(t *testing.T, f *fixture, n fakeFollower, past string) (*liveLogs, <-chan string, NodeLogs) {
	t.Helper()
	rc := openFollow(t, f)
	ch := followLines(rc)
	p, live := nodeReads(t, n.c, n.id)
	// A lost past answer would keep the follow's live part shut: wait for it.
	select {
	case err := <-answerAsync(n.c, n.id, p.ID, strings.NewReader(past)):
		if err != nil {
			t.Fatalf("past answer: %v", err)
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("the past answer did not finish")
	}
	// The past read is dropped once its merge ended, its wait for the node
	// (on the service's clock) with it.
	svc := f.srv.Service()
	testwait.For(t, "the past read to end", func() bool {
		svc.logReads.mu.Lock()
		defer svc.logReads.mu.Unlock()
		_, ok := svc.logReads.m[pendingKey(org, p.ID)]
		return !ok
	})
	return rc.(*followReader).live, ch, live
}

func wantLines(t *testing.T, ch <-chan string, want ...string) {
	t.Helper()
	for _, w := range want {
		if got := nextLine(t, ch); got != w {
			t.Fatalf("line %q, want %q", got, w)
		}
	}
}

func TestFollowWithoutTelemetry(t *testing.T) {
	f := deployedGalerie(t)
	a := fakeFollower{f.node, f.nodeID, "box"}
	rc := openFollow(t, f)
	ch := followLines(rc)
	past, live := nodeReads(t, f.node, f.nodeID)
	before, after := lineAt(past.Until.Add(-time.Second), "before"), lineAt(live.Since.Add(time.Second), "after")
	pd := answerAsync(f.node, f.nodeID, past.ID, strings.NewReader(before+"\n"))
	u := answerLiveTo(t, a, live, LogFollowHello+after+"\n")
	wantLines(t, ch, before, after)
	// The follow stays open: a later line of the node's still comes.
	later := lineAt(live.Since.Add(2*time.Second), "later")
	u.write(t, later+"\n")
	wantLines(t, ch, later)
	if err := <-pd; err != nil {
		t.Errorf("past answer: %v", err)
	}
	if n := openFollows(f); n != 1 {
		t.Errorf("%d follows open, want 1", n)
	}
	rc.Close()
	wantStatus(t, u.ended(t), http.StatusGone)
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
	if n := openFollows(f); n != 0 {
		t.Errorf("%d follows open after Close", n)
	}
}

func TestFollowPastAndLiveMeetAtT0(t *testing.T) {
	f := deployedGalerie(t)
	a := fakeFollower{f.node, f.nodeID, "box"}
	rc := openFollow(t, f)
	ch := followLines(rc)
	past, live := nodeReads(t, f.node, f.nodeID)
	t0 := live.Since
	if t0.IsZero() || !past.Until.Equal(t0) || !past.Since.Equal(t0.Add(-time.Hour)) {
		t.Fatalf("past %v..%v, live from %v", past.Since, past.Until, live.Since)
	}
	want := []string{lineAt(t0.Add(-2*time.Second), "p1"), lineAt(t0.Add(-time.Nanosecond), "p2"),
		lineAt(t0, "l1"), lineAt(t0.Add(time.Second), "l2")}
	answerAsync(f.node, f.nodeID, past.ID, strings.NewReader(want[0]+"\n"+want[1]+"\n"))
	answerLiveTo(t, a, live, LogFollowHello+want[2]+"\n"+want[3]+"\n")
	wantLines(t, ch, want...)
	noMoreLines(t, rc, ch)
}

// The live part is not read, and so not cut as idle, while the reader
// still takes the past part, however long that lasts. The idle time is on
// real time (a write's timer and the connections' deadlines; no clock seam
// reaches them, a follow-up): 5 s against writes 20 to 25 ms apart, a
// hundredfold margin, and the past part drains for longer than it.
func TestFollowLiveNotCutWhilePastDrains(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 5 * time.Second
	a := fakeFollower{f.node, f.nodeID, "box"}
	ch := followLines(openFollow(t, f))
	past, live := nodeReads(t, f.node, f.nodeID)
	live1 := lineAt(live.Since.Add(time.Second), "live1")
	u := answerLiveTo(t, a, live, LogFollowHello+live1+"\n")
	stop := make(chan struct{})
	defer close(stop)
	go func() { // the agent's keep-alives, at the test's idle scale
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				io.WriteString(u.pw, LogKeepAlive)
			}
		}
	}()
	pr, pw := io.Pipe()
	defer pw.Close()
	answerAsync(f.node, f.nodeID, past.ID, pr)
	start := past.Until.Add(-5 * time.Minute)
	for i := 0; i < 240; i++ { // 6 s of past lines, past the idle time
		l := lineAt(start.Add(time.Duration(i)*time.Second), "past")
		io.WriteString(pw, l+"\n")
		wantLines(t, ch, l)
		time.Sleep(25 * time.Millisecond)
	}
	pw.Close()
	wantLines(t, ch, live1)
	live2 := lineAt(live.Since.Add(2*time.Second), "live2")
	u.write(t, live2+"\n")
	wantLines(t, ch, live2)
}

func TestFollowNodeJoins(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().followEvery = 10 * time.Millisecond
	other, otherID := registerNodeNamed(t, f, "box2")
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	ch, live := startFollowOf(t, f, a, "")
	answerLiveTo(t, a, live, LogFollowHello)
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled)
		SELECT org_id, app, ?, fragment, deployment, generation, settled FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`,
		otherID, org, "galerie", f.nodeID); err != nil {
		t.Fatal(err)
	}
	r := nextLogs(t, other, otherID) // a follow only: no past read
	// The follow never had a source on box2: it joins from T0.
	if !r.Follow || !r.Since.Equal(live.Since) || len(r.Containers) == 0 {
		t.Fatalf("join %+v, want a follow from T0 %v", r, live.Since)
	}
	b1 := lineAt(r.Since.Add(time.Second), "b1")
	answerLiveTo(t, b, r, LogFollowHello+b1+"\n")
	wantLines(t, ch, "# node box2 joined", b1)
}

func TestFollowNodeLeaves(t *testing.T) {
	f, other, otherID := twoNodes(t)
	f.srv.Service().followEvery = 10 * time.Millisecond
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	rc := openFollow(t, f)
	ch := followLines(rc)
	var ub *liveUpload
	for _, n := range []fakeFollower{a, b} {
		past, live := nodeReads(t, n.c, n.id)
		answerAsync(n.c, n.id, past.ID, strings.NewReader(""))
		ub = answerLiveTo(t, n, live, LogFollowHello)
	}
	b1 := lineAt(time.Now(), "b1")
	ub.write(t, b1+"\n")
	wantLines(t, ch, b1) // box2's upload is under way
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `DELETE FROM app_fragments WHERE node_id=?`, otherID); err != nil {
		t.Fatal(err)
	}
	wantLines(t, ch, "# node box2 left")
	wantStatus(t, ub.ended(t), http.StatusGone)
	noMoreLines(t, rc, ch)
}

// A node that left and holds the app again rejoins past the largest line
// time it sent before it left: nothing is shown twice.
func TestFollowNodeRejoinsAfterItsLargestLine(t *testing.T) {
	f, other, otherID := twoNodes(t)
	f.srv.Service().followEvery = 10 * time.Millisecond
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	ch := followLines(openFollow(t, f))
	var ub *liveUpload
	var t0 time.Time
	for _, n := range []fakeFollower{a, b} {
		past, live := nodeReads(t, n.c, n.id)
		answerAsync(n.c, n.id, past.ID, strings.NewReader(""))
		ub, t0 = answerLiveTo(t, n, live, LogFollowHello), live.Since
	}
	x := t0.Add(3*time.Second + 7*time.Nanosecond)
	ub.write(t, lineAt(x, "b1")+"\n"+lineAt(x.Add(-time.Second), "b0")+"\n")
	wantLines(t, ch, lineAt(x, "b1"), lineAt(x.Add(-time.Second), "b0"))
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE app_fragments SET app='hidden' WHERE node_id=?`, otherID); err != nil {
		t.Fatal(err)
	}
	wantLines(t, ch, "# node box2 left")
	wantStatus(t, ub.ended(t), http.StatusGone)
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE app_fragments SET app='galerie' WHERE node_id=?`, otherID); err != nil {
		t.Fatal(err)
	}
	r := nextLogs(t, other, otherID)
	if !r.Follow || !r.Since.Equal(x.Add(time.Nanosecond)) {
		t.Fatalf("rejoin %+v, want a follow since %v", r, x.Add(time.Nanosecond))
	}
	b2 := lineAt(x.Add(time.Second), "b2")
	answerLiveTo(t, b, r, LogFollowHello+b2+"\n")
	wantLines(t, ch, "# node box2 joined", b2)
}

// A service named before it is deployed: the nodes that then hold it
// join with the service's selector, not a resource's, from T0.
func TestFollowNamedServiceDeployedMidFollow(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().followEvery = 10 * time.Millisecond
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE app_fragments SET app='hidden' WHERE app='galerie'`); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	ch := followLines(openFollowOf(t, f, "web"))
	after := time.Now()
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE app_fragments SET app='galerie' WHERE app='hidden'`); err != nil {
		t.Fatal(err)
	}
	r := nextLogs(t, f.node, f.nodeID) // a follow only: nothing held the app at T0
	if !r.Follow || r.Service != "web" || r.Resource != "" || len(r.Containers) == 0 {
		t.Fatalf("join %+v, want a follow of service web", r)
	}
	if r.Since.Before(before) || r.Since.After(after) {
		t.Errorf("join since %v, want T0 (between %v and %v)", r.Since, before, after)
	}
	l := lineAt(r.Since.Add(time.Second), "w")
	answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, r, LogFollowHello+l+"\n")
	wantLines(t, ch, "# node box joined", l)
}

// A re-ask resumes after the largest line time the node sent, not the
// last one: its containers' lines come in arrival order.
func TestFollowReasksAfterLargestLineTime(t *testing.T) {
	f := deployedGalerie(t)
	svc := f.srv.Service()
	svc.followEvery, svc.followBase = 10*time.Millisecond, 10*time.Millisecond
	a := fakeFollower{f.node, f.nodeID, "box"}
	ch, live := startFollowOf(t, f, a, "")
	t2 := live.Since.Add(2*time.Second + 5*time.Nanosecond)
	t1 := t2.Add(-time.Second)
	u := answerLiveTo(t, a, live, LogFollowHello+lineAt(t2, "c2")+"\n"+lineAt(t1, "c1")+"\n")
	wantLines(t, ch, lineAt(t2, "c2"), lineAt(t1, "c1"))
	u.pw.Close()
	wantLines(t, ch, "# node box: its follow ended")
	r := nextLogs(t, f.node, f.nodeID)
	if !r.Follow || !r.Since.Equal(t2.Add(time.Nanosecond)) {
		t.Fatalf("re-ask %+v, want a follow since %v", r, t2.Add(time.Nanosecond))
	}
}

// Closing a follow stops its request context's hook: a context that
// never ends does not keep a closed follow.
func TestFollowCloseStopsTheContextHook(t *testing.T) {
	f := newFixture(t, time.Second)
	rc, err := f.srv.Service().Logs(context.Background(), OwnerActor(org, SourceCLI), "galerie", "", time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	fr := rc.(*followReader)
	fr.hookMu.Lock()
	defer fr.hookMu.Unlock()
	if fr.unhook == nil || fr.unhook() { // true: it was still armed
		t.Error("the context hook was not stopped by Close")
	}
}

// A node left after its follow was handed out, before its answer came,
// has its answer refused at once, without the server waiting for the rest
// of the upload (a follow's never ends by itself).
func TestFollowLeaveBeforeClaimEndsTheUpload(t *testing.T) {
	f := deployedGalerie(t)
	a := fakeFollower{f.node, f.nodeID, "box"}
	l := startFollow(t, f, a)
	ch := followLines(l)
	r := nextLogs(t, a.c, a.id)
	l.leave(a.id)
	wantLines(t, ch, "# node box left")
	waitNotPending(t, f)
	u := answerLiveTo(t, a, r, LogFollowHello)
	wantStatus(t, u.ended(t), http.StatusNotFound)
}

func waitNotPending(t *testing.T, f *fixture) {
	t.Helper()
	testwait.ForErr(t, "no read pending", func() error {
		if n := pendingLogReads(f); n != 0 {
			return fmt.Errorf("%d reads still pending", n)
		}
		return nil
	})
}

// A node whose follow ended (its agent restarted) is asked again from
// just past the last line it sent.
func TestFollowReasksEndedNodeAfterLastLine(t *testing.T) {
	f := deployedGalerie(t)
	svc := f.srv.Service()
	svc.followEvery, svc.followBase = 10*time.Millisecond, 10*time.Millisecond
	a := fakeFollower{f.node, f.nodeID, "box"}
	ch, live := startFollowOf(t, f, a, "")
	x := live.Since.Add(1500*time.Millisecond + 1234*time.Nanosecond)
	u := answerLiveTo(t, a, live, LogFollowHello+lineAt(x, "a1")+"\n")
	wantLines(t, ch, lineAt(x, "a1"))
	u.pw.Close()
	wantLines(t, ch, "# node box: its follow ended")
	r := nextLogs(t, f.node, f.nodeID)
	if !r.Follow || !r.Since.Equal(x.Add(time.Nanosecond)) {
		t.Fatalf("re-ask %+v, want a follow since %v", r, x.Add(time.Nanosecond))
	}
	a2 := lineAt(x.Add(time.Second), "a2")
	answerLiveTo(t, a, r, LogFollowHello+a2+"\n")
	wantLines(t, ch, a2) // no "joined": the node never left
}

// A node that ends its follow at once is asked again with a growing
// backoff, never in a tight loop; with no line sent, from T0. The follow's
// checks run on a fake clock, one second apart.
func TestFollowReaskBackoff(t *testing.T) {
	f := deployedGalerie(t)
	svc := f.srv.Service()
	fk := onFakeClock(f)
	tick := followTicker(t, f, fk, time.Second)
	svc.followBase = 10 * time.Second
	l, _, live := startFollowLive(t, f, fakeFollower{f.node, f.nodeID, "box"}, "")
	t0 := live.Since
	refuse := func(id string) {
		t.Helper()
		if err := f.node.RefuseLogs(context.Background(), f.nodeID, id, "the node is already following 8 log streams"); err != nil {
			t.Fatal(err)
		}
		waitInactive(t, l, f.nodeID) // its end is at this fake time
	}
	refuse(live.ID)
	// Each refusal is followed by a backoff twice the one before, from 10 s
	// up to a minute: asked again 10, 30, 70 and 130 s after T0.
	var asks []time.Duration
	for len(asks) < 4 {
		if fk.Now().Sub(t0) > 3*time.Minute {
			t.Fatalf("asked again at %v after T0, want 10s, 30s, 70s, 130s", asks)
		}
		tick()
		nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range nr.Logs {
			if !r.Follow || !r.Since.Equal(t0) {
				t.Fatalf("re-ask %+v, want a follow since T0 %v", r, t0)
			}
			asks = append(asks, fk.Now().Sub(t0))
			refuse(r.ID)
		}
	}
	if got := fmt.Sprint(asks); got != "[10s 30s 1m10s 2m10s]" {
		t.Errorf("asked again at %s after T0, want [10s 30s 1m10s 2m10s]", got)
	}
}

// An agent that cannot follow is not asked again while the version it
// polls with is unchanged; once it changes (the agent was upgraded) the
// node is asked again, and the "cannot follow" notice is shown only once.
func TestFollowOlderAgentNotReasked(t *testing.T) {
	f := deployedGalerie(t)
	svc := f.srv.Service()
	fk := onFakeClock(f)
	tick := followTicker(t, f, fk, time.Second)
	svc.followBase = time.Second
	key := nodeKey(f.nodeID)
	svc.follow.seen(key, "v0.10.0", "", time.Now())
	l, ch, live := startFollowLive(t, f, fakeFollower{f.node, f.nodeID, "box"}, "")
	// A released agent answers the follow as a past read.
	answerAsync(f.node, f.nodeID, live.ID, strings.NewReader(lineAt(live.Since, "old")+"\n"))
	wantLines(t, ch, "# node box: its agent cannot follow logs; upgrade it")
	waitInactive(t, l, f.nodeID)
	// Five checks, well past the backoff (a second): none asks it again.
	noReask := func(version string) {
		t.Helper()
		for range 5 {
			svc.follow.seen(key, version, "", time.Now()) // its polls go on
			tick()
			nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(nr.Logs) > 0 {
				t.Fatalf("the older agent (%s) was asked again: %+v", version, nr.Logs)
			}
		}
	}
	noReask("v0.10.0")
	noLineYet(t, ch)

	// Still old after a version change (a downgrade, say): asked again, no
	// second notice, and not asked again while that version stays.
	svc.follow.seen(key, "v0.10.1", "", time.Now())
	tick()
	r := nextLogs(t, f.node, f.nodeID)
	if !r.Follow {
		t.Fatalf("re-ask %+v, want a follow", r)
	}
	answerAsync(f.node, f.nodeID, r.ID, strings.NewReader(lineAt(live.Since, "old")+"\n"))
	waitInactive(t, l, f.nodeID)
	noReask("v0.10.1")
	noLineYet(t, ch)

	// Upgraded: asked again, and its lines are shown.
	svc.follow.seen(key, "v0.12.0", "", time.Now())
	tick()
	r = nextLogs(t, f.node, f.nodeID)
	if !r.Follow {
		t.Fatalf("re-ask %+v, want a follow", r)
	}
	x := live.Since.Add(time.Second)
	u := answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, r, LogFollowHello+lineAt(x, "new")+"\n")
	wantLines(t, ch, lineAt(x, "new"))
	// Its follow ending later is re-asked as any other node's, once its
	// backoff passed.
	u.pw.Close()
	wantLines(t, ch, "# node box: its follow ended")
	waitInactive(t, l, f.nodeID)
	for i := 0; ; i++ {
		if i == 120 {
			t.Fatal("not asked again within two minutes of checks")
		}
		tick()
		nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(nr.Logs) > 0 {
			if !nr.Logs[0].Follow {
				t.Fatalf("re-ask %+v, want a follow", nr.Logs[0])
			}
			break
		}
	}
}

// An upgraded node whose first re-ask ends another way than a past read (a
// refusal here) is not an old node any more: it is asked again.
func TestFollowUpgradedNodeRefusedIsAskedAgain(t *testing.T) {
	f := deployedGalerie(t)
	svc := f.srv.Service()
	svc.followEvery, svc.followBase = 5*time.Millisecond, 5*time.Millisecond
	key := nodeKey(f.nodeID)
	svc.follow.seen(key, "v0.10.0", "", time.Now())
	ch, live := startFollowOf(t, f, fakeFollower{f.node, f.nodeID, "box"}, "")
	answerAsync(f.node, f.nodeID, live.ID, strings.NewReader(lineAt(live.Since, "old")+"\n"))
	wantLines(t, ch, "# node box: its agent cannot follow logs; upgrade it")

	svc.follow.seen(key, "v0.12.0", "", time.Now())
	r := nextLogs(t, f.node, f.nodeID)
	if err := f.node.RefuseLogs(context.Background(), f.nodeID, r.ID, "the node is already following 8 log streams"); err != nil {
		t.Fatal(err)
	}
	wantLines(t, ch, "# node box: the node is already following 8 log streams")
	// Asked again on a later check, though the version is the one it was asked at.
	r = nextLogs(t, f.node, f.nodeID)
	if !r.Follow {
		t.Fatalf("re-ask %+v, want a follow", r)
	}
	x := live.Since.Add(time.Second)
	answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, r, LogFollowHello+lineAt(x, "new")+"\n")
	wantLines(t, ch, lineAt(x, "new"))
}

func TestFollowOrgCap(t *testing.T) {
	f := newFixture(t, time.Second) // nothing deployed: a follow asks no node
	svc := f.srv.Service()
	open := func() (io.ReadCloser, error) {
		return svc.Logs(context.Background(), OwnerActor(org, SourceCLI), "galerie", "", time.Hour, true)
	}
	var rcs []io.ReadCloser
	t.Cleanup(func() {
		for _, rc := range rcs {
			rc.Close()
		}
	})
	for i := 0; i < 16; i++ {
		rc, err := open()
		if err != nil {
			t.Fatalf("follow %d: %v", i+1, err)
		}
		rcs = append(rcs, rc)
	}
	const want = "too many log streams are open; close one"
	if _, err := open(); kindOf(err) != KindConflict || err.Error() != want {
		t.Fatalf("17th follow: %v (%v), want a conflict saying %q", err, kindOf(err), want)
	}
	rcs[0].Close()
	rcs[0].Close() // counted once
	rc, err := open()
	if err != nil {
		t.Fatalf("after closing one: %v", err)
	}
	rcs = append(rcs, rc)
	if _, err := open(); kindOf(err) != KindConflict {
		t.Fatalf("17th follow again: %v", err)
	}
	for _, rc := range rcs {
		rc.Close()
	}
	if n := openFollows(f); n != 0 {
		t.Errorf("%d follows open after closing all", n)
	}
}

func TestFollowNodeCap(t *testing.T) {
	f := deployedGalerie(t)
	for i := 0; i < 8; i++ {
		openFollow(t, f)
	}
	_, err := f.srv.Service().Logs(context.Background(), OwnerActor(org, SourceCLI), "galerie", "", time.Hour, true)
	const want = "node box is already following 8 log streams; close one"
	if kindOf(err) != KindConflict || err.Error() != want {
		t.Fatalf("9th follow: %v (%v), want a conflict saying %q", err, kindOf(err), want)
	}
	if n := openFollows(f); n != 8 {
		t.Errorf("%d follows open, want 8 (the refused one not counted)", n)
	}
}

// With telemetry on the store gives the telemetry node's past part only:
// its live lines come from the node itself, as every other node's.
func TestFollowWithTelemetryReadsTelemetryNodeLive(t *testing.T) {
	conf, queries := fakeStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	ch := followLines(openFollow(t, f))
	r := nextLogs(t, f.node, f.nodeID) // its follow only: the store has its past
	if !r.Follow {
		t.Fatalf("read %+v, want a follow", r)
	}
	l := lineAt(r.Since.Add(time.Second), "live")
	answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, r, LogFollowHello+l+"\n")
	wantLines(t, ch, "2026-12-02T10:00:00Z api hello", l)
	for _, q := range *queries {
		if !strings.HasPrefix(q, "/select/logsql/query?") {
			t.Errorf("store asked %s, want its past query only", q)
		}
	}
}

// A follow's HTTP client that stops reading (its TCP window full) is cut
// after the idle time of a write, not held until TCP gives up: the
// follow, its tracking and its organisation's slot end.
func TestFollowStalledClientIsCut(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 300 * time.Millisecond
	c := NewClient(f.owner.BaseURL, f.owner.Token)
	c.HTTP = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(4 << 10)
		}
		return conn, err
	}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// The answer's header comes with its first write: wait in the
		// background. The body is never read.
		if body, err := c.Logs(ctx, "galerie", "", time.Hour, true); err == nil {
			<-ctx.Done()
			body.Close()
		}
	}()
	a := fakeFollower{f.node, f.nodeID, "box"}
	p, live := nodeReads(t, a.c, a.id)
	answerAsync(a.c, a.id, p.ID, strings.NewReader(""))
	u := answerLiveTo(t, a, live, LogFollowHello)
	go func() {
		msg := strings.Repeat("x", 8<<10)
		for i := 0; i < 8<<10; i++ { // at most 64 MiB
			if _, err := io.WriteString(u.pw, lineAt(live.Since.Add(time.Duration(i)), msg)+"\n"); err != nil {
				return
			}
		}
	}()
	for end := time.Now().Add(20 * time.Second); openFollows(f) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the stalled client's follow is still open")
		}
	}
}
