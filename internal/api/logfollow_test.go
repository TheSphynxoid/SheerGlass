package api

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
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
	cs, _, err := svc.logContainers(context.Background(), org, "galerie", "")
	if err != nil {
		t.Fatal(err)
	}
	l := newLiveLogs(svc, org, "galerie", NodeLogs{Org: org, App: "galerie"})
	t.Cleanup(func() { l.Close() })
	for _, n := range nodes {
		l.ask(n.id, n.name, cs[n.id], svc.now(), false)
	}
	return l
}

// followLines reads l's lines as they come.
func followLines(l *liveLogs) <-chan string {
	ch := make(chan string, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(l)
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
	case <-time.After(5 * time.Second):
		t.Fatal("no line from the follow")
		return ""
	}
}

// noLine checks that l gives no line for d.
func noLine(t *testing.T, ch <-chan string, d time.Duration) {
	t.Helper()
	select {
	case s, ok := <-ch:
		if ok {
			t.Errorf("unexpected line %q", s)
		}
	case <-time.After(d):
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
	r := nextLogs(t, n.c, n.id)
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

// ended waits up to d for the upload to end and returns its error.
func (u *liveUpload) ended(t *testing.T, d time.Duration) error {
	t.Helper()
	select {
	case err := <-u.done:
		return err
	case <-time.After(d):
		t.Fatalf("the node's upload did not end within %s", d)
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
	u.write(t, LogKeepAlive+LogFollowHello)
	noLine(t, ch, 200*time.Millisecond)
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
			noLine(t, ch, 200*time.Millisecond)
			joined := strings.Join(got, "\n")
			if n := strings.Count(joined, "# node box: its agent cannot follow logs; upgrade it"); n != 1 {
				t.Errorf("notice %d times in %q", n, joined)
			}
			if strings.Contains(joined, "old") || !strings.Contains(joined, "b1") || !strings.Contains(joined, "b2") {
				t.Errorf("lines %q", joined)
			}
			if st := waitInactive(t, l, f.nodeID); !st.old {
				t.Errorf("older node %+v", st)
			}
			select {
			case <-da:
			case <-time.After(5 * time.Second):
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
	if err := u.ended(t, 5*time.Second); err != nil {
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
	noLine(t, ch, 200*time.Millisecond)
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
}

func TestFollowQuietNodeIsNotCut(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 50 * time.Millisecond
	a := fakeFollower{f.node, f.nodeID, "box"}
	l := startFollow(t, f, a)
	ch := followLines(l)
	u := answerLive(t, a, LogFollowHello)
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
		u.write(t, LogKeepAlive)
	}
	select {
	case err := <-u.done:
		t.Fatalf("the quiet follow was cut: %v", err)
	default:
	}
	noLine(t, ch, 0)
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
	time.Sleep(50 * time.Millisecond) // both uploads now wait for their node
	t0 := time.Now()
	l.Close()
	if d := time.Since(t0); d > time.Second {
		t.Errorf("Close took %s", d)
	}
	for _, u := range []*liveUpload{ua, ub} {
		wantStatus(t, u.ended(t, time.Second), http.StatusGone)
	}
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
	select {
	case _, ok := <-ch:
		if ok {
			t.Error("a line after Close")
		}
	case <-time.After(time.Second):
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
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if st := liveNodeState(l, node); !st.active && !st.endedAt.IsZero() {
			return st
		}
	}
	t.Fatalf("node %s is still active", node)
	return liveNode{}
}

// leave closes a node's follow with a notice; the node's upload ends.
func TestFollowLeaveEndsTheNode(t *testing.T) {
	f, other, otherID := twoNodes(t)
	a, b := fakeFollower{f.node, f.nodeID, "box"}, fakeFollower{other, otherID, "box2"}
	l := startFollow(t, f, a, b)
	ch := followLines(l)
	answerLive(t, a, LogFollowHello)
	ub := answerLive(t, b, LogFollowHello)
	time.Sleep(50 * time.Millisecond)
	l.leave(otherID)
	if got := nextLine(t, ch); got != "# node box2 left" {
		t.Errorf("line %q", got)
	}
	wantStatus(t, ub.ended(t, time.Second), http.StatusGone)
	if n := pendingLogReads(f); n != 1 {
		t.Errorf("%d reads pending, want box's only", n)
	}
}

func TestPendingCountsFollowsPerNode(t *testing.T) {
	tb := newLogsTable()
	add := func(o, node string, follow bool) {
		id, _ := newPendingID("lg-")
		tb.add(newPending[NodeLogs, string](o, node, id, NodeLogs{ID: id, Follow: follow}))
	}
	add(org, "n1", true)
	add(org, "n1", true)
	add(org, "n1", false)
	add(org, "n2", true)
	add("other", "n1", true)
	follows := func(r NodeLogs) bool { return r.Follow }
	if n := tb.count(org, "n1", follows); n != 2 {
		t.Errorf("n1: %d follows, want 2", n)
	}
	if n := tb.count(org, "n2", follows); n != 1 {
		t.Errorf("n2: %d follows, want 1", n)
	}
	if n := tb.count(org, "n3", follows); n != 0 {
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
		rc, err := f.srv.Service().readNodeLogs(ctx, org, "galerie", "", time.Hour, until, []string{f.nodeID})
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
