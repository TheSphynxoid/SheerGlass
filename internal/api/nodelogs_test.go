package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// twoNodes is deployedGalerie plus a second node, "box2", holding a copy
// of galerie's fragment.
func twoNodes(t *testing.T) (*fixture, *Client, string) {
	t.Helper()
	return twoNodesOf(t, deployedGalerie(t))
}

// fragmentOn is the stored fragment of the default organisation's app on
// node.
func fragmentOn(t *testing.T, f *fixture, app, node string) string {
	t.Helper()
	got, err := storetest.Plain(context.Background(), f.st, "app_fragments", "fragment", `org_id=? AND app=? AND node_id=?`, org, app, node)
	if err != nil || len(got) != 1 {
		t.Fatalf("%d fragments of %s, %v", len(got), app, err)
	}
	return got[0]
}

// twoNodesOf adds the second node to the deployed f.
func twoNodesOf(t *testing.T, f *fixture) (*fixture, *Client, string) {
	t.Helper()
	c, id := registerNodeNamed(t, f, "box2")
	if err := storetest.Exec(context.Background(), f.st, `INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled)
		SELECT org_id, app, ?, ?, deployment, generation, settled FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`,
		id, fragmentOn(t, f, "galerie", f.nodeID), org, "galerie", f.nodeID); err != nil {
		t.Fatal(err)
	}
	return f, c, id
}

// registerNodeNamed registers another node, name, holding nothing.
func registerNodeNamed(t *testing.T, f *fixture, name string) (*Client, string) {
	t.Helper()
	ctx := context.Background()
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: name, Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	return testClient(t, f.http.URL, reg.NodeToken), reg.NodeID
}

type logsResult struct {
	out string
	err error
}

// startLogs reads galerie's logs from nodes in the background, whole.
func startLogs(ctx context.Context, f *fixture, service string, nodes ...string) <-chan logsResult {
	ch := make(chan logsResult, 1)
	go func() {
		rc, err := f.srv.Service().readNodeLogs(ctx, allApps(f.st, org), "galerie", service, time.Hour, f.srv.Service().now(), nodes)
		if err != nil {
			ch <- logsResult{err: err}
			return
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		ch <- logsResult{out: string(b), err: err}
	}()
	return ch
}

func logsDone(t *testing.T, ch <-chan logsResult) logsResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(testwait.Ceiling):
		t.Fatal("the logs read did not end")
		return logsResult{}
	}
}

// nextLogs fetches the node's runs until a log read is there.
func nextLogs(t *testing.T, c *Client, nodeID string) NodeLogs {
	t.Helper()
	var got NodeLogs
	testwait.For(t, "a log read handed to the node", func() bool {
		nr, err := c.NodeRuns(context.Background(), nodeID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(nr.Logs) == 0 {
			return false
		}
		if len(nr.Logs) != 1 {
			t.Fatalf("logs %+v", nr.Logs)
		}
		got = nr.Logs[0]
		return true
	})
	return got
}

func pendingLogReads(f *fixture) int {
	svc := f.srv.Service()
	svc.logReads.mu.Lock()
	defer svc.logReads.mu.Unlock()
	return len(svc.logReads.m)
}

// answerAsync answers a log read in the background.
func answerAsync(c *Client, nodeID, id string, body io.Reader) <-chan error {
	done := make(chan error, 1)
	go func() { done <- c.AnswerLogs(context.Background(), nodeID, id, body) }()
	return done
}

func TestNodeLogsMergesNodesByTime(t *testing.T) {
	f, other, otherID := twoNodes(t)
	ch := startLogs(context.Background(), f, "", f.nodeID, otherID)
	a := nextLogs(t, f.node, f.nodeID)
	b := nextLogs(t, other, otherID)
	da := answerAsync(f.node, f.nodeID, a.ID, strings.NewReader(
		"2026-12-07T10:00:00Z web a1\n2026-12-07T10:00:02.5Z api a2\n"))
	db := answerAsync(other, otherID, b.ID, strings.NewReader(
		"2026-12-07T10:00:01Z web b1\n2026-12-07T10:00:03Z web b2"))
	r := logsDone(t, ch)
	want := "2026-12-07T10:00:00Z web a1\n2026-12-07T10:00:01Z web b1\n2026-12-07T10:00:02.5Z api a2\n2026-12-07T10:00:03Z web b2\n"
	if r.err != nil || r.out != want {
		t.Fatalf("merged %q %v, want %q", r.out, r.err, want)
	}
	for _, d := range []<-chan error{da, db} {
		if err := <-d; err != nil {
			t.Errorf("answer: %v", err)
		}
	}
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
}

// The wait runs on a fake clock: box answers, then the wait passes, and
// only box2, silent, is marked. The read ends then, not at a later time.
func TestNodeLogsSilentNodeMarked(t *testing.T) {
	f, other, otherID := twoNodes(t)
	fk := onFakeClock(f)
	f.srv.Service().logsWait = 1500 * time.Millisecond
	ch := startLogs(context.Background(), f, "", f.nodeID, otherID)
	a := nextLogs(t, f.node, f.nodeID)
	b := nextLogs(t, other, otherID) // fetched, never answered in time
	da := answerAsync(f.node, f.nodeID, a.ID, strings.NewReader("2026-12-07T10:00:00Z web a1\n"))
	waitAnswered(t, f, 1)
	fk.Advance(1500 * time.Millisecond)
	r := logsDone(t, ch)
	want := "# node box2 did not answer within 1.5s\n2026-12-07T10:00:00Z web a1\n"
	if r.err != nil || r.out != want {
		t.Fatalf("read %q %v, want %q", r.out, r.err, want)
	}
	if err := <-da; err != nil {
		t.Error(err)
	}
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads still pending", n)
	}
	// An answer after the wait is refused.
	wantStatus(t, other.AnswerLogs(context.Background(), otherID, b.ID, strings.NewReader("2026-12-07T10:00:01Z web late\n")), http.StatusNotFound)
}

// A source whose reader left (its pipe closed by the read, its context
// done) ends the merge without a "cut short" marker.
func TestNodeLogsReaderGoneNoMarker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pr, _ := io.Pipe()
	pr.CloseWithError(errLogsReaderGone)
	n := &nodeLogSource{ctx: ctx, pl: &pendingLogs{pr: pr}, name: "box", started: true}
	k, err := n.Read(make([]byte, 64))
	if k != 0 || !errors.Is(err, errLogsReaderGone) || len(n.next) != 0 {
		t.Errorf("read %d %v, marker %q", k, err, n.next)
	}
}

func TestNodeLogsContainerWire(t *testing.T) {
	b, err := json.Marshal(NodeLogsContainer{Name: "sg-galerie-web", Service: "web"})
	if err != nil || string(b) != `{"name":"sg-galerie-web","service":"web"}` {
		t.Errorf("wire %s %v", b, err)
	}
}

// lines is a reader of timestamped lines that never ends.
type lines struct{ n int }

func (l *lines) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	k := 0
	for {
		s := fmt.Sprintf("2026-12-07T10:00:00.%09dZ web line %d\n", l.n+1, l.n+1)
		if k+len(s) > len(p) {
			return k, nil
		}
		k += copy(p[k:], s)
		l.n++
	}
}

func TestNodeLogsReaderGoneEndsUpload(t *testing.T) {
	f := deployedGalerie(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan error, 1)
	go func() {
		rc, err := f.srv.Service().readNodeLogs(ctx, allApps(f.st, org), "galerie", "", time.Hour, f.srv.Service().now(), []string{f.nodeID})
		if err != nil {
			got <- err
			return
		}
		defer rc.Close()
		_, err = io.ReadFull(rc, make([]byte, 100))
		got <- err
		// Then stop reading without closing: only the context ends it.
		<-ctx.Done()
	}()
	a := nextLogs(t, f.node, f.nodeID)
	done := answerAsync(f.node, f.nodeID, a.ID, &lines{})
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("the node's upload succeeded after the reader left")
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("the node's upload went on after the reader left")
	}
	testwait.For(t, "the read to be dropped after the reader left", func() bool { return pendingLogReads(f) == 0 })
}

// A reader that stops taking lines without leaving is cut after the idle
// time: the node's upload fails and the read is no longer pending.
func TestNodeLogsIdleReaderIsCut(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 200 * time.Millisecond
	got := make(chan error, 1)
	release := make(chan struct{})
	defer close(release)
	go func() {
		rc, err := f.srv.Service().readNodeLogs(context.Background(), allApps(f.st, org), "galerie", "", time.Hour, f.srv.Service().now(), []string{f.nodeID})
		if err != nil {
			got <- err
			return
		}
		defer rc.Close()
		_, err = io.ReadFull(rc, make([]byte, 100))
		got <- err
		<-release
	}()
	a := nextLogs(t, f.node, f.nodeID)
	done := answerAsync(f.node, f.nodeID, a.ID, &lines{})
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("the node's upload succeeded with nobody reading")
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("the node's upload went on with nobody reading")
	}
	testwait.For(t, "the read to be dropped with nobody reading", func() bool { return pendingLogReads(f) == 0 })
}

// A node that stalls mid-answer is cut after the idle time: its lines so
// far, then a marker on a line of its own; the others still show.
func TestNodeLogsStalledNodeMarked(t *testing.T) {
	f, other, otherID := twoNodes(t)
	f.srv.Service().copyIdle = 200 * time.Millisecond
	ch := startLogs(context.Background(), f, "", f.nodeID, otherID)
	a := nextLogs(t, f.node, f.nodeID)
	b := nextLogs(t, other, otherID)
	body := &stalling{head: []byte("2026-12-07T10:00:00Z web a1\n2026-12-07T10:00:02Z web a2 cut"), release: make(chan struct{})}
	defer close(body.release)
	da := answerAsync(f.node, f.nodeID, a.ID, body)
	db := answerAsync(other, otherID, b.ID, strings.NewReader("2026-12-07T10:00:01Z web b1\n"))
	r := logsDone(t, ch)
	want := "2026-12-07T10:00:00Z web a1\n2026-12-07T10:00:01Z web b1\n2026-12-07T10:00:02Z web a2 cut\n# node box: its answer was cut short\n"
	if r.err != nil || r.out != want {
		t.Fatalf("read %q %v, want %q", r.out, r.err, want)
	}
	if err := <-da; err == nil {
		t.Error("the stalled upload succeeded")
	}
	if err := <-db; err != nil {
		t.Error(err)
	}
}

func TestNodeLogsOnlyOwnNodeAnswers(t *testing.T) {
	f, other, otherID := twoNodes(t)
	ctx := context.Background()
	ch := startLogs(ctx, f, "", f.nodeID)
	var id string
	testwait.For(t, "a pending log read", func() bool {
		f.srv.Service().logReads.mu.Lock()
		defer f.srv.Service().logReads.mu.Unlock()
		for _, pl := range f.srv.Service().logReads.m {
			id = pl.id
		}
		return id != ""
	})
	if nr, err := other.NodeRuns(ctx, otherID, 0); err != nil || len(nr.Logs) != 0 {
		t.Errorf("other node's logs %+v %v", nr.Logs, err)
	}
	wantStatus(t, other.AnswerLogs(ctx, otherID, id, strings.NewReader("forged\n")), http.StatusNotFound)
	wantStatus(t, other.RefuseLogs(ctx, otherID, id, "forged"), http.StatusNotFound)
	wantStatus(t, other.AnswerLogs(ctx, f.nodeID, id, strings.NewReader("forged\n")), http.StatusForbidden)
	wantStatus(t, f.owner.AnswerLogs(ctx, f.nodeID, id, strings.NewReader("forged\n")), http.StatusForbidden)
	// Not fetched yet: the own node cannot answer it either.
	wantStatus(t, f.node.AnswerLogs(ctx, f.nodeID, id, strings.NewReader("early\n")), http.StatusNotFound)

	a := nextLogs(t, f.node, f.nodeID)
	if a.ID != id {
		t.Fatalf("read %s, want %s", a.ID, id)
	}
	if err := f.node.AnswerLogs(ctx, f.nodeID, id, strings.NewReader("2026-12-07T10:00:00Z web mine\n")); err != nil {
		t.Fatal(err)
	}
	if r := logsDone(t, ch); r.err != nil || r.out != "2026-12-07T10:00:00Z web mine\n" {
		t.Errorf("read %q %v", r.out, r.err)
	}
	// Answered once.
	wantStatus(t, f.node.AnswerLogs(ctx, f.nodeID, id, strings.NewReader("again\n")), http.StatusNotFound)
}

func TestNodeLogsRefusalShown(t *testing.T) {
	f, other, otherID := twoNodes(t)
	ch := startLogs(context.Background(), f, "", f.nodeID, otherID)
	a := nextLogs(t, f.node, f.nodeID)
	b := nextLogs(t, other, otherID)
	if err := f.node.RefuseLogs(context.Background(), f.nodeID, a.ID, "the runtime is down\n\x00x"); err != nil {
		t.Fatal(err)
	}
	db := answerAsync(other, otherID, b.ID, strings.NewReader("2026-12-07T10:00:01Z web b1\n"))
	r := logsDone(t, ch)
	want := "# node box: the runtime is down  x\n2026-12-07T10:00:01Z web b1\n"
	if r.err != nil || r.out != want {
		t.Fatalf("read %q %v, want %q", r.out, r.err, want)
	}
	if err := <-db; err != nil {
		t.Error(err)
	}
}

func TestNodeLogsShareOfCap(t *testing.T) {
	f, other, otherID := twoNodes(t)
	// A third node holding none of galerie's containers is not read and
	// takes no share.
	third, thirdID := registerNodeNamed(t, f, "box3")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t0 := time.Now()
	ch := startLogs(ctx, f, "web", f.nodeID, otherID, thirdID)
	for _, n := range []struct {
		c  *Client
		id string
	}{{f.node, f.nodeID}, {other, otherID}} {
		l := nextLogs(t, n.c, n.id)
		if l.Max != MaxLogsRead/2 || l.App != "galerie" || !strings.HasPrefix(l.ID, "lg-") {
			t.Errorf("read %+v", l)
		}
		if d := t0.Add(-time.Hour).Sub(l.Since); d > time.Second || d < -time.Second {
			t.Errorf("since %s, want about an hour ago", l.Since)
		}
		if len(l.Containers) == 0 {
			t.Errorf("no containers in %+v", l)
		}
		for _, c := range l.Containers {
			if c.Service != "web" || c.Name == "" {
				t.Errorf("container %+v", c)
			}
		}
	}
	if nr, err := third.NodeRuns(context.Background(), thirdID, 0); err != nil || len(nr.Logs) != 0 {
		t.Errorf("third node's logs %+v %v", nr.Logs, err)
	}
	cancel()
	logsDone(t, ch)
}

// The read names only the app's own containers (of the service, if
// given): never a run's, a platform one, another app's, or another
// organisation's app of the same name.
func TestNodeLogsContainersOfTheApp(t *testing.T) {
	c := func(name string, labels ...string) model.Container {
		l := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org}
		for i := 0; i+1 < len(labels); i += 2 {
			l[labels[i]] = labels[i+1]
		}
		return model.Container{Name: name, Labels: l}
	}
	a := model.Assignment{Containers: []model.Container{
		c("sg-galerie-web", resolve.LabelApp, "galerie", resolve.LabelService, "web"),
		c("sg-galerie-api-1", resolve.LabelApp, "galerie", resolve.LabelService, "api"),
		c("sg-galerie-db", resolve.LabelApp, "galerie", resolve.LabelResource, "db"),
		c("sg-galerie-run", resolve.LabelApp, "galerie", resolve.LabelService, "web", resolve.LabelRun, "rn-1"),
		c("sg-caddy", resolve.LabelApp, resolve.PlatformApp, resolve.LabelService, "web"),
		c("sg-blog-web", resolve.LabelApp, "blog", resolve.LabelService, "web"),
		c("unlabelled"),
		c("sg-acme01-galerie-web", resolve.LabelApp, "galerie", resolve.LabelService, "web", resolve.LabelOrg, "acme"),
	}}
	got := fmt.Sprint(AppLogContainers(a, org, "galerie", ""))
	if want := "[{sg-galerie-web web} {sg-galerie-api-1 api} {sg-galerie-db }]"; got != want {
		t.Errorf("all: %s, want %s", got, want)
	}
	got = fmt.Sprint(AppLogContainers(a, org, "galerie", "web"))
	if want := "[{sg-galerie-web web}]"; got != want {
		t.Errorf("web: %s, want %s", got, want)
	}
	if got := AppLogContainers(a, org, resolve.PlatformApp, ""); len(got) != 0 {
		t.Errorf("platform: %+v", got)
	}
	if got, want := fmt.Sprint(AppLogContainers(a, "acme", "galerie", "")), "[{sg-acme01-galerie-web web}]"; got != want {
		t.Errorf("acme's galerie: %s, want %s", got, want)
	}
	if got := AppLogContainers(a, "", "galerie", ""); len(got) != 0 {
		t.Errorf("no organisation: %+v", got)
	}

	// A name no service has names a resource: its containers, and the
	// store's lines of those containers (they carry no service label).
	frags := map[string]model.Assignment{"n1": a}
	cs, lf, sel := logSelection(frags, org, "galerie", "db")
	if got, want := fmt.Sprint(cs["n1"]), "[{sg-galerie-db }]"; got != want {
		t.Errorf("db: %s, want %s", got, want)
	}
	if lf.Service != "" || fmt.Sprint(lf.Containers) != "[sg-galerie-db]" {
		t.Errorf("db store filter %+v", lf)
	}
	if sel.Resource != "db" || sel.Service != "" {
		t.Errorf("db selector %+v, want resource db", sel)
	}
	if cs, lf, sel = logSelection(frags, org, "galerie", "web"); fmt.Sprint(cs["n1"]) != "[{sg-galerie-web web}]" || lf.Service != "web" || lf.Containers != nil ||
		sel.Service != "web" || sel.Resource != "" {
		t.Errorf("web: %v %+v %+v", cs, lf, sel)
	}
	if _, _, sel = logSelection(frags, org, "galerie", ""); sel.Service != "" || sel.Resource != "" {
		t.Errorf("all: selector %+v", sel)
	}
	// A service wins a name it shares with a resource, on any node.
	frags["n2"] = model.Assignment{Containers: []model.Container{c("sg-galerie-db-svc", resolve.LabelApp, "galerie", resolve.LabelService, "db")}}
	if cs, lf, sel = logSelection(frags, org, "galerie", "db"); len(cs["n1"]) != 0 || fmt.Sprint(cs["n2"]) != "[{sg-galerie-db-svc db}]" || lf.Service != "db" ||
		sel.Service != "db" || sel.Resource != "" {
		t.Errorf("shared name: %v %+v %+v", cs, lf, sel)
	}
	// A name that is neither reads nothing.
	if cs, lf, _ = logSelection(frags, org, "galerie", "nope"); len(cs["n1"])+len(cs["n2"]) != 0 || lf.Service != "nope" || lf.Containers != nil {
		t.Errorf("nope: %v %+v", cs, lf)
	}

	// From the stored fragment.
	f := deployedGalerie(t)
	cs, _, _, err := f.srv.Service().logContainers(context.Background(), allApps(f.st, org), "galerie", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cs[f.nodeID]) == 0 {
		t.Fatalf("containers %+v", cs)
	}
}

func TestNodeLogsSinceLimit(t *testing.T) {
	f := deployedGalerie(t)
	for _, since := range []time.Duration{25 * time.Hour, 0, -time.Second} {
		_, err := f.srv.Service().readNodeLogs(context.Background(), allApps(f.st, org), "galerie", "", since, f.srv.Service().now(), []string{f.nodeID})
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindInvalid {
			t.Errorf("since %s: %v, want KindInvalid", since, err)
		}
	}
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads pending after a refusal", n)
	}
	if err := checkLogsSince(MaxLogsSince); err != nil {
		t.Errorf("24h refused: %v", err)
	}
}

func TestNodeLogsHandedOutOnce(t *testing.T) {
	f := deployedGalerie(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := startLogs(ctx, f, "", f.nodeID)
	nextLogs(t, f.node, f.nodeID)
	if nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 0); err != nil || len(nr.Logs) != 0 {
		t.Errorf("second fetch %+v %v", nr.Logs, err)
	}
	cancel()
	logsDone(t, ch)
}

// A node with nothing of the app to read gives an empty read.
func TestNodeLogsNothingToReadIsEmpty(t *testing.T) {
	f := deployedGalerie(t)
	r := logsDone(t, startLogs(context.Background(), f, "nosuchservice", f.nodeID))
	if r.err != nil || r.out != "" {
		t.Errorf("read %q %v", r.out, r.err)
	}
	r = logsDone(t, startLogs(context.Background(), f, ""))
	if r.err != nil || r.out != "" {
		t.Errorf("no nodes: %q %v", r.out, r.err)
	}
}

func TestMergeLogsMarkersFirst(t *testing.T) {
	a := "# older lines were cut at the size limit\n2026-12-07T10:00:01Z web a1\n2026-12-07T10:00:04Z web a2"
	b := "not a time\n2026-12-07T10:00:00Z api b1\n# mid\n2026-12-07T10:00:03Z api b2\n\n"
	c := ""
	var out bytes.Buffer
	if err := mergeLogs([]io.Reader{strings.NewReader(a), strings.NewReader(b), strings.NewReader(c)}, &out); err != nil {
		t.Fatal(err)
	}
	want := "# older lines were cut at the size limit\n" +
		"not a time\n" +
		"2026-12-07T10:00:00Z api b1\n" +
		"# mid\n" +
		"2026-12-07T10:00:01Z web a1\n" +
		"2026-12-07T10:00:03Z api b2\n" +
		"\n" +
		"2026-12-07T10:00:04Z web a2\n"
	if out.String() != want {
		t.Errorf("merged\n%q\nwant\n%q", out.String(), want)
	}
}

// A line longer than a source's buffer goes out whole, in time order.
func TestMergeLogsLongLine(t *testing.T) {
	long := "2026-12-07T10:00:01Z web " + strings.Repeat("x", 3*logsLineBuf) + "\n"
	var out bytes.Buffer
	err := mergeLogs([]io.Reader{
		strings.NewReader(long + "2026-12-07T10:00:03Z web a\n"),
		strings.NewReader("2026-12-07T10:00:02Z api b\n"),
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if want := long + "2026-12-07T10:00:02Z api b\n2026-12-07T10:00:03Z web a\n"; out.String() != want {
		t.Errorf("merged %d bytes, want %d", out.Len(), len(want))
	}
}

// A source failing ends the merge with its error.
func TestMergeLogsSourceError(t *testing.T) {
	boom := errors.New("boom")
	err := mergeLogs([]io.Reader{io.MultiReader(strings.NewReader("2026-12-07T10:00:01Z web a\n"), iotestErr{boom})}, io.Discard)
	if !errors.Is(err, boom) {
		t.Errorf("err %v", err)
	}
}

type iotestErr struct{ err error }

func (e iotestErr) Read([]byte) (int, error) { return 0, e.err }

// logsOf reads galerie's past logs through Service.Logs, whole, in the
// background.
func logsOf(ctx context.Context, f *fixture, follow bool) <-chan logsResult {
	ch := make(chan logsResult, 1)
	go func() {
		rc, err := f.srv.Service().Logs(ctx, OwnerActor(org, SourceCLI), "galerie", "", time.Hour, follow)
		if err != nil {
			ch <- logsResult{err: err}
			return
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		ch <- logsResult{out: string(b), err: err}
	}()
	return ch
}

// telemetryTwoNodes is galerie deployed with telemetry on node "box" (the
// fixture's node, store served by fakeStores: one line at 2026-12-02T10:00:00Z)
// and a copy of it on box2.
func telemetryTwoNodes(t *testing.T, conf config.TelemetryConf) (*fixture, *Client, string) {
	t.Helper()
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	return twoNodesOf(t, f)
}

func TestLogsTelemetryOffReadsNodes(t *testing.T) {
	f, other, otherID := twoNodes(t)
	ch := logsOf(context.Background(), f, false)
	a := nextLogs(t, f.node, f.nodeID)
	b := nextLogs(t, other, otherID)
	answerAsync(f.node, f.nodeID, a.ID, strings.NewReader("2026-12-07T10:00:00Z web a1\n"))
	answerAsync(other, otherID, b.ID, strings.NewReader("2026-12-07T09:00:00Z web b1\n"))
	r := logsDone(t, ch)
	if want := "2026-12-07T09:00:00Z web b1\n2026-12-07T10:00:00Z web a1\n"; r.err != nil || r.out != want {
		t.Fatalf("logs %q %v, want %q", r.out, r.err, want)
	}
}

func TestLogsTelemetryOnMixesStoreAndOtherNodes(t *testing.T) {
	conf, queries := fakeStores(t)
	f, other, otherID := telemetryTwoNodes(t, conf)
	ch := logsOf(context.Background(), f, false)
	// Only box2 is read through its agent: the store covers box.
	b := nextLogs(t, other, otherID)
	answerAsync(other, otherID, b.ID, strings.NewReader(
		"2026-12-02T09:00:00Z web before\n2026-12-02T11:00:00Z web after\n"))
	r := logsDone(t, ch)
	want := "2026-12-02T09:00:00Z web before\n2026-12-02T10:00:00Z api hello\n2026-12-02T11:00:00Z web after\n"
	if r.err != nil || r.out != want {
		t.Fatalf("logs %q %v, want %q", r.out, r.err, want)
	}
	if len(*queries) == 0 {
		t.Error("the store was not asked")
	}
	if n := pendingLogReads(f); n != 0 {
		t.Errorf("%d reads pending", n)
	}
}

func TestLogsStoreDownFallsBackToNode(t *testing.T) {
	conf := telemetryConf
	conf.VMPort, conf.VLPort = closedPorts(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	ch := logsOf(context.Background(), f, false)
	a := nextLogs(t, f.node, f.nodeID)
	answerAsync(f.node, f.nodeID, a.ID, strings.NewReader("2026-12-07T10:00:00Z web a1\n"))
	r := logsDone(t, ch)
	want := "# the telemetry store did not answer; reading its node instead\n2026-12-07T10:00:00Z web a1\n"
	if r.err != nil || r.out != want {
		t.Fatalf("logs %q %v, want %q", r.out, r.err, want)
	}
}

func TestLogsTelemetryNodeWithoutTheAppStillReadsStoreHistory(t *testing.T) {
	conf, queries := fakeStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	other, otherID := registerNodeNamed(t, f, "box2")
	// Move the fragment: box2 holds the app, the telemetry node does not.
	if err := storetest.Exec(context.Background(), f.st, `UPDATE app_fragments SET node_id=? WHERE app=?`, otherID, "galerie"); err != nil {
		t.Fatal(err)
	}
	ch := logsOf(context.Background(), f, false)
	b := nextLogs(t, other, otherID)
	answerAsync(other, otherID, b.ID, strings.NewReader("2026-12-07T10:00:00Z web b1\n"))
	r := logsDone(t, ch)
	// The store's history (2026-12-02) still shows, merged with box2's lines.
	if want := "2026-12-02T10:00:00Z api hello\n2026-12-07T10:00:00Z web b1\n"; r.err != nil || r.out != want {
		t.Fatalf("logs %q %v, want %q", r.out, r.err, want)
	}
	if len(*queries) == 0 {
		t.Error("the store was not asked")
	}
}

func TestLogsSinceOverADayIsInvalid(t *testing.T) {
	for _, opt := range []func(*fixtureConf){func(*fixtureConf) {}, withTelemetry(telemetryConf)} {
		f := newFixtureWith(t, time.Second, opt)
		for _, follow := range []bool{false, true} {
			if _, err := f.srv.Service().Logs(context.Background(), OwnerActor(org, SourceCLI), "galerie", "", 25*time.Hour, follow); kindOf(err) != KindInvalid {
				t.Errorf("follow=%v: err = %v, want KindInvalid", follow, err)
			}
		}
	}
}

// A client that sends its request and then reads nothing does not hold a
// past read: the handler's write times out after the idle time, the read
// ends, and the node's upload fails.
func TestLogsHandlerCutsAClientThatReadsNothing(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 200 * time.Millisecond
	conn, err := net.Dial("tcp", strings.TrimPrefix(f.http.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetReadBuffer(4 << 10)
	}
	fmt.Fprintf(conn, "GET /v1/apps/galerie/logs?since=1h HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n", f.owner.Token)
	l := nextLogs(t, f.node, f.nodeID)
	line := "2026-12-07T10:00:00Z web " + strings.Repeat("x", 1000) + "\n"
	body := io.LimitReader(repeatReader(line), 9<<20)
	// Waited for as an event (testwait), not for a span of time: the cut
	// comes from the handler's idle write deadline, however slow the box.
	done := answerAsync(f.node, f.nodeID, l.ID, body)
	var upErr error
	testwait.For(t, "the upload's end once its reader reads nothing", func() bool {
		select {
		case upErr = <-done:
			return true
		default:
			return false
		}
	})
	if upErr == nil {
		t.Error("the upload to a reader that reads nothing succeeded")
	}
	// The handler is not left blocked on the client: its write timed out,
	// so the response was aborted, not ended cleanly once the client reads.
	// The read takes all until the connection ends (or the ceiling).
	conn.SetReadDeadline(time.Now().Add(testwait.Ceiling))
	all, _ := io.ReadAll(conn)
	if len(all) == 0 || bytes.HasSuffix(all, []byte("0\r\n\r\n")) {
		t.Errorf("the response ended cleanly (%d bytes): the handler was held until the client read", len(all))
	}
}

// The handler's write deadline does not outlive its response: a kept-alive
// connection serves a later request after the first one's deadline passed.
func TestLogsHandlerClearsItsWriteDeadline(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 100 * time.Millisecond
	var reused []bool
	read := func(line string) string {
		t.Helper()
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = append(reused, i.Reused) },
		})
		type res struct {
			b   []byte
			err error
		}
		ch := make(chan res, 1)
		go func() {
			rc, err := f.owner.Logs(ctx, "galerie", "", time.Hour, false)
			if err != nil {
				ch <- res{err: err}
				return
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			ch <- res{b, err}
		}()
		l := nextLogs(t, f.node, f.nodeID)
		if err := <-answerAsync(f.node, f.nodeID, l.ID, strings.NewReader(line+"\n")); err != nil {
			t.Fatalf("answer: %v", err)
		}
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("read: %v", r.err)
			}
			return string(r.b)
		case <-time.After(testwait.Ceiling):
			t.Fatal("the read did not end")
			return ""
		}
	}
	first := "2026-12-07T10:00:00Z web one"
	if got := read(first); !strings.Contains(got, "one") {
		t.Fatalf("first read %q", got)
	}
	time.Sleep(400 * time.Millisecond) // past the first response's deadline
	// A response that sets no deadline of its own, on the same connection.
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { reused = append(reused, i.Reused) },
	})
	if _, err := f.owner.Apps(ctx); err != nil {
		t.Fatalf("a later request on the connection: %v", err)
	}
	if len(reused) != 2 || !reused[1] {
		t.Errorf("connection reuse %v, want the second read on a reused connection", reused)
	}
}

// repeatReader reads s over and over.
type repeatReader string

func (r repeatReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		k := copy(p[n:], r)
		n += k
		if k < len(r) {
			break
		}
	}
	return n, nil
}

// A store that fails after it opened ends its own lines with one marker
// (no detail); the nodes' lines all still arrive.
func TestLogsStoreFailsMidReadKeepsNodeLines(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000") // promised, never sent
		io.WriteString(w, `{"_time":"2026-12-02T10:00:00Z","_msg":"hello","sheerglass.service":"api"}`+"\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	vm, vl := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(vm.Close)
	t.Cleanup(vl.Close)
	conf := telemetryConf
	conf.VMPort, conf.VLPort = vm.Listener.Addr().(*net.TCPAddr).Port, vl.Listener.Addr().(*net.TCPAddr).Port
	f, other, otherID := telemetryTwoNodes(t, conf)
	ch := logsOf(context.Background(), f, false)
	b := nextLogs(t, other, otherID)
	answerAsync(other, otherID, b.ID, strings.NewReader(
		"2026-12-02T09:00:00Z web n1\n2026-12-02T11:00:00Z web n2\n2026-12-02T12:00:00Z web n3\n"))
	r := logsDone(t, ch)
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, want := range []string{"web n1\n", "web n2\n", "web n3\n", "api hello\n"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q: %q", want, r.out)
		}
	}
	if n := strings.Count(r.out, logsStoreStopped); n != 1 {
		t.Errorf("marker appears %d times: %q", n, r.out)
	}
	if strings.Contains(r.out, "unexpected EOF") || strings.Contains(r.out, "127.0.0.1") {
		t.Errorf("error detail in the output: %q", r.out)
	}
}
