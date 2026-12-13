package agent

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const cutMarker = "# older lines were cut at the size limit"

type logAnswer struct {
	body, refusal string
}

// logServer is a fake control plane recording log answers by read id.
type logServer struct {
	mu      sync.Mutex
	srv     *httptest.Server
	answers map[string]logAnswer
}

func newLogServer(t *testing.T) *logServer {
	s := &logServer{answers: map[string]logAnswer{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.URL.Path, "/v1/nodes/n-1/logs/")
		if !ok || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.answers[id] = logAnswer{body: string(b), refusal: r.Header.Get(api.HeaderCopyError)}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *logServer) answer(id string) (logAnswer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.answers[id]
	return a, ok
}

// appObserved is a running container of organisation o1's app.
func appObserved(name, app, service string) runtime.Observed {
	return runtime.Observed{Name: name, State: runtime.StateRunning, Labels: map[string]string{
		resolve.LabelManaged: "true", resolve.LabelOrg: "o1", resolve.LabelApp: app, resolve.LabelService: service,
	}}
}

// logsAgent is an agent holding an assignment of rt's running containers
// as they are labelled (holdRunning).
func logsAgent(t *testing.T, s *logServer, rt *fakeRuntime) *Agent {
	t.Helper()
	a := newTestAgent(t, s.srv.URL, t.TempDir(), rt)
	a.Logf = func(string, ...any) {}
	holdRunning(a, rt)
	return a
}

// holdRunning makes a hold an assignment with one entry for each of rt's
// containers now, named and labelled as it runs: the node's own deploy of
// them. Called again after a test changes rt's containers.
func holdRunning(a *Agent, rt *fakeRuntime) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	held := &model.Assignment{}
	for _, o := range rt.running {
		held.Containers = append(held.Containers, model.Container{Name: o.Name, Labels: maps.Clone(o.Labels)})
	}
	a.hold(held)
}

func runLogs(t *testing.T, a *Agent, rs ...api.NodeLogs) {
	t.Helper()
	a.startLogReads(context.Background(), rs)
	a.logWG.Wait()
}

func ts(sec int) string {
	return time.Date(2026, 12, 6, 10, 0, sec, 0, time.UTC).Format(time.RFC3339Nano)
}

func TestAgentLogsRewritesAndMerges(t *testing.T) {
	rt := &fakeRuntime{
		running: []runtime.Observed{appObserved("sg-g-web-1", "g", "web"), appObserved("sg-g-db-1", "g", "db")},
		logs: map[string][]string{
			"sg-g-web-1": {ts(1) + " web one\r\n", ts(3) + " web three\n"},
			"sg-g-db-1":  {ts(2) + " db two\n", ts(4) + " db four\n"},
		},
	}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 1 << 20, Containers: []api.NodeLogsContainer{{Name: "sg-g-web-1", Service: "web"}, {Name: "sg-g-db-1", Service: "db"}}})
	got, ok := s.answer("r1")
	if !ok || got.refusal != "" {
		t.Fatalf("answer = %+v, %v", got, ok)
	}
	want := ts(1) + " web web one\n" + ts(2) + " db db two\n" + ts(3) + " web web three\n" + ts(4) + " db db four\n"
	if got.body != want {
		t.Fatalf("body =\n%q\nwant\n%q", got.body, want)
	}
}

func TestAgentLogsKeepsNewestWithinMax(t *testing.T) {
	var lines []string
	for i := 0; i < 20; i++ {
		lines = append(lines, fmt.Sprintf("%s message-number-%02d-padding\n", ts(i), i))
	}
	rt := &fakeRuntime{running: []runtime.Observed{appObserved("c", "g", "web")}, logs: map[string][]string{"c": lines}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 300, Containers: []api.NodeLogsContainer{{Name: "c", Service: "web"}}})
	got, _ := s.answer("r1")
	if !strings.HasPrefix(got.body, cutMarker+"\n") {
		t.Fatalf("no cut marker first: %q", got.body)
	}
	rest := strings.TrimPrefix(got.body, cutMarker+"\n")
	if len(rest) > 300 || len(rest) == 0 {
		t.Fatalf("lines are %d bytes, max 300", len(rest))
	}
	if !strings.HasSuffix(rest, "message-number-19-padding\n") {
		t.Fatalf("newest line is not last: %q", rest)
	}
	n := strings.Count(rest, "\n")
	if !strings.HasPrefix(rest, ts(20-n)+" web ") {
		t.Fatalf("lines are not the newest whole lines: %q", rest)
	}
}

func TestAgentLogsRefusesForeignContainer(t *testing.T) {
	foreign := appObserved("sg-h-web-1", "h", "web")
	run := appObserved("sg-g-run", "g", "web")
	run.Labels[resolve.LabelRun] = "x"
	unmanaged := appObserved("plain", "g", "web")
	delete(unmanaged.Labels, resolve.LabelManaged)
	wrongSvc := appObserved("sg-g-db-1", "g", "db")
	for _, o := range []runtime.Observed{foreign, run, unmanaged, wrongSvc} {
		t.Run(o.Name, func(t *testing.T) {
			rt := &fakeRuntime{
				running: []runtime.Observed{appObserved("sg-g-web-1", "g", "web"), o},
				logs:    map[string][]string{"sg-g-web-1": {ts(1) + " x\n"}, o.Name: {ts(2) + " secret\n"}},
			}
			s := newLogServer(t)
			a := logsAgent(t, s, rt)
			runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 1 << 20, Containers: []api.NodeLogsContainer{{Name: "sg-g-web-1", Service: "web"}, {Name: o.Name, Service: "web"}}})
			got, ok := s.answer("r1")
			if !ok || got.refusal != "container "+o.Name+" is not one of g's" || got.body != "" {
				t.Fatalf("answer = %+v, %v", got, ok)
			}
			if len(rt.readNames) != 0 {
				t.Fatalf("read %v before refusing", rt.readNames)
			}
		})
	}
	// A container asked for with no service must be a resource's: one with
	// the resource label and no service label, and otherwise of the app.
	resource := func(name string, edit func(map[string]string)) runtime.Observed {
		o := appObserved(name, "g", "")
		delete(o.Labels, resolve.LabelService)
		o.Labels[resolve.LabelResource] = "db"
		edit(o.Labels)
		return o
	}
	for _, o := range []runtime.Observed{
		appObserved("sg-g-web-2", "g", "web"), // a service's container asked for as a resource
		resource("no-resource-label", func(l map[string]string) { delete(l, resolve.LabelResource) }),
		resource("empty-resource-label", func(l map[string]string) { l[resolve.LabelResource] = "" }),
		resource("both-labels", func(l map[string]string) { l[resolve.LabelService] = "" }),
		resource("other-app", func(l map[string]string) { l[resolve.LabelApp] = "h" }),
		resource("run-resource", func(l map[string]string) { l[resolve.LabelRun] = "x" }),
		resource("unmanaged-resource", func(l map[string]string) { delete(l, resolve.LabelManaged) }),
	} {
		t.Run("as resource "+o.Name, func(t *testing.T) {
			rt := &fakeRuntime{running: []runtime.Observed{o}, logs: map[string][]string{o.Name: {ts(2) + " secret\n"}}}
			s := newLogServer(t)
			a := logsAgent(t, s, rt)
			runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 1 << 20, Containers: []api.NodeLogsContainer{{Name: o.Name}}})
			got, ok := s.answer("r1")
			if !ok || got.refusal != "container "+o.Name+" is not one of g's" || got.body != "" || len(rt.readNames) != 0 {
				t.Fatalf("answer = %+v, %v, read %v", got, ok, rt.readNames)
			}
		})
	}
	t.Run("resource asked for as a service", func(t *testing.T) {
		o := resource("sg-g-db", func(map[string]string) {})
		rt := &fakeRuntime{running: []runtime.Observed{o}, logs: map[string][]string{o.Name: {ts(2) + " secret\n"}}}
		s := newLogServer(t)
		a := logsAgent(t, s, rt)
		runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 1 << 20, Containers: []api.NodeLogsContainer{{Name: o.Name, Service: "db"}}})
		if got, _ := s.answer("r1"); got.refusal == "" || len(rt.readNames) != 0 {
			t.Fatalf("answer = %+v, read %v", got, rt.readNames)
		}
	})
	t.Run("platform", func(t *testing.T) {
		rt := &fakeRuntime{running: []runtime.Observed{appObserved("ing", resolve.PlatformApp, "web")}, logs: map[string][]string{"ing": {ts(1) + " x\n"}}}
		s := newLogServer(t)
		a := logsAgent(t, s, rt)
		runLogs(t, a, api.NodeLogs{ID: "r1", App: resolve.PlatformApp, Org: "o1", Max: 100, Containers: []api.NodeLogsContainer{{Name: "ing", Service: "web"}}})
		if got, _ := s.answer("r1"); got.refusal == "" || len(rt.readNames) != 0 {
			t.Fatalf("answer = %+v, read %v", got, rt.readNames)
		}
	})
}

// A container the node holds for the read but does not run (gone, or not
// started yet) is skipped: the answer is empty, not refused.
func TestNodeLogsNoContainersIsEmpty(t *testing.T) {
	rt := &fakeRuntime{running: []runtime.Observed{appObserved("other", "g", "web")}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	held := a.heldAssignment()
	a.hold(&model.Assignment{Containers: append(held.Containers, model.Container{Name: "gone", Labels: appObserved("gone", "g", "web").Labels})})
	runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 100, Containers: []api.NodeLogsContainer{{Name: "gone", Service: "web"}}})
	got, ok := s.answer("r1")
	if !ok || got.refusal != "" || got.body != "" {
		t.Fatalf("answer = %+v, %v", got, ok)
	}
}

func TestAgentLogsOddLines(t *testing.T) {
	big := ts(1) + " " + strings.Repeat("a", 1<<20)
	rt := &fakeRuntime{running: []runtime.Observed{appObserved("c", "g", "web")}, logs: map[string][]string{"c": {
		big + "\n", ts(2) + " bad \xff\xfe utf8\n", "not a time at all\n", ts(3) + " " + strings.Repeat("\xff", 1000) + "\n",
	}}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 8 << 20, Containers: []api.NodeLogsContainer{{Name: "c", Service: "web"}}})
	got, _ := s.answer("r1")
	if got.refusal != "" || !strings.HasSuffix(got.body, "\n") {
		t.Fatalf("answer = %.200q", got.body)
	}
	lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines, want 4", len(lines))
	}
	for _, l := range lines {
		if len(l) > 64<<10+100 {
			t.Fatalf("line of %d bytes", len(l))
		}
		if !strings.HasPrefix(l, ts(1)[:15]) {
			t.Fatalf("line without a time: %.80q", l)
		}
	}
	if !strings.Contains(lines[2], "not a time at all") {
		t.Fatalf("line out of order: %.80q", lines[2])
	}
}

func TestMergeTrimStaysBoundedWhateverTheContainerCount(t *testing.T) {
	const max = 1000
	var acc []logLine
	cut := false
	for c := 0; c < 50; c++ {
		s := newLogSink("svc", time.Time{}, max)
		for i := 0; i < 30; i++ {
			fmt.Fprintf(s, "%s line-%d-%d\n", ts((c+i)%60), c, i)
		}
		s.flush()
		var d bool
		acc, d = mergeTrim(acc, s.q, max)
		cut = cut || s.dropped || d
		var size int64
		for _, l := range acc {
			size += int64(len(l.text))
		}
		if size > max {
			t.Fatalf("after container %d the result holds %d bytes, max %d", c, size, max)
		}
	}
	if !cut || len(acc) == 0 {
		t.Fatalf("cut = %v, %d lines", cut, len(acc))
	}
	for i := 1; i < len(acc); i++ {
		if acc[i].t.Before(acc[i-1].t) {
			t.Fatal("result is not in time order")
		}
	}
}

func TestAgentLogsClampsMax(t *testing.T) {
	var lines []string
	for i := 0; i < 200; i++ { // about 12.5 MiB
		lines = append(lines, fmt.Sprintf("%s %s\n", time.Date(2026, 12, 6, 10, 0, 0, i, time.UTC).Format(time.RFC3339Nano), strings.Repeat("x", 64<<10-50)))
	}
	rt := &fakeRuntime{running: []runtime.Observed{appObserved("c", "g", "web")}, logs: map[string][]string{"c": lines}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 1 << 40, Containers: []api.NodeLogsContainer{{Name: "c", Service: "web"}}})
	got, _ := s.answer("r1")
	if !strings.HasPrefix(got.body, cutMarker+"\n") || int64(len(got.body)) > api.MaxLogsRead+int64(len(cutMarker))+1 {
		t.Fatalf("answer of %d bytes, marker %v", len(got.body), strings.HasPrefix(got.body, cutMarker))
	}
}

func TestAgentLogsBusyRefused(t *testing.T) {
	block := make(chan struct{})
	rt := &fakeRuntime{block: block, running: []runtime.Observed{appObserved("c", "g", "web")}, logs: map[string][]string{"c": {ts(1) + " x\n"}}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	var rs []api.NodeLogs
	for i := 1; i <= 5; i++ {
		rs = append(rs, api.NodeLogs{ID: fmt.Sprintf("r%d", i), App: "g", Org: "o1", Max: 100, Containers: []api.NodeLogsContainer{{Name: "c", Service: "web"}}})
	}
	a.startLogReads(context.Background(), rs)
	var got logAnswer
	testwait.For(t, "the fifth read refused", func() bool {
		var ok bool
		got, ok = s.answer("r5")
		return ok
	})
	if got.refusal != "the node is already serving 4 log reads; try again shortly" {
		t.Fatalf("refusal = %q", got.refusal)
	}
	if _, ok := s.answer("r1"); ok {
		t.Fatal("a blocked read was answered")
	}
	close(block)
	a.logWG.Wait()
	for i := 1; i <= 4; i++ {
		if got, ok := s.answer(fmt.Sprintf("r%d", i)); !ok || got.refusal != "" {
			t.Fatalf("r%d = %+v, %v", i, got, ok)
		}
	}
}

// mergeTrim does not keep the lines it drops alive in the backing array.
func TestMergeTrimReleasesDroppedLines(t *testing.T) {
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	acc := make([]logLine, 2, 8) // room, so the merge shares acc's array
	acc[0] = logLine{t: base, text: "old-1\n"}
	acc[1] = logLine{t: base.Add(time.Second), text: "old-2\n"}
	got, dropped := mergeTrim(acc, []logLine{{t: base.Add(2 * time.Second), text: "new\n"}}, 4)
	if !dropped || len(got) != 1 || got[0].text != "new\n" {
		t.Fatalf("got %+v, dropped %v", got, dropped)
	}
	if acc[0].text != "" || acc[1].text != "" {
		t.Fatalf("dropped lines still held: %+v", acc)
	}
}

// A read whose engine calls do not finish within the read timeout is
// refused with a fixed text, so a stuck Docker call does not hold a slot.
func TestAgentLogsReadTimesOut(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	rt := &fakeRuntime{block: block, running: []runtime.Observed{appObserved("c", "g", "web")}, logs: map[string][]string{"c": {ts(1) + " secret\n"}}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	a.logReadTimeout = 50 * time.Millisecond
	done := make(chan struct{})
	go func() {
		runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 100, Containers: []api.NodeLogsContainer{{Name: "c", Service: "web"}}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the read did not end")
	}
	if got, ok := s.answer("r1"); !ok || got.refusal != "the read took too long" || got.body != "" {
		t.Fatalf("answer = %+v, %v", got, ok)
	}
}

// The read timeout stays under the server's wait for an answer to start
// (a minute), with room for the upload to begin.
func TestLogReadTimeoutUnderTheServersWait(t *testing.T) {
	if defaultLogReadTimeout >= time.Minute || defaultLogReadTimeout < 30*time.Second {
		t.Fatalf("defaultLogReadTimeout = %s", defaultLogReadTimeout)
	}
}

// A past read with an end bound drops lines at or after it: the follow
// that goes with it sends those.
func TestLogSinkDropsAtOrAfterUntil(t *testing.T) {
	until := time.Date(2026, 12, 6, 10, 0, 5, 0, time.UTC)
	s := newLogSink("web", time.Time{}, 1<<20)
	s.until = until
	fmt.Fprintf(s, "%s before\n", until.Add(-time.Nanosecond).Format(time.RFC3339Nano))
	fmt.Fprintf(s, "%s at\n", until.Format(time.RFC3339Nano))
	fmt.Fprintf(s, "continued\n") // takes the dropped line's time
	fmt.Fprintf(s, "%s after\n", until.Add(time.Second).Format(time.RFC3339Nano))
	s.flush()
	if len(s.q) != 1 || !strings.HasSuffix(s.q[0].text, " web before\n") {
		t.Fatalf("kept %+v", s.q)
	}
}

// A follow's sink hands each line on as it is read, keeping nothing.
func TestLogSinkEmitsToOut(t *testing.T) {
	var got []string
	s := newLogSink("web", time.Time{}, 0)
	s.out = func(l logLine) { got = append(got, l.text) }
	fmt.Fprintf(s, "%s one\n%s two\n", ts(1), ts(2))
	fmt.Fprintf(s, "%s three", ts(3))
	s.flush()
	want := []string{ts(1) + " web one\n", ts(2) + " web two\n", ts(3) + " web three\n"}
	if fmt.Sprint(got) != fmt.Sprint(want) || len(s.q) != 0 || s.size != 0 {
		t.Fatalf("out %q, queued %d", got, len(s.q))
	}
}

// A past read refuses a container the held assignment gives another
// organisation, or none (deployed before the label); a read naming no
// organisation is refused whole.
func TestAgentLogsChecksOrgWhenNamed(t *testing.T) {
	mine := orgObserved("sg-g-web-1", "o1", "g", "web")
	other := orgObserved("sg-g-web-2", "o2", "g", "web")
	none := noOrg(appObserved("sg-g-web-3", "g", "web"))
	for _, o := range []runtime.Observed{other, none} {
		rt := &fakeRuntime{running: []runtime.Observed{mine, o}, logs: map[string][]string{mine.Name: {ts(1) + " x\n"}, o.Name: {ts(2) + " y\n"}}}
		s := newLogServer(t)
		a := logsAgent(t, s, rt)
		runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Org: "o1", Max: 100, Containers: []api.NodeLogsContainer{{Name: mine.Name, Service: "web"}, {Name: o.Name, Service: "web"}}})
		if got, _ := s.answer("r1"); got.refusal != "container "+o.Name+" is not one of g's" || len(rt.readNames) != 0 {
			t.Fatalf("%s: answer = %+v, read %v", o.Name, got, rt.readNames)
		}
	}
	rt := &fakeRuntime{running: []runtime.Observed{other}, logs: map[string][]string{other.Name: {ts(2) + " y\n"}}}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	runLogs(t, a, api.NodeLogs{ID: "r1", App: "g", Max: 100, Containers: []api.NodeLogsContainer{{Name: other.Name, Service: "web"}}})
	if got, _ := s.answer("r1"); got.refusal != "the read names no organisation" || len(rt.readNames) != 0 {
		t.Fatalf("answer = %+v, read %v", got, rt.readNames)
	}
}

// noOrg is o without its organisation label.
func noOrg(o runtime.Observed) runtime.Observed {
	delete(o.Labels, resolve.LabelOrg)
	return o
}

func orgObserved(name, org, app, service string) runtime.Observed {
	o := appObserved(name, app, service)
	o.Labels[resolve.LabelOrg] = org
	return o
}

// heldEntryOf is a held assignment entry of org's app's service.
func heldEntryOf(name, org, app, service string) model.Container {
	return model.Container{Name: name, Labels: map[string]string{
		resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app, resolve.LabelService: service,
	}}
}

// Who owns a container is the held assignment's to say, never the running
// container's labels: on a node two organisations share, each with an app
// shop, a read for (o2, shop) reaches o2's container alone. A name held
// for the other organisation, a name the assignment does not hold (running
// or not), and a container whose running labels claim o2 while the held
// entry says o1 are each refused with the one text, before anything is
// read. A container held under the name it is being renamed from is the
// entry's.
func TestLogReadOwnershipFromAssignment(t *testing.T) {
	o1Web := orgObserved("sg-shop-web", "o1", "shop", "web")
	o2Web := orgObserved("sg-k3f9q2-shop-web", "o2", "shop", "web")
	liar := orgObserved("sg-shop-api", "o2", "shop", "web")       // held for o1
	stray := orgObserved("sg-k3f9q2-shop-x", "o2", "shop", "web") // held by none
	renaming := orgObserved("sg-shop-worker", "o2", "shop", "worker")
	held := &model.Assignment{Containers: []model.Container{
		heldEntryOf("sg-shop-web", "o1", "shop", "web"),
		heldEntryOf("sg-k3f9q2-shop-web", "o2", "shop", "web"),
		heldEntryOf("sg-shop-api", "o1", "shop", "web"),
		heldEntryOf("sg-k3f9q2-shop-worker", "o2", "shop", "worker"),
	}}
	held.Containers[3].PriorName = "sg-shop-worker"
	newAgent := func(t *testing.T, s *logServer) (*Agent, *fakeRuntime) {
		rt := &fakeRuntime{
			running: []runtime.Observed{o1Web, o2Web, liar, stray, renaming},
			logs: map[string][]string{
				o1Web.Name: {ts(1) + " o1 secret\n"}, o2Web.Name: {ts(2) + " o2 line\n"}, liar.Name: {ts(3) + " o1 api\n"},
				stray.Name: {ts(4) + " stray\n"}, renaming.Name: {ts(5) + " work\n"},
			},
		}
		a := newTestAgent(t, s.srv.URL, t.TempDir(), rt)
		a.Logf = func(string, ...any) {}
		a.hold(held)
		return a, rt
	}
	read := func(names ...string) api.NodeLogs {
		r := api.NodeLogs{ID: "r1", Org: "o2", App: "shop", Max: 1 << 20}
		for _, n := range names {
			svc := "web"
			if strings.HasSuffix(n, "worker") {
				svc = "worker"
			}
			r.Containers = append(r.Containers, api.NodeLogsContainer{Name: n, Service: svc})
		}
		return r
	}

	s := newLogServer(t)
	a, rt := newAgent(t, s)
	runLogs(t, a, read(o2Web.Name))
	if got, _ := s.answer("r1"); got.refusal != "" || got.body != ts(2)+" web o2 line\n" {
		t.Fatalf("o2's own read: answer = %+v", got)
	}
	if fmt.Sprint(rt.readNames) != "["+o2Web.Name+"]" {
		t.Fatalf("read %v, want only o2's container", rt.readNames)
	}

	s = newLogServer(t)
	a, _ = newAgent(t, s)
	runLogs(t, a, read("sg-shop-worker"))
	if got, _ := s.answer("r1"); got.refusal != "" || got.body != ts(5)+" worker work\n" {
		t.Fatalf("a container under its prior name: answer = %+v", got)
	}

	for _, name := range []string{o1Web.Name, liar.Name, stray.Name, "sg-nothing-anywhere"} {
		t.Run(name, func(t *testing.T) {
			s := newLogServer(t)
			a, rt := newAgent(t, s)
			runLogs(t, a, read(o2Web.Name, name))
			got, ok := s.answer("r1")
			if !ok || got.refusal != "container "+name+" is not one of shop's" || got.body != "" {
				t.Fatalf("answer = %+v, %v", got, ok)
			}
			if len(rt.readNames) != 0 {
				t.Fatalf("read %v before refusing", rt.readNames)
			}
		})
	}

	// A follow is held to the same rule, and picks up no container the
	// assignment gives another organisation.
	fs := newFollowServer(t)
	frt := &fakeRuntime{running: []runtime.Observed{o1Web, o2Web, liar}, logs: map[string][]string{o1Web.Name: {ts(1) + " o1\n"}, o2Web.Name: {ts(2) + " o2\n"}, liar.Name: {ts(3) + " api\n"}}}
	fa := followAgent(t, fs, frt)
	fa.hold(held)
	f := api.NodeLogs{ID: "f1", Org: "o2", App: "shop", Follow: true, Containers: []api.NodeLogsContainer{{Name: o2Web.Name, Service: "web"}, {Name: liar.Name, Service: "web"}}}
	startFollows(t, fa, f)
	if got := fs.refusal(t, "f1"); got != "container "+liar.Name+" is not one of shop's" {
		t.Fatalf("follow refusal = %q", got)
	}
	fa.logRelist = 5 * time.Millisecond
	startFollows(t, fa, api.NodeLogs{ID: "f2", Org: "o2", App: "shop", Follow: true, Containers: []api.NodeLogsContainer{{Name: o2Web.Name, Service: "web"}}})
	fs.expect(t, "f2", hello, ts(2)+" web o2")
	waitRelists(t, frt, 3)
	frt.mu.Lock()
	defer frt.mu.Unlock()
	if got := fmt.Sprint(frt.followNames); got != "["+o2Web.Name+"]" {
		t.Fatalf("followed %s, want only o2's container", got)
	}
}
