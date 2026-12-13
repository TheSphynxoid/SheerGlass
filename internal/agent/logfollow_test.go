package agent

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

type connKey struct{}

// followServer is a fake control plane that reads each log answer line by
// line as it arrives, so a follow's lines can be seen before it ends.
type followServer struct {
	srv *httptest.Server

	mu       sync.Mutex
	lines    map[string]chan string // lines of each answer, by read id
	refusals map[string]string
	ended    map[string]bool // the answer's upload ended
	conns    map[string]net.Conn
	stops    map[string]chan struct{} // closed to answer the upload
}

func newFollowServer(t *testing.T) *followServer {
	s := &followServer{lines: map[string]chan string{}, refusals: map[string]string{}, ended: map[string]bool{}, conns: map[string]net.Conn{}, stops: map[string]chan struct{}{}}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	s.srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, connKey{}, c)
	}
	s.srv.Start()
	t.Cleanup(s.srv.Close)
	return s
}

func (s *followServer) handle(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutPrefix(r.URL.Path, "/v1/nodes/n-1/logs/")
	if !ok || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if msg := r.Header.Get(api.HeaderCopyError); msg != "" {
		s.mu.Lock()
		s.refusals[id] = msg
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ch, stop := s.ch(id), s.stop(id)
	s.mu.Lock()
	s.conns[id], _ = r.Context().Value(connKey{}).(net.Conn)
	s.mu.Unlock()
	read := make(chan struct{})
	go func() {
		defer close(read)
		sc := bufio.NewScanner(r.Body)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	status := http.StatusNoContent
	select {
	case <-read:
	case <-stop:
		// As the server does when the reader goes: it stops reading
		// (without draining the upload) and answers.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		<-read
		status = http.StatusGone
	}
	s.mu.Lock()
	s.ended[id] = true
	s.mu.Unlock()
	w.WriteHeader(status)
}

func (s *followServer) stop(id string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stops[id] == nil {
		s.stops[id] = make(chan struct{})
	}
	return s.stops[id]
}

// answer ends answer id's upload with the server's answer.
func (s *followServer) answer(id string) { close(s.stop(id)) }

func (s *followServer) ch(id string) chan string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lines[id] == nil {
		s.lines[id] = make(chan string, 10000)
	}
	return s.lines[id]
}

// next returns answer id's next line, keep-alives included.
func (s *followServer) next(t *testing.T, id string) string {
	t.Helper()
	select {
	case l := <-s.ch(id):
		return l
	case <-time.After(testwait.Ceiling):
		t.Fatalf("%s: no line", id)
		return ""
	}
}

// shown returns answer id's next line that is not a keep-alive.
func (s *followServer) shown(t *testing.T, id string) string {
	t.Helper()
	for {
		if l := s.next(t, id); l+"\n" != api.LogKeepAlive {
			return l
		}
	}
}

func (s *followServer) expect(t *testing.T, id string, want ...string) {
	t.Helper()
	for _, w := range want {
		if got := s.shown(t, id); got != w {
			t.Fatalf("%s: line %q, want %q", id, got, w)
		}
	}
}

func (s *followServer) refusal(t *testing.T, id string) string {
	t.Helper()
	var r string
	testwait.For(t, id+" refused", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		var ok bool
		r, ok = s.refusals[id]
		return ok
	})
	return r
}

func (s *followServer) hasEnded(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended[id]
}

// cut closes answer id's connection, as a server or network going away.
func (s *followServer) cut(id string) {
	s.mu.Lock()
	c := s.conns[id]
	s.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

func followAgent(t *testing.T, s *followServer, rt *fakeRuntime) *Agent {
	t.Helper()
	a := newTestAgent(t, s.srv.URL, t.TempDir(), rt)
	a.Logf = func(string, ...any) {}
	a.logKeepAlive = time.Hour
	a.logRelist = time.Hour
	holdRunning(a, rt)
	ctx, cancel := context.WithCancel(context.Background())
	followCtxs.Store(a, ctx)
	t.Cleanup(func() {
		cancel()
		a.logWG.Wait()
		followCtxs.Delete(a)
	})
	return a
}

// followCtxs holds each follow agent's context, ended at the test's end.
var followCtxs sync.Map

// startFollows hands rs to a; the test's end stops them.
func startFollows(t *testing.T, a *Agent, rs ...api.NodeLogs) {
	t.Helper()
	ctx, _ := followCtxs.Load(a)
	a.startLogReads(ctx.(context.Context), rs)
}

func followOf(id string, names ...string) api.NodeLogs {
	r := api.NodeLogs{ID: id, App: "g", Org: "o1", Follow: true}
	for _, n := range names {
		r.Containers = append(r.Containers, api.NodeLogsContainer{Name: n, Service: "web"})
	}
	return r
}

func resourceObserved(name, org, app, resource string) runtime.Observed {
	o := orgObserved(name, org, app, "")
	delete(o.Labels, resolve.LabelService)
	o.Labels[resolve.LabelResource] = resource
	return o
}

// waitLogWG waits for the follows' goroutines to end. The ceiling is
// testwait's: an end that waited for a keep-alive (an hour, unless a test
// sets it) would not come within it.
func waitLogWG(t *testing.T, a *Agent) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		a.logWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatalf("the follow did not end within %s", testwait.Ceiling)
	}
}

// waitRelists waits until the follows relisted n more times, each list
// handled whole: the list after the n-th has begun. A follow's lists are
// the runtime's only Running calls.
func waitRelists(t *testing.T, rt *fakeRuntime, n int) {
	t.Helper()
	rt.mu.Lock()
	k := rt.lists
	rt.mu.Unlock()
	testwait.For(t, fmt.Sprintf("%d more relists", n), func() bool {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		return rt.lists > k+n
	})
}

const hello = "#! follow"

func TestFollowStartsWithHello(t *testing.T) {
	rt := &fakeRuntime{
		running: []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web")},
		logs:    map[string][]string{"sg-g-web-1": {ts(1) + " one\r\n", ts(2) + " two\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	startFollows(t, a, followOf("f1", "sg-g-web-1"))
	if got := s.next(t, "f1"); got+"\n" != api.LogFollowHello {
		t.Fatalf("first line %q", got)
	}
	s.expect(t, "f1", ts(1)+" web one", ts(2)+" web two")
}

func TestFollowRefusesOverEightFollows(t *testing.T) {
	block := make(chan struct{})
	rt := &fakeRuntime{
		block:   block,
		running: []runtime.Observed{orgObserved("c", "o1", "g", "web")},
		logs:    map[string][]string{"c": {ts(1) + " x\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	var fs []api.NodeLogs
	for i := 1; i <= 8; i++ {
		fs = append(fs, followOf(fmt.Sprintf("f%d", i), "c"))
	}
	startFollows(t, a, fs...)
	for _, f := range fs {
		s.expect(t, f.ID, hello)
	}
	startFollows(t, a, followOf("f9", "c"))
	if got := s.refusal(t, "f9"); got != "the node is already following 8 log streams" {
		t.Fatalf("refusal = %q", got)
	}
	// Past reads have their own slots.
	var rs []api.NodeLogs
	for i := 1; i <= maxActiveLogReads; i++ {
		rs = append(rs, api.NodeLogs{ID: fmt.Sprintf("r%d", i), App: "g", Org: "o1", Max: 100, Containers: []api.NodeLogsContainer{{Name: "c", Service: "web"}}})
	}
	startFollows(t, a, rs...)
	close(block)
	for _, r := range rs {
		s.expect(t, r.ID, ts(1)+" web x")
		s.mu.Lock()
		_, refused := s.refusals[r.ID]
		s.mu.Unlock()
		if refused {
			t.Fatalf("%s refused", r.ID)
		}
	}
}

func TestFollowRefusesOtherOrgContainer(t *testing.T) {
	for _, o := range []runtime.Observed{
		orgObserved("sg-g-web-2", "o2", "g", "web"),  // another org's app of the same name
		noOrg(appObserved("sg-g-web-2", "g", "web")), // deployed before the org label
	} {
		rt := &fakeRuntime{
			running: []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web"), o},
			logs:    map[string][]string{"sg-g-web-1": {ts(1) + " x\n"}, o.Name: {ts(2) + " y\n"}},
		}
		s := newFollowServer(t)
		a := followAgent(t, s, rt)
		startFollows(t, a, followOf("f1", "sg-g-web-1", o.Name))
		if got := s.refusal(t, "f1"); got != "container sg-g-web-2 is not one of g's" {
			t.Fatalf("refusal = %q", got)
		}
		waitLogWG(t, a)
		if len(rt.followNames) != 0 || len(s.ch("f1")) != 0 {
			t.Fatalf("followed %v, %d lines", rt.followNames, len(s.ch("f1")))
		}
	}
}

func TestFollowRefusesWithoutOrg(t *testing.T) {
	rt := &fakeRuntime{running: []runtime.Observed{orgObserved("c", "o1", "g", "web")}, logs: map[string][]string{"c": nil}}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	f := followOf("f1", "c")
	f.Org = ""
	startFollows(t, a, f)
	if got := s.refusal(t, "f1"); got != "the follow names no organisation" {
		t.Fatalf("refusal = %q", got)
	}
	waitLogWG(t, a)
	if len(rt.followNames) != 0 {
		t.Fatalf("followed %v", rt.followNames)
	}
}

func TestFollowPicksUpNewContainer(t *testing.T) {
	rt := &fakeRuntime{
		running: []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web"), orgObserved("sg-h-web-1", "o1", "h", "web")},
		logs:    map[string][]string{"sg-g-web-1": {ts(1) + " old\n"}, "sg-h-web-1": {ts(2) + " h\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 10 * time.Millisecond
	startFollows(t, a, followOf("f1", "sg-g-web-1"))
	s.expect(t, "f1", hello, ts(1)+" web old")
	rt.mu.Lock()
	rt.running = append(rt.running, orgObserved("sg-g-web-2", "o1", "g", "web"))
	rt.logs["sg-g-web-2"] = []string{ts(5) + " new\n"}
	rt.mu.Unlock()
	holdRunning(a, rt) // the deploy that made it
	s.expect(t, "f1", "# following sg-g-web-2", ts(5)+" web new")
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, n := range rt.followNames {
		if n == "sg-h-web-1" {
			t.Fatal("followed another app's container")
		}
	}
}

func TestFollowSelectorResource(t *testing.T) {
	rt := &fakeRuntime{
		running: []runtime.Observed{resourceObserved("sg-g-db", "o1", "g", "db"), orgObserved("sg-g-web-1", "o1", "g", "web"), resourceObserved("sg-g-cache", "o1", "g", "cache")},
		logs:    map[string][]string{"sg-g-db": {ts(1) + " d\n"}, "sg-g-web-1": {ts(2) + " w\n"}, "sg-g-cache": {ts(3) + " c\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 10 * time.Millisecond
	startFollows(t, a, api.NodeLogs{ID: "f1", App: "g", Org: "o1", Resource: "db", Follow: true, Containers: []api.NodeLogsContainer{{Name: "sg-g-db"}}})
	s.expect(t, "f1", hello, ts(1)+" sg-g-db d")
	waitRelists(t, rt, 3)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if fmt.Sprint(rt.followNames) != "[sg-g-db]" {
		t.Fatalf("followed %v", rt.followNames)
	}
}

// A follow with a Service selector (the server's join of a service named
// before it was deployed) takes its listed service container, and picks
// up the service's other containers, never another service's or a
// resource's.
func TestFollowSelectorService(t *testing.T) {
	rt := &fakeRuntime{
		running: []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web"), orgObserved("sg-g-api-1", "o1", "g", "api"), resourceObserved("sg-g-web", "o1", "g", "web")},
		logs:    map[string][]string{"sg-g-web-1": {ts(1) + " w\n"}, "sg-g-api-1": {ts(2) + " a\n"}, "sg-g-web": {ts(3) + " r\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 10 * time.Millisecond
	startFollows(t, a, api.NodeLogs{ID: "f1", App: "g", Org: "o1", Service: "web", Follow: true, Containers: []api.NodeLogsContainer{{Name: "sg-g-web-1", Service: "web"}}})
	s.expect(t, "f1", hello, ts(1)+" web w")
	rt.mu.Lock()
	rt.running = append(rt.running, orgObserved("sg-g-web-2", "o1", "g", "web"))
	rt.logs["sg-g-web-2"] = []string{ts(5) + " w2\n"}
	rt.mu.Unlock()
	holdRunning(a, rt) // the deploy that made it
	s.expect(t, "f1", "# following sg-g-web-2", ts(5)+" web w2")
	waitRelists(t, rt, 3)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if got := fmt.Sprint(rt.followNames); got != "[sg-g-web-1 sg-g-web-2]" {
		t.Fatalf("followed %s", got)
	}
}

func TestFollowStoppedContainerNotice(t *testing.T) {
	end := make(chan struct{})
	rt := &fakeRuntime{
		running:   []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web")},
		logs:      map[string][]string{"sg-g-web-1": {ts(1) + " one\n"}},
		followEnd: map[string]chan struct{}{"sg-g-web-1": end},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logKeepAlive = 20 * time.Millisecond
	startFollows(t, a, followOf("f1", "sg-g-web-1"))
	s.expect(t, "f1", hello, ts(1)+" web one")
	close(end)
	s.expect(t, "f1", "# sg-g-web-1 stopped")
	if got := s.next(t, "f1"); got+"\n" != api.LogKeepAlive || s.hasEnded("f1") {
		t.Fatalf("after the stop: %q, ended %v", got, s.hasEnded("f1"))
	}
}

func TestFollowRestartedContainerResumesAfterLastLine(t *testing.T) {
	end := make(chan struct{})
	rt := &fakeRuntime{
		running:   []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web")},
		logs:      map[string][]string{"sg-g-web-1": {ts(1) + " one\n", ts(2) + " two\n"}},
		followEnd: map[string]chan struct{}{"sg-g-web-1": end},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 10 * time.Millisecond
	startFollows(t, a, followOf("f1", "sg-g-web-1"))
	s.expect(t, "f1", hello, ts(1)+" web one", ts(2)+" web two")
	// The engine sends the restarted container's whole log again.
	rt.mu.Lock()
	rt.logs["sg-g-web-1"] = append(rt.logs["sg-g-web-1"], ts(3)+" three\n")
	rt.followEnd["sg-g-web-1"] = make(chan struct{})
	rt.mu.Unlock()
	close(end)
	s.expect(t, "f1", "# sg-g-web-1 stopped", "# following sg-g-web-1", ts(3)+" web three")
	last, _ := time.Parse(time.RFC3339Nano, ts(2))
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if got := rt.followSince["sg-g-web-1"]; !got.Equal(last.Add(time.Nanosecond)) {
		t.Fatalf("followed again from %s, want %s", got, last.Add(time.Nanosecond))
	}
}

func TestFollowNoContainersStaysOpen(t *testing.T) {
	end := make(chan struct{})
	rt := &fakeRuntime{
		running:   []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web")},
		logs:      map[string][]string{"sg-g-web-1": {ts(1) + " one\n"}},
		followEnd: map[string]chan struct{}{"sg-g-web-1": end},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 10 * time.Millisecond
	a.logKeepAlive = 20 * time.Millisecond
	startFollows(t, a, followOf("f1", "sg-g-web-1"))
	s.expect(t, "f1", hello, ts(1)+" web one")
	rt.mu.Lock()
	rt.running = nil
	rt.mu.Unlock()
	close(end)
	s.expect(t, "f1", "# sg-g-web-1 stopped")
	for i := 0; i < 3; i++ {
		if got := s.next(t, "f1"); got+"\n" != api.LogKeepAlive {
			t.Fatalf("line %q", got)
		}
	}
	if s.hasEnded("f1") {
		t.Fatal("the follow ended")
	}
}

func TestFollowKeepAliveOnQuietFollow(t *testing.T) {
	rt := &fakeRuntime{running: []runtime.Observed{orgObserved("c", "o1", "g", "web")}, logs: map[string][]string{"c": nil}}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logKeepAlive = 20 * time.Millisecond
	startFollows(t, a, followOf("f1", "c"))
	s.expect(t, "f1", hello)
	for i := 0; i < 2; i++ {
		if got := s.next(t, "f1"); got+"\n" != api.LogKeepAlive {
			t.Fatalf("line %q", got)
		}
	}
}

func TestFollowEndsWhenUploadFails(t *testing.T) {
	rt := &fakeRuntime{
		running: []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web"), orgObserved("sg-g-web-2", "o1", "g", "web")},
		logs:    map[string][]string{"sg-g-web-1": {ts(1) + " one\n"}, "sg-g-web-2": {ts(2) + " two\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 10 * time.Millisecond
	// Quiet: nothing is written after the lines, so the end does not
	// wait for a write to fail.
	a.startLogReads(context.Background(), []api.NodeLogs{followOf("f1", "sg-g-web-1", "sg-g-web-2")})
	s.expect(t, "f1", hello)
	s.shown(t, "f1")
	s.shown(t, "f1")
	s.answer("f1")
	// Every FollowLogs call has returned (its ctx is done) once the
	// follow's goroutines have.
	waitLogWG(t, a)
	a.logMu.Lock()
	n := len(a.following)
	a.logMu.Unlock()
	if n != 0 {
		t.Fatalf("%d follows still hold a slot", n)
	}
}

// The server closing a follow because its reader left (410) is the
// follow's normal end, logged as a plain end, not a failure.
func TestFollowServerCloseLogsPlainEnd(t *testing.T) {
	rt := &fakeRuntime{running: []runtime.Observed{orgObserved("c", "o1", "g", "web")}, logs: map[string][]string{"c": {ts(1) + " one\n"}}}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	var mu sync.Mutex
	var logged []string
	a.Logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, fmt.Sprintf(format, args...))
	}
	a.startLogReads(context.Background(), []api.NodeLogs{followOf("f1", "c")})
	s.expect(t, "f1", hello, ts(1)+" web one")
	s.answer("f1")
	waitLogWG(t, a)
	mu.Lock()
	defer mu.Unlock()
	last := logged[len(logged)-1]
	if last != "sheerglass-agent: log follow f1 (g): ended" {
		t.Fatalf("last log %q", last)
	}
}

// A connection dropped with no answer is seen when the next write fails
// (the HTTP client waits for the upload's write in progress): at the
// latest at the next keep-alive.
func TestFollowEndsWhenConnectionDrops(t *testing.T) {
	rt := &fakeRuntime{running: []runtime.Observed{orgObserved("c", "o1", "g", "web")}, logs: map[string][]string{"c": {ts(1) + " one\n"}}}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logKeepAlive = 50 * time.Millisecond
	a.startLogReads(context.Background(), []api.NodeLogs{followOf("f1", "c")})
	s.expect(t, "f1", hello, ts(1)+" web one")
	s.cut("f1")
	waitLogWG(t, a)
}

func TestFollowNeverLogsContent(t *testing.T) {
	const secret = "secret-value-123"
	rt := &fakeRuntime{
		running: []runtime.Observed{orgObserved("sg-g-web-1", "o1", "g", "web"), orgObserved("sg-g-web-2", "o2", "g", "web")},
		logs:    map[string][]string{"sg-g-web-1": {ts(1) + " " + secret + "\n"}, "sg-g-web-2": {ts(2) + " " + secret + "\n"}},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	var mu sync.Mutex
	var logged strings.Builder
	a.Logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(&logged, format+"\n", args...)
	}
	a.startLogReads(context.Background(), []api.NodeLogs{followOf("f1", "sg-g-web-1")})
	s.expect(t, "f1", hello, ts(1)+" web "+secret)
	s.answer("f1")
	waitLogWG(t, a)
	a.startLogReads(context.Background(), []api.NodeLogs{followOf("f2", "sg-g-web-1", "sg-g-web-2")})
	if got := s.refusal(t, "f2"); strings.Contains(got, secret) {
		t.Fatalf("refusal %q", got)
	}
	waitLogWG(t, a)
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(logged.String(), secret) || logged.Len() == 0 {
		t.Fatalf("agent log:\n%s", logged.String())
	}
}

// A container that is listed but not running (exited, crash-looping
// between restarts) is followed once, whether listed at the start or new
// at a relist; later relists do not follow it again while it is not
// running, so its notices do not repeat at every relist.
func TestFollowNotRunningContainerFollowedOnce(t *testing.T) {
	exited := func(name string) runtime.Observed {
		o := orgObserved(name, "o1", "g", "web")
		o.State = "exited"
		return o
	}
	done := make(chan struct{})
	close(done)
	rt := &fakeRuntime{
		running:   []runtime.Observed{exited("sg-g-web-1")},
		logs:      map[string][]string{"sg-g-web-1": {ts(1) + " one\n"}},
		followEnd: map[string]chan struct{}{"sg-g-web-1": done},
	}
	s := newFollowServer(t)
	a := followAgent(t, s, rt)
	a.logRelist = 5 * time.Millisecond
	startFollows(t, a, followOf("f1", "sg-g-web-1"))
	s.expect(t, "f1", hello, ts(1)+" web one", "# sg-g-web-1 stopped")
	rt.mu.Lock()
	rt.running = append(rt.running, exited("sg-g-web-2"))
	rt.logs["sg-g-web-2"] = []string{ts(2) + " two\n"}
	rt.followEnd["sg-g-web-2"] = done
	rt.mu.Unlock()
	holdRunning(a, rt) // the deploy that made it
	s.expect(t, "f1", "# following sg-g-web-2", ts(2)+" web two", "# sg-g-web-2 stopped")
	waitRelists(t, rt, 10) // many relists
	if n := len(s.ch("f1")); n != 0 {
		t.Fatalf("%d more lines, first %q", n, s.next(t, "f1"))
	}
	rt.mu.Lock()
	got := fmt.Sprint(rt.followNames)
	rt.mu.Unlock()
	if got != "[sg-g-web-1 sg-g-web-2]" {
		t.Fatalf("followed %s", got)
	}
	// Running again, it is followed again.
	rt.mu.Lock()
	rt.running[0].State = runtime.StateRunning
	rt.followEnd["sg-g-web-1"] = make(chan struct{})
	rt.mu.Unlock()
	s.expect(t, "f1", "# following sg-g-web-1")
}
