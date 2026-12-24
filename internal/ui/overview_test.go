package ui

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// overviewNode registers what the Overview reads from the fixture's node
// "box": its disk (as joined), a report with containers and volume use.
// It returns the node's client and ID.
func overviewNode(t *testing.T, f *secretsFixture) (*api.Client, string) {
	t.Helper()
	ctx := context.Background()
	nodes, err := f.svc.Nodes(ctx, fixtureOrg)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes: %v, %v", nodes, err)
	}
	n := nodes[0]
	if err := f.st.UpsertNode(ctx, store.Node{ID: n.ID, Name: n.Name, Arch: n.Arch, Location: n.Location,
		Availability: n.Availability, CPUs: n.CPUs, MemoryMB: n.MemoryMB, LastSeen: time.Now(),
		Disks: []store.Disk{{Mount: "/srv", SizeBytes: 500e9, FreeBytes: 300e9}}}); err != nil {
		t.Fatal(err)
	}
	c := api.NewClient(f.hs.URL, f.secretValues["node token"])
	a, err := c.Assignment(ctx, n.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var vols []api.VolumeUsage
	for _, v := range a.Volumes {
		vols = append(vols, api.VolumeUsage{Name: v.Name, UsedBytes: 5e9})
		break
	}
	if len(vols) == 0 {
		t.Fatal("galerie has no volume")
	}
	if err := c.Report(ctx, n.ID, api.Report{Generation: a.Generation, Volumes: vols, Containers: []api.ContainerState{
		// Every container of the assignment: one the node lacks would end
		// the deployment failed.
		{Name: galerieName(t, f, "db"), State: "running"},
		{Name: galerieName(t, f, "api"), State: "running", Health: "healthy"},
		{Name: galerieName(t, f, "web"), State: "running"},
		{Name: galerieName(t, f, "caddy"), State: "restarting"},
	}}); err != nil {
		t.Fatal(err)
	}
	return c, n.ID
}

func getPage(t *testing.T, f *secretsFixture, path string) string {
	t.Helper()
	res := f.get(t, f.client, path, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", path, res.StatusCode)
	}
	return body(t, res)
}

func TestOverviewRenders(t *testing.T) {
	f := newSecretsFixture(t)
	overviewNode(t, f)
	doms, err := f.svc.AppDomains(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil || len(doms["galerie"]) == 0 {
		t.Fatalf("galerie domains: %v, %v", doms, err)
	}
	b := getPage(t, f, "/")
	for _, s := range []string{
		`aria-current="page"`, "box", "amd64", "datacenter",
		"Data volume", "5.0 GB", "500.0 GB",
		"Containers", "running", "0 failed", "1 restarting",
		`id="checklist-slot"`,
		"galerie", doms["galerie"][0], `href="/apps/galerie"`,
		`hx-ext="sse"`, `sse-connect="/events/overview"`, `sse-swap="overview"`,
	} {
		if !strings.Contains(b, s) {
			t.Errorf("overview lacks %q", s)
		}
	}
	if n := strings.Count(b, `data-night="`); n != 7 {
		t.Errorf("night cells = %d, want 7", n)
	}
	if strings.Contains(b, "The Overview arrives") {
		t.Error("the placeholder home is still there")
	}
}

func TestOverviewWarnings(t *testing.T) {
	f := newSecretsFixture(t)
	node, id := overviewNode(t, f)
	// While the checklist lists the off-box backup as to do, it says it
	// once, there; dismissed, the warning is the banner.
	b := getPage(t, f, "/")
	if bannerOf(b, "banner-warn", backup.NoSelfBackup) != "" {
		t.Error("the self-backup warning shows beside its open checklist item")
	}
	if res := f.post(t, "/checklist/offbox-backup/dismiss", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("dismiss: %d", res.StatusCode)
	}
	b = getPage(t, f, "/")
	warn := bannerOf(b, "banner-warn", backup.NoSelfBackup)
	if warn == "" {
		t.Fatalf("no warn banner with %q", backup.NoSelfBackup)
	}
	if !strings.Contains(warn, "badge-warn") || !strings.Contains(warn, "<svg") {
		t.Errorf("the warn banner has no warning badge with its icon: %s", warn)
	}
	if strings.Contains(b, "banner-err") {
		t.Error("an error line before any job failed")
	}
	// A failed backup job is an error line.
	if err := node.BackupResult(context.Background(), id, api.BackupResult{App: "galerie", Resource: "db",
		Target: "local", Kind: backup.KindBackup, OK: false, Error: "restic: out of space", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	b = getPage(t, f, "/")
	if e := bannerOf(b, "banner-err", "galerie/db"); e == "" || !strings.Contains(e, "out of space") || !strings.Contains(e, "badge-err") {
		t.Errorf("no error line for the failed job: %q", e)
	}
}

func TestOverviewTelemetryOffHidesCPU(t *testing.T) {
	f := newSecretsFixture(t)
	overviewNode(t, f)
	b := getPage(t, f, "/")
	if strings.Contains(b, ">CPU<") || strings.Contains(b, `class="spark`) {
		t.Error("the CPU column shows with telemetry off")
	}
	if !strings.Contains(b, "galerie") {
		t.Error("the app table is gone with telemetry off")
	}
}

// fakeMetrics serves VictoriaMetrics' range endpoint and counts its
// queries; it returns the telemetry settings that point at it.
func fakeMetrics(t *testing.T) (map[string]any, *int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			http.Error(w, "nope", http.StatusTeapot)
			return
		}
		mu.Lock()
		n++
		mu.Unlock()
		start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		step, _ := strconv.ParseInt(r.URL.Query().Get("step"), 10, 64)
		var pts []any
		for i := int64(0); i < 5; i++ { // on the step grid, as the store answers
			pts = append(pts, []any{start + (50+i)*step, []string{"4", "9", "2", "7", "5"}[i]})
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
			map[string]any{"metric": map[string]string{"sheerglass_service": "api"}, "values": pts},
		}}})
	})
	vm, vl := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(vm.Close)
	t.Cleanup(vl.Close)
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }
	return map[string]any{
		"telemetry.enabled": true, "telemetry.node": "box",
		"telemetry.images":  map[string]string{"otel": "otel/x:1", "victoriametrics": "vm/x:1", "victorialogs": "vl/x:1"},
		"telemetry.vm_port": port(vm), "telemetry.vl_port": port(vl),
	}, &n
}

// With telemetry on the table has CPU and memory, the CPU as an SVG, and
// the number of series queries does not grow with the number of open tabs.
func TestOverviewSparklinesAreSharedAcrossClients(t *testing.T) {
	f := newSecretsFixtureUI(t, func(o *Options) { o.StreamEvery = 20 * time.Millisecond })
	overviewNode(t, f)
	vals, queries := fakeMetrics(t)
	saveSettings(t, f, vals)

	b := getPage(t, f, "/")
	for _, s := range []string{">CPU<", ">Memory<", `<svg class="spark`, "<polyline"} {
		if !strings.Contains(b, s) {
			t.Errorf("overview lacks %q", s)
		}
	}
	if strings.Contains(b, "style=") {
		t.Error("an inline style (the CSP forbids it)")
	}
	after := *queries
	if after == 0 {
		t.Fatal("no series query reached the store")
	}
	// Three tabs, several ticks each.
	for i := 0; i < 3; i++ {
		// The answer gets testwait's ceiling; only the reading is cut
		// short, 400 ms after it.
		ctx, cancel := context.WithTimeout(context.Background(), testwait.Ceiling)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/events/overview", nil)
		res, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		stop := time.AfterFunc(400*time.Millisecond, cancel)
		io.Copy(io.Discard, res.Body)
		stop.Stop()
		res.Body.Close()
	}
	if *queries != after {
		t.Errorf("series queries grew from %d to %d across three streams within the interval", after, *queries)
	}
}

func saveSettings(t *testing.T, f *secretsFixture, vals map[string]any) {
	t.Helper()
	raw := map[string]json.RawMessage{}
	for k, v := range vals {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		raw[k] = b
	}
	if _, err := f.svc.SaveSettings(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI),
		api.SettingsRequest{Values: raw}, false); err != nil {
		t.Fatalf("save settings: %v", err)
	}
}

// readEvents reads the stream until it has the first event and, when
// wantComment, a heartbeat comment too.
func TestOverviewSSESendsFragment(t *testing.T) {
	f := newSecretsFixtureUI(t, func(o *Options) { o.Heartbeat = 30 * time.Millisecond })
	overviewNode(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/events/overview", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var first strings.Builder
	var sawEvent, sawBeat bool
	for sc.Scan() && !(sawEvent && sawBeat) {
		line := sc.Text()
		switch {
		case !sawEvent && line == "" && first.Len() > 0:
			sawEvent = true
		case !sawEvent:
			first.WriteString(line + "\n")
		case strings.HasPrefix(line, ":"):
			sawBeat = true
		}
	}
	got := first.String()
	if !strings.HasPrefix(got, "event: overview\n") || !strings.Contains(got, "data: ") {
		t.Fatalf("first event = %.200q", got)
	}
	if strings.Contains(got, "<html") || strings.Contains(got, "<body") {
		t.Error("the event carries a whole document, not the fragment")
	}
	for _, l := range strings.Split(strings.TrimSpace(got), "\n")[1:] {
		if !strings.HasPrefix(l, "data:") {
			t.Fatalf("a line of the event is not a data line: %.80q", l)
		}
	}
	if !strings.Contains(got, "galerie") {
		t.Error("the fragment lacks the app table")
	}
	if !sawBeat {
		t.Error("no heartbeat comment")
	}
}

func TestSSEHelpers(t *testing.T) {
	rec := httptest.NewRecorder()
	s, ok := newSSE(rec, httptest.NewRequest(http.MethodGet, "/events/x", nil))
	if !ok {
		t.Fatal("no stream")
	}
	if err := s.event("overview", "one\ntwo\r\nthree\rfour\n"); err != nil {
		t.Fatal(err)
	}
	if err := s.comment("hb"); err != nil {
		t.Fatal(err)
	}
	want := "event: overview\ndata: one\ndata: two\ndata: three\ndata: four\ndata: \n\n: hb\n\n"
	if got := rec.Body.String(); got != want {
		t.Errorf("stream = %q, want %q", got, want)
	}
	if !rec.Flushed {
		t.Error("not flushed")
	}
	if h := rec.Header(); h.Get("Content-Type") != "text/event-stream" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", h)
	}
}

// bannerOf returns the banner element of class cls whose text contains
// want, or "". Banners are div.banner > badge + div.banner-text.
func bannerOf(page, cls, want string) string {
	for rest := page; ; {
		i := strings.Index(rest, `<div class="banner `+cls+`"`)
		if i < 0 {
			return ""
		}
		rest = rest[i:]
		j := strings.Index(rest, `banner-text">`)
		if j < 0 {
			return ""
		}
		end := strings.Index(rest[j:], "</div>")
		if end < 0 {
			return ""
		}
		el := rest[:j+end+len("</div>")]
		if strings.Contains(el, want) {
			return el
		}
		rest = rest[len(`<div class="banner `):]
	}
}

// readStream reads an event stream until it ends or d passes; it reports
// whether the server ended it.
func readStream(t *testing.T, f *uiFixture, d time.Duration) (ended bool) {
	t.Helper()
	ended, err := streamEnded(f, d, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ended
}

// streamEnded is readStream without the test: safe to call from a
// goroutine, it returns the error. opened, if not nil, is closed once the
// stream answered. The answer gets testwait's ceiling; d bounds only the
// reading, from the answer on.
func streamEnded(f *uiFixture, d time.Duration, opened chan<- struct{}) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Ceiling)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/events/overview", nil)
	res, err := f.client.Do(req)
	if opened != nil {
		close(opened)
	}
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	defer time.AfterFunc(d, cancel).Stop()
	_, err = io.Copy(io.Discard, res.Body)
	return err == nil, nil
}

// A stream does not keep an idle session alive (its checks do not touch
// last_seen), and it ends once the session does.
func TestOverviewStreamDoesNotTouchSession(t *testing.T) {
	f := newUIFixtureUI(t, nil, func(o *Options) { o.StreamEvery = 20 * time.Millisecond })
	f.signIn(t)
	lastSeen := func() int64 {
		var v int64
		if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT last_seen FROM sessions`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := lastSeen()
	f.now = f.now.Add(10 * time.Minute) // well past touchEvery, inside the idle timeout
	if readStream(t, f, 300*time.Millisecond) {
		t.Fatal("the stream ended on its own")
	}
	if got := lastSeen(); got != before {
		t.Errorf("a stream advanced last_seen from %d to %d", before, got)
	}
	// A page load still touches.
	f.get(t, f.client, "/", nil)
	if got := lastSeen(); got == before {
		t.Error("a page load did not touch the session")
	}
	// Reconnects of an idle-expired session are refused (htmx-ext-sse
	// reconnects through the same guard).
	f.now = f.now.Add(session.IdleTimeout + time.Minute)
	if res := f.get(t, f.client, "/events/overview", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("stream with an expired session: %d", res.StatusCode)
	}
}

func TestOverviewStreamEndsAfterSignOut(t *testing.T) {
	f := newUIFixtureUI(t, nil, func(o *Options) { o.StreamEvery = 20 * time.Millisecond })
	f.signIn(t)
	type result struct {
		ended bool
		err   error
	}
	done := make(chan result, 1)
	opened := make(chan struct{})
	go func() {
		ended, err := streamEnded(f, testwait.Ceiling, opened)
		done <- result{ended, err}
	}()
	<-opened // the stream is open before the session ends
	if res := f.post(t, "/sign-out", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out: %d", res.StatusCode)
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if !r.ended {
			t.Errorf("the stream was still open %s after sign-out", testwait.Ceiling)
		}
	case <-time.After(3 * testwait.Ceiling):
		t.Fatal("no result")
	}
}

// A slow store delays only the caller that fetches; another caller of the
// cache is not held up behind it, and one app's series are fetched once.
func TestSparkCacheDoesNotHoldItsLockAcrossAFetch(t *testing.T) {
	var c sparkCache
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	var mu sync.Mutex
	calls := map[string]int{}
	fetch := func(ctx context.Context, _ api.Actor, app string, rng time.Duration) (api.Series, error) {
		mu.Lock()
		calls[app]++
		mu.Unlock()
		started <- struct{}{}
		<-release
		return api.Series{App: app}, nil
	}
	slow := make(chan map[string]api.Series, 1)
	go func() { slow <- c.get(fetch, api.Actor{Org: "org"}, []string{"a", "b"}) }()
	<-started
	<-started // both apps are fetching, in parallel

	quick := make(chan map[string]api.Series, 1)
	go func() { quick <- c.get(fetch, api.Actor{Org: "org"}, []string{"a", "b", "c"}) }()
	// The other caller fetches only the app nobody has, and is not stuck
	// behind a and b.
	<-started
	if got := func() int { mu.Lock(); defer mu.Unlock(); return calls["c"] }(); got != 1 {
		t.Fatalf("c fetched %d times", got)
	}
	close(release)
	if r := <-quick; len(r) < 1 {
		t.Errorf("quick caller got %v", r)
	}
	if r := <-slow; len(r) != 2 {
		t.Errorf("slow caller got %v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls["a"] != 1 || calls["b"] != 1 {
		t.Errorf("fetches = %v, want a and b once", calls)
	}
}

func TestNightCellToday(t *testing.T) {
	today := func(ok, attempted, total int) string {
		return nightCell(api.BackupNight{Date: "2026-12-03", OK: ok, Attempted: attempted, Total: total}, true).State
	}
	if got := today(0, 0, 2); got != "pending" {
		t.Errorf("today without a run = %s", got)
	}
	if got := today(0, 1, 2); got != "failed" {
		t.Errorf("today with only a failed run = %s", got)
	}
	if got := today(1, 2, 2); got != "partial" {
		t.Errorf("today partial = %s", got)
	}
	if got := nightCell(api.BackupNight{Date: "2026-12-02", Total: 2}, false).State; got != "failed" {
		t.Errorf("an earlier night without runs = %s", got)
	}
}

// An app on an offline node reads Unknown, not Running.
func TestAppStatusUnknownOnOfflineNode(t *testing.T) {
	app := api.AppStatus{Name: "galerie", LatestDeployment: &api.Deployment{State: api.DeployDone}}
	if _, word := appStatus(app, api.AppContainers{ContainerCounts: api.ContainerCounts{Running: 3}, Unknown: true}); word != "Unknown" {
		t.Errorf("offline node: %q", word)
	}
	if _, word := appStatus(app, api.AppContainers{ContainerCounts: api.ContainerCounts{Running: 3}}); word != "Running" {
		t.Errorf("online node: %q", word)
	}
}

// Cancelling Options.Shutdown ends the event streams.
func TestOverviewStreamsEndAtShutdown(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	f := newUIFixtureUI(t, nil, func(o *Options) { o.StreamEvery = 20 * time.Millisecond; o.Shutdown = ctx })
	f.signIn(t)
	type result struct {
		ended bool
		err   error
	}
	done := make(chan result, 1)
	opened := make(chan struct{})
	go func() {
		ended, err := streamEnded(f, testwait.Ceiling, opened)
		done <- result{ended, err}
	}()
	<-opened // the stream is open before the shutdown
	stop()
	select {
	case r := <-done:
		if r.err != nil || !r.ended {
			t.Errorf("stream after shutdown: ended %v, err %v", r.ended, r.err)
		}
	case <-time.After(3 * testwait.Ceiling):
		t.Fatal("no result")
	}
}

// The Overview badge is the wording of api.DeriveAppStatus: for the same
// inputs each status has one badge kind, and the zero state (nothing
// reported yet) reads Waiting.
func TestAppStatusBadgeMatchesDerivedStatus(t *testing.T) {
	done := &api.Deployment{State: api.DeployDone}
	run := func(c api.ContainerCounts, unknown bool) api.AppContainers {
		return api.AppContainers{ContainerCounts: c, Unknown: unknown}
	}
	for _, c := range []struct {
		d      *api.Deployment
		st     api.AppContainers
		status string
		kind   components.BadgeKind
		word   string
	}{
		{nil, api.AppContainers{}, api.StatusNone, components.BadgeNeutral, "Not deployed"},
		{&api.Deployment{State: api.DeployRunning}, api.AppContainers{}, api.StatusDeploying, components.BadgeAccent, "Deploying"},
		{&api.Deployment{State: api.DeployFailed}, api.AppContainers{}, api.StatusFailed, components.BadgeErr, "Failed"},
		{done, run(api.ContainerCounts{Running: 3}, true), api.StatusUnknown, components.BadgeNeutral, "Unknown"},
		{done, api.AppContainers{}, api.StatusUnknown, components.BadgeNeutral, "Waiting"},
		{done, run(api.ContainerCounts{Running: 2, Failed: 1}, false), api.StatusDegraded, components.BadgeErr, "Unhealthy"},
		{done, run(api.ContainerCounts{Running: 2, Restarting: 1}, false), api.StatusDegraded, components.BadgeWarn, "Restarting"},
		{done, run(api.ContainerCounts{Running: 3}, false), api.StatusRunning, components.BadgeOK, "Running"},
	} {
		if got := api.DeriveAppStatus(c.d, c.st); got != c.status {
			t.Errorf("%s: status = %q, want %q", c.word, got, c.status)
		}
		kind, word := appStatus(api.AppStatus{LatestDeployment: c.d}, c.st)
		if kind != c.kind || word != c.word {
			t.Errorf("%s: badge = %v %q, want %v %q", c.status, kind, word, c.kind, c.word)
		}
	}
}

// galerieName is the name galerie's object rest gets in the fixture's
// organisation (its prefix's form).
func galerieName(t *testing.T, f *secretsFixture, rest string) string {
	t.Helper()
	o, err := f.st.Org(context.Background(), fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	return names.Object(o.Prefix, "galerie", rest)
}
