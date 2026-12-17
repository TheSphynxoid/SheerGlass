package ui

import (
	"bufio"
	"context"
	"encoding/json"
	"html"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const (
	xssScript = `<script>alert(1)</script>`
	xssAttr   = `"><img src=x onerror=1>`
)

func TestAppsPage(t *testing.T) {
	f := newSecretsFixture(t)
	overviewNode(t, f)
	b := getPage(t, f, "/apps")
	for _, want := range []string{"galerie", `href="/apps/galerie"`, "galerie.example.net", "box", "Deploying"} {
		if !strings.Contains(b, want) {
			t.Errorf("the Apps page lacks %q", want)
		}
	}
	if !strings.Contains(b, "badge") {
		t.Error("no status badge")
	}
	ds, err := f.svc.Deployments(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil || len(ds) != 1 {
		t.Fatalf("deployments: %v, %v", ds, err)
	}
	if !strings.Contains(b, ds[0].ID) {
		t.Error("the last deployment is not on the row")
	}
	if strings.Contains(b, "style=") {
		t.Error("an inline style (the CSP forbids it)")
	}
}

func TestAppsPageEmpty(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	b := body(t, f.get(t, f.client, "/apps", nil))
	if !strings.Contains(b, "No apps yet") {
		t.Error("no empty state")
	}
}

func TestAppPage(t *testing.T) {
	f := newSecretsFixture(t)
	overviewNode(t, f)
	ctx := context.Background()
	b := allSections(t, f)

	d, err := f.svc.App(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Spec) == 0 {
		t.Fatal("no spec fields")
	}
	for _, sf := range d.Spec { // every field with its path and its explanation
		if !strings.Contains(b, html.EscapeString(sf.Path)) {
			t.Errorf("spec path %q is missing", sf.Path)
		}
		if sf.Explain != "" && !strings.Contains(b, html.EscapeString(sf.Explain)) {
			t.Errorf("the explanation of %q is missing", sf.Path)
		}
	}
	for _, want := range []string{
		galerieName(t, f, "api"), galerieName(t, f, "caddy"), // containers
		d.Deployments[0].ID,         // deployment history
		"STORAGE_ROOT", "Spec file", // env with its source
		"SESSION_SECRET", "DB_PASSWORD", // secrets by name
		`id="deployments"`, `sse-connect="/apps/galerie/events"`, `sse-close="finished"`, // the live timeline
		"/settings/telemetry", // telemetry is off in this fixture
	} {
		if !strings.Contains(b, want) {
			t.Errorf("the app page lacks %q", want)
		}
	}
	bs, err := f.svc.Backups(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	var any bool
	for _, s := range bs {
		if strings.HasPrefix(s.Resource, "galerie/") {
			any = true
			if !strings.Contains(b, s.Resource) {
				t.Errorf("backup %s is missing", s.Resource)
			}
		}
	}
	if !any {
		t.Fatal("the fixture has no galerie backups to show")
	}
	if strings.Contains(b, "style=") {
		t.Error("an inline style (the CSP forbids it)")
	}
	res := f.get(t, f.client, "/apps/nope", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown app: %d", res.StatusCode)
	}
}

// allSections is every section of galerie's pages, one after the other.
func allSections(t *testing.T, f *secretsFixture) string {
	t.Helper()
	var b strings.Builder
	for s := range appSections {
		b.WriteString(getPage(t, f, "/apps/galerie"+s))
	}
	return b.String()
}

func TestAppPageEnvSources(t *testing.T) {
	f := newSecretsFixture(t)
	a := api.OwnerActor(fixtureOrg, api.SourceUI)
	if err := f.svc.SetEnv(context.Background(), a, "galerie", "api.PLANS_FILE", "/x/plans.yaml"); err != nil {
		t.Fatal(err)
	}
	b := getPage(t, f, "/apps/galerie/env")
	for _, want := range []string{"Dashboard override", "/x/plans.yaml", "Resource", "Secret", "Spec file"} {
		if !strings.Contains(b, want) {
			t.Errorf("the env view lacks %q", want)
		}
	}
}

func TestAppPageEscapesUntrustedText(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	a := api.OwnerActor(fixtureOrg, api.SourceUI)

	// An env value of the spec file: redeploy with one.
	raw, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sp := strings.Replace(string(raw), "WARN_DAYS: \"30\"", "WARN_DAYS: '"+xssScript+"'", 1)
	if sp == string(raw) {
		t.Fatal("the spec has no WARN_DAYS to replace")
	}
	images := map[string]string{
		"api": "ghcr.io/x/galerie-api@sha256:aaa", "web": "ghcr.io/x/galerie-web@sha256:bbb", "caddy": "ghcr.io/x/galerie-caddy@sha256:ccc",
	}
	if _, err := f.svc.Deploy(ctx, a, "galerie", api.DeployRequest{Spec: sp, Images: images}); err != nil {
		t.Fatal(err)
	}
	// An override, and a deployment error.
	if err := f.svc.SetEnv(ctx, a, "galerie", "web.NOTE", xssAttr); err != nil {
		t.Fatal(err)
	}
	ds, err := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil {
		t.Fatal(err)
	}
	dep, err := allApps(f.st, fixtureOrg).Deployment(ctx, ds[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	dep.State, dep.Error, dep.FinishedAt = api.DeployFailed, xssScript+" "+xssAttr, time.Now()
	if err := allApps(f.st, "default").PutDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}

	paths := []string{"/apps"}
	for s := range appSections {
		paths = append(paths, "/apps/galerie"+s)
	}
	for _, path := range paths {
		b := getPage(t, f, path)
		for _, raw := range []string{xssScript, xssAttr, "<img src=x"} {
			if strings.Contains(b, raw) {
				t.Errorf("%s: %q is served unescaped", path, raw)
			}
		}
	}
	b := getPage(t, f, "/apps/galerie/env") + getPage(t, f, "/apps/galerie/deployments")
	for _, esc := range []string{html.EscapeString(xssScript), html.EscapeString(xssAttr)} {
		if strings.Count(b, esc) < 2 { // env value + error, override + error
			t.Errorf("env and deployments: the escaped %q is not shown enough", esc)
		}
	}
}

// sseEvent is one event of a stream.
type sseEvent struct{ name, data, id string }

// readEvents reads res's events into the channel, closing it at the end of
// the stream.
func readEvents(res *http.Response) <-chan sseEvent {
	ch := make(chan sseEvent, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(res.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var ev sseEvent
		var data []string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if ev.name != "" || len(data) > 0 {
					ev.data = strings.Join(data, "\n")
					ch <- ev
				}
				ev, data = sseEvent{}, nil
			case strings.HasPrefix(line, "event: "):
				ev.name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "id: "):
				ev.id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "data: "):
				data = append(data, strings.TrimPrefix(line, "data: "))
			case line == "data:":
				data = append(data, "")
			}
		}
	}()
	return ch
}

func nextEvent(t *testing.T, ch <-chan sseEvent) sseEvent {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("the stream ended")
		}
		return ev
	case <-time.After(testwait.Ceiling):
		t.Fatalf("no event within %s", testwait.Ceiling)
	}
	return sseEvent{}
}

func TestDeploymentTimelineSSE(t *testing.T) {
	f := newSecretsFixtureUI(t, func(o *Options) { o.StreamEvery = 20 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/apps/galerie/events", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	ch := readEvents(res)
	ev := nextEvent(t, ch)
	if ev.name != "deployment" || !strings.Contains(ev.data, `data-state="running"`) {
		t.Fatalf("first event = %+v", ev)
	}

	// The deployment ends: the timeline updates, then the stream does.
	ds, err := f.svc.Deployments(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil {
		t.Fatal(err)
	}
	dep, err := allApps(f.st, fixtureOrg).Deployment(context.Background(), ds[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	dep.State, dep.FinishedAt = api.DeployDone, time.Now()
	if err := allApps(f.st, "default").PutDeployment(context.Background(), dep); err != nil {
		t.Fatal(err)
	}
	ev = nextEvent(t, ch)
	if ev.name != "deployment" || !strings.Contains(ev.data, `data-state="done"`) {
		t.Fatalf("second event = %+v", ev)
	}
	if ev = nextEvent(t, ch); ev.name != "finished" {
		t.Fatalf("third event = %+v, want finished", ev)
	}
	select {
	case _, ok := <-ch:
		if ok {
			t.Error("an event after finished")
		}
	case <-time.After(testwait.Ceiling):
		t.Error("the stream did not end")
	}
}

// Time going by changes the timeline's words, but is no event: each would
// replace the table under the person's hands, focus and open menus included.
func TestDeploymentTimelineSSEIgnoresTheClock(t *testing.T) {
	f := newSecretsFixtureUI(t, func(o *Options) { o.StreamEvery = time.Millisecond })
	start := time.Now()
	var looks atomic.Int64
	f.ui.now = func() time.Time { return start.Add(time.Duration(looks.Add(1)) * time.Hour) }
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/apps/galerie/events", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	ch := readEvents(res)
	if ev := nextEvent(t, ch); ev.name != "deployment" || !strings.Contains(ev.data, "1 h ago") {
		t.Fatalf("first event = %+v", ev)
	}
	testwait.For(t, "the stream to look again", func() bool { return looks.Load() > 5 })
	ds, err := allApps(f.st, fixtureOrg).Deployments(context.Background(), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	dep := ds[0]
	dep.State, dep.FinishedAt = api.DeployDone, time.Now()
	if err := allApps(f.st, fixtureOrg).PutDeployment(context.Background(), dep); err != nil {
		t.Fatal(err)
	}
	if ev := nextEvent(t, ch); ev.name != "deployment" || !strings.Contains(ev.data, `data-state="done"`) {
		t.Fatalf("second event = %+v, want the deployment done", ev)
	}
}

// A deployment that is already over: its timeline, then the end.
func TestDeploymentTimelineSSEAlreadyDone(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	ds, _ := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	dep, _ := allApps(f.st, fixtureOrg).Deployment(ctx, ds[0].ID)
	dep.State, dep.FinishedAt = api.DeployDone, time.Now()
	if err := allApps(f.st, "default").PutDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithTimeout(ctx, time.Minute) // a ceiling only
	defer cancel()
	req, _ := http.NewRequestWithContext(c, http.MethodGet, f.hs.URL+"/apps/galerie/events", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	ch := readEvents(res)
	if ev := nextEvent(t, ch); ev.name != "deployment" || !strings.Contains(ev.data, `data-state="done"`) {
		t.Fatalf("first event = %+v", ev)
	}
	if ev := nextEvent(t, ch); ev.name != "finished" {
		t.Fatalf("second event = %+v", ev)
	}
	if _, ok := <-ch; ok {
		t.Error("the stream stayed open")
	}
	// The page does not connect a finished deployment's timeline.
	if strings.Contains(getPage(t, f, "/apps/galerie/deployments"), "sse-connect") {
		t.Error("the page connects the timeline of a finished deployment")
	}
}

func TestDeploymentTimelineSSEUnknownApp(t *testing.T) {
	f := newSecretsFixture(t)
	if res := f.get(t, f.client, "/apps/nope/events", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("status %d", res.StatusCode)
	}
}

// fakeTelemetry serves VictoriaMetrics' range endpoint and VictoriaLogs'
// tail (and query) with logLines, held open until the client goes; it
// returns the telemetry settings that point at it.
func fakeTelemetry(t *testing.T, logLines []string) map[string]any {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/query_range":
			start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
			step, _ := strconv.ParseInt(r.URL.Query().Get("step"), 10, 64)
			var pts []any
			for i := int64(0); i < 5; i++ {
				pts = append(pts, []any{start + (50+i)*step, []string{"4", "9", "2", "7", "5"}[i]})
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
				map[string]any{"metric": map[string]string{"sheerglass_service": "api"}, "values": pts},
			}}})
		case "/select/logsql/query":
			for _, l := range logLines {
				// "<RFC 3339 time>|<message>" gives a line its own time.
				at := "2026-12-03T10:00:00Z"
				if ts, msg, ok := strings.Cut(l, "|"); ok {
					if _, err := time.Parse(time.RFC3339Nano, ts); err == nil {
						at, l = ts, msg
					}
				}
				b, _ := json.Marshal(map[string]string{"_time": at, "sheerglass.service": "api", "_msg": l})
				w.Write(append(b, '\n'))
			}
			w.(http.Flusher).Flush()
		default:
			http.Error(w, "nope", http.StatusTeapot)
		}
	})
	vm, vl := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(vm.Close)
	t.Cleanup(vl.Close)
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }
	return map[string]any{
		"telemetry.enabled": true, "telemetry.node": "box",
		"telemetry.images":  map[string]string{"otel": "otel/x:1", "victoriametrics": "vm/x:1", "victorialogs": "vl/x:1"},
		"telemetry.vm_port": port(vm), "telemetry.vl_port": port(vl),
	}
}

func TestLogStreamSSE(t *testing.T) {
	f := newSecretsFixtureUI(t, func(o *Options) { o.Heartbeat = 20 * time.Millisecond })
	saveSettings(t, f, fakeTelemetry(t, []string{"started", xssScript + " " + xssAttr}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/apps/galerie/logs/stream?service=api&since=1h", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d, Content-Type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	ch := readEvents(res)
	first := nextEvent(t, ch)
	if first.name != "line" || !strings.Contains(first.data, "started") || !strings.Contains(first.data, "sg-log-line") {
		t.Fatalf("first event = %+v", first)
	}
	second := nextEvent(t, ch)
	if second.name != "line" {
		t.Fatalf("second event = %+v", second)
	}
	if strings.Contains(second.data, "<script>") || strings.Contains(second.data, "<img") {
		t.Errorf("a log line is not escaped: %q", second.data)
	}
	if !strings.Contains(second.data, html.EscapeString(xssScript)) || !strings.Contains(second.data, html.EscapeString(xssAttr)) {
		t.Errorf("the escaped line is missing: %q", second.data)
	}
	cancel() // the client goes: the stream (and its upstream) ends
	for range ch {
	}
}

// Each line carries its time as the event id, and a reconnect with
// Last-Event-ID (a network blip: the browser's own retry) resumes after
// that line instead of replaying the window.
func TestLogStreamResumesAfterLastEventID(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, []string{
		"2026-12-03T10:00:01Z|one", "2026-12-03T10:00:02Z|two", "2026-12-03T10:00:03Z|three",
	}))
	read := func(lastID string, n int) []sseEvent {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/apps/galerie/logs/stream?since=1h", nil)
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		res, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		ch := readEvents(res)
		var evs []sseEvent
		for range n {
			evs = append(evs, nextEvent(t, ch))
		}
		return evs
	}
	evs := read("", 3)
	for i, want := range []string{"2026-12-03T10:00:01Z", "2026-12-03T10:00:02Z", "2026-12-03T10:00:03Z"} {
		if evs[i].id != want {
			t.Errorf("event %d id = %q, want %q (%+v)", i, evs[i].id, want, evs[i])
		}
	}
	evs = read("2026-12-03T10:00:02Z", 1)
	if !strings.Contains(evs[0].data, "three") {
		t.Errorf("after Last-Event-ID the first line = %+v, want three", evs[0])
	}
	// A Last-Event-ID that is not a line's time is ignored: the window again.
	if evs = read("banana", 1); !strings.Contains(evs[0].data, "one") {
		t.Errorf("with a bad Last-Event-ID the first line = %+v, want one", evs[0])
	}
}

// With telemetry on the stream is a follow: the store's past lines, then
// the nodes' new ones. It does not end with the store's lines.
func TestLogStreamStaysOpenAfterThePast(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, []string{"one"}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/apps/galerie/logs/stream", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	ch := readEvents(res)
	if ev := nextEvent(t, ch); ev.name != "line" || !strings.Contains(ev.data, "one") {
		t.Fatalf("first = %+v", ev)
	}
	answerFollow(t, f, nextFollow(t, f), "2026-12-07T10:00:05Z api live-line")
	if ev := nextEvent(t, ch); ev.name != "line" || !strings.Contains(ev.data, "live-line") {
		t.Fatalf("after the past lines: %+v, want the live line", ev)
	}
	if !strings.Contains(getPage(t, f, "/apps/galerie/logs"), "sse-close=\"ended\"") {
		t.Error("the log panel does not close on ended")
	}
}

func TestLogStreamRefusals(t *testing.T) {
	f := newSecretsFixture(t)
	for path, want := range map[string]int{
		"/apps/galerie/logs/stream?since=banana":  http.StatusBadRequest,
		"/apps/galerie/logs/stream?service=A%20B": http.StatusBadRequest,
		"/apps/galerie/logs/stream?since=-1h":     http.StatusBadRequest,
		"/apps/galerie/logs/stream?since=0s":      http.StatusBadRequest,
		"/apps/galerie/logs/stream?since=25h":     http.StatusBadRequest,
		"/apps/nope/metrics.json":                 http.StatusNotFound,
		"/apps/nope/logs/stream":                  http.StatusNotFound,
		"/apps/galerie/metrics.json":              http.StatusConflict,
		"/apps/galerie/metrics.json?range=banana": http.StatusBadRequest,
		"/apps/galerie/metrics.json?range=1s":     http.StatusBadRequest,
	} {
		if res := f.get(t, f.client, path, nil); res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
	}
}

func TestAppPageTelemetryOff(t *testing.T) {
	f := newSecretsFixture(t)
	b := getPage(t, f, "/apps/galerie/logs")
	if !strings.Contains(b, `href="/settings/telemetry"`) {
		t.Error("the metrics panel does not link to the telemetry settings")
	}
	// The metrics need telemetry; the logs follow without it.
	if strings.Contains(b, "data-metrics") {
		t.Error("telemetry is off but the page has a chart")
	}
	for _, want := range []string{`sse-connect="/apps/galerie/logs/stream?since=1h"`, `aria-label="Live log tail"`, "data-log-wait"} {
		if !strings.Contains(b, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(b, "following needs telemetry") || strings.Contains(b, "Past logs") {
		t.Error("the page still says following needs telemetry")
	}
	// The database's lines can be read on their own; a volume has none.
	if !strings.Contains(b, `href="/apps/galerie/logs?service=db"`) || strings.Contains(b, "service=media") {
		t.Error("the log filters do not list db alone, without media")
	}
	if b = getPage(t, f, "/apps/galerie/logs?service=db"); !strings.Contains(b, `sse-connect="/apps/galerie/logs/stream?service=db&amp;since=1h"`) {
		t.Error("the db filter does not reach the stream")
	}
}

func TestAppPageTelemetryOn(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, nil))
	b := getPage(t, f, "/apps/galerie/logs")
	for _, want := range []string{
		`data-metrics="/apps/galerie/metrics.json?range=1h"`,
		`sse-connect="/apps/galerie/logs/stream?`, "vendor/uPlot.iife.min", "vendor/uPlot.min",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("the app page lacks %q", want)
		}
	}
	if strings.Contains(b, "/settings/telemetry") {
		t.Error("the telemetry notice shows with telemetry on")
	}
	if strings.Contains(b, "style=") {
		t.Error("an inline style")
	}
}

func TestMetricsJSON(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, nil))
	res := f.get(t, f.client, "/apps/galerie/metrics.json?range=1h", nil)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("status %d, Content-Type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	raw := body(t, res)
	var doc struct {
		Data   []json.RawMessage `json:"data"`
		Labels []string          `json:"labels"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if len(doc.Labels) == 0 || len(doc.Data) != len(doc.Labels)+1 {
		t.Fatalf("%d labels, %d columns", len(doc.Labels), len(doc.Data))
	}
	if !strings.Contains(raw, "null") {
		t.Error("gaps are not null")
	}
	if strings.Contains(raw, "NaN") {
		t.Error("NaN in the JSON")
	}
	var times []int64
	if err := json.Unmarshal(doc.Data[0], &times); err != nil || len(times) < 10 {
		t.Fatalf("times: %v, %d", err, len(times))
	}
	for i, c := range doc.Data[1:] {
		var col []*float64
		if err := json.Unmarshal(c, &col); err != nil || len(col) != len(times) {
			t.Errorf("column %d (%s): %v, %d points for %d times", i, doc.Labels[i], err, len(col), len(times))
		}
	}
}

func TestUPlotDataShape(t *testing.T) {
	s := api.Series{App: "galerie", Step: 60, Times: []int64{1000, 1060, 1120},
		CPU:    map[string]telemetry.Values{"web": {1, math.NaN(), 3}, "api": {4, 5, 6}},
		Memory: map[string]telemetry.Values{"api": {10, 20}}} // short: padded with gaps
	b, err := json.Marshal(uplotData(s))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"data":[[1000,1060,1120],[4,5,6],[1,null,3],[10,20,null]],"labels":["api CPU %","web CPU %","api memory"],"kinds":["cpu","cpu","memory"]}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

// TestAppPageShowsOlderBuild: once the node says it can roll, a container
// it reports at a build below the server's is named as built by an older
// SheerGlass on the app's page.
func TestAppPageShowsOlderBuild(t *testing.T) {
	was := resolve.BuildVersion
	resolve.BuildVersion = 2 // before the fixture, so it is restored after the server stops
	t.Cleanup(func() { resolve.BuildVersion = was })
	f := newSecretsFixture(t)
	c, id := overviewNode(t, f)
	ctx := context.Background()
	const msg = "built by an older SheerGlass; applies at the next deploy"
	if b := getPage(t, f, "/apps/galerie"); strings.Contains(b, msg) {
		t.Fatal("a legacy node's containers are named as older")
	}
	ans, err := c.Poll(ctx, id, 0, "") // says rolling=1
	if err != nil || ans.Assignment == nil {
		t.Fatalf("poll: %+v, %v", ans, err)
	}
	rep := api.Report{Generation: ans.Assignment.Generation, Containers: []api.ContainerState{
		{Name: galerieName(t, f, "api"), State: "running", Health: "healthy", BuildVersion: 1},
		{Name: galerieName(t, f, "web"), State: "running", BuildVersion: 2},
	}}
	if err := c.Report(ctx, id, rep); err != nil {
		t.Fatal(err)
	}
	if b := getPage(t, f, "/apps/galerie"); !strings.Contains(b, msg) {
		t.Error("the app page does not say its containers were built by an older SheerGlass")
	}
	rep.Containers[0].BuildVersion = 2
	if err := c.Report(ctx, id, rep); err != nil {
		t.Fatal(err)
	}
	if b := getPage(t, f, "/apps/galerie"); strings.Contains(b, msg) {
		t.Error("named as older after every container reports the current build")
	}
}
