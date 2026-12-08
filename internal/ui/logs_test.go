package ui

import (
	"context"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLogsPageFilters(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, nil))

	// The app filter defaults to the first app; every service is a filter.
	b := getPage(t, f, "/logs")
	for _, want := range []string{
		`sse-connect="/logs/stream?app=galerie&amp;since=1h"`,
		`data-metrics="/logs/metrics.json?app=galerie&amp;range=1h"`,
		`aria-label="Log app"`, `aria-label="Log service"`, `aria-label="Log window"`,
		`href="/logs?app=galerie&amp;service=api"`, `href="/logs?app=galerie&amp;service=web"`,
		`href="/logs?app=galerie&amp;since=6h"`, "vendor/uPlot.iife.min",
		`aria-busy="true"`, `data-log-wait>Waiting for log lines…</div>`,
		`href="/logs?app=galerie&amp;service=db"`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("the logs page lacks %q", want)
		}
	}
	if strings.Contains(b, "/settings/telemetry") || strings.Contains(b, "style=") {
		t.Error("a telemetry notice with telemetry on, or an inline style")
	}

	// A service and a window narrow the stream; an unknown service is dropped.
	b = getPage(t, f, "/logs?app=galerie&service=api&since=6h")
	if !strings.Contains(b, `sse-connect="/logs/stream?app=galerie&amp;service=api&amp;since=6h"`) {
		t.Errorf("the stream is not narrowed: %s", b)
	}
	if b = getPage(t, f, "/logs?since=6h"); !strings.Contains(b, `range=6h`) || !strings.Contains(b, "Metrics, last 6h") {
		t.Error("the chart does not follow the window")
	}
	if b = getPage(t, f, "/logs?service=bogus"); strings.Contains(b, "service=bogus") {
		t.Error("an unknown service reaches the stream")
	}

	for path, want := range map[string]int{
		"/logs?app=nope":              http.StatusNotFound,
		"/logs?since=banana":          http.StatusBadRequest,
		"/logs?since=25h":             http.StatusBadRequest,
		"/logs?since=0s":              http.StatusBadRequest,
		"/logs?since=-1h":             http.StatusBadRequest,
		"/logs/stream":                http.StatusBadRequest, // no app
		"/logs/stream?app=nope":       http.StatusNotFound,
		"/logs/stream?app=A%20B":      http.StatusNotFound,
		"/logs/metrics.json":          http.StatusBadRequest,
		"/logs/metrics.json?app=nope": http.StatusNotFound,
	} {
		if res := f.get(t, f.client, path, nil); res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
	}
}

func TestLogTailEscapesHTML(t *testing.T) {
	f := newSecretsFixtureUI(t, func(o *Options) { o.Heartbeat = 20 * time.Millisecond })
	saveSettings(t, f, fakeTelemetry(t, []string{"started", xssScript + " " + xssAttr, "<img src=x onerror=alert(1)>"}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/logs/stream?app=galerie&service=api&since=1h", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d, Content-Type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	ch := readEvents(res)
	if ev := nextEvent(t, ch); ev.name != "line" || !strings.Contains(ev.data, "started") {
		t.Fatalf("first event = %+v", ev)
	}
	second := nextEvent(t, ch)
	if strings.Contains(second.data, "<script>") || strings.Contains(second.data, "<img") ||
		!strings.Contains(second.data, html.EscapeString(xssScript)) {
		t.Errorf("a log line is not escaped: %q", second.data)
	}
	third := nextEvent(t, ch)
	if strings.Contains(third.data, "<img") || !strings.Contains(third.data, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("the img line is not escaped: %q", third.data)
	}
	cancel()
	for range ch {
	}
}

// A logs stream with telemetry on is a follow, as the app page's: it
// does not end with the store's lines.
func TestLogsStreamStaysOpenAfterThePast(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, []string{"one"}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/logs/stream?app=galerie", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	ch := readEvents(res)
	if ev := nextEvent(t, ch); ev.name != "line" || !strings.Contains(ev.data, "one") {
		t.Fatalf("first = %+v", ev)
	}
	select {
	case ev, ok := <-ch:
		t.Fatalf("after the past lines: %+v (open %v)", ev, ok)
	case <-time.After(300 * time.Millisecond):
	}
}

// answerNodeLogs plays the agent of node "box": it takes the next log read
// handed to the node and answers it with text.
func answerNodeLogs(t *testing.T, f *secretsFixture, text string) {
	t.Helper()
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 0)
			if err == nil && len(nr.Logs) > 0 {
				f.node.AnswerLogs(context.Background(), f.nodeID, nr.Logs[0].ID, strings.NewReader(text))
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
}

// telemetryOffFixture is a fixture with telemetry off, and counters on
// stores that must not be reached.
func telemetryOffFixture(t *testing.T) (*secretsFixture, *atomic.Int64) {
	t.Helper()
	f := newSecretsFixtureUI(t, func(o *Options) { o.Heartbeat = 20 * time.Millisecond })
	var hits atomic.Int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	vm, vl := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(vm.Close)
	t.Cleanup(vl.Close)
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }
	vals := fakeTelemetry(t, nil)
	vals["telemetry.enabled"] = false
	vals["telemetry.vm_port"], vals["telemetry.vl_port"] = port(vm), port(vl)
	saveSettings(t, f, vals)
	return f, &hits
}

// streamEvents opens path as the signed-in client and reads its events to
// the end of the response.
func streamEvents(t *testing.T, f *secretsFixture, path string) []sseEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+path, nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d", path, res.StatusCode)
	}
	var evs []sseEvent
	for ev := range readEvents(res) {
		if ev.name != "" {
			evs = append(evs, ev)
		}
	}
	if ctx.Err() != nil {
		t.Fatal("the stream did not end")
	}
	return evs
}

// Without telemetry the stream is the nodes' past lines, then one end
// event, then the response ends.
func TestLogStreamWithoutTelemetryEnds(t *testing.T) {
	f, hits := telemetryOffFixture(t)
	for _, path := range []string{"/apps/galerie/logs/stream?since=1h", "/logs/stream?app=galerie&since=1h"} {
		answerNodeLogs(t, f, "2026-12-07T10:00:00Z api one\n2026-12-07T10:00:01Z api two\n")
		evs := streamEvents(t, f, path)
		var names []string
		for _, ev := range evs {
			names = append(names, ev.name)
		}
		if got := strings.Join(names, ","); got != "line,line,end" {
			t.Fatalf("%s: events %q, want line,line,end", path, got)
		}
		if !strings.Contains(evs[0].data, "api one") || !strings.Contains(evs[1].data, "api two") {
			t.Errorf("%s: lines %q, %q", path, evs[0].data, evs[1].data)
		}
		if evs[2].data != "live tail needs telemetry" {
			t.Errorf("%s: end data %q", path, evs[2].data)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached the telemetry stores with telemetry off", n)
	}
}

// A marker line is data like any other: escaped.
func TestLogStreamMarkerLineEscaped(t *testing.T) {
	f, _ := telemetryOffFixture(t)
	answerNodeLogs(t, f, "# <img src=x onerror=alert(1)>\n2026-12-07T10:00:00Z api ok\n")
	evs := streamEvents(t, f, "/logs/stream?app=galerie")
	var marker string
	for _, ev := range evs {
		if ev.name == "line" && strings.Contains(ev.data, "# ") {
			marker = ev.data
		}
	}
	if marker == "" {
		t.Fatalf("no marker line in %+v", evs)
	}
	if strings.Contains(marker, "<img") || !strings.Contains(marker, "# &lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("the marker line is not escaped: %q", marker)
	}
}

// Without telemetry the page still has the app picker, the services, the
// windows and a log panel for the past lines; only the charts are gone.
func TestLogsPageWithoutTelemetryHasAppPicker(t *testing.T) {
	f, hits := telemetryOffFixture(t)
	b := getPage(t, f, "/logs?since=6h")
	for _, want := range []string{
		`aria-label="Log app"`, `aria-label="Log service"`, `aria-label="Log window"`,
		`href="/logs?app=galerie&amp;service=api&amp;since=6h"`,
		`sse-connect="/logs/stream?app=galerie&amp;since=6h"`,
		`href="/settings/telemetry"`, "telemetry, which is off", "following needs telemetry",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("the logs page lacks %q", want)
		}
	}
	if strings.Contains(b, "data-metrics") {
		t.Error("telemetry is off but the page has a chart")
	}
	if res := f.get(t, f.client, "/logs?app=nope", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown app: %d", res.StatusCode)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached the telemetry stores with telemetry off", n)
	}
}

func TestLogsTelemetryOff(t *testing.T) {
	f, hits := telemetryOffFixture(t)
	if res := f.get(t, f.client, "/logs/metrics.json?app=galerie", nil); res.StatusCode != http.StatusConflict {
		t.Errorf("metrics.json: %d, want 409", res.StatusCode)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached the telemetry stores with telemetry off", n)
	}
}

// Both metrics.json routes answer one shape, from one function.
func TestLogsMetricsJSON(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, nil))
	res := f.get(t, f.client, "/logs/metrics.json?app=galerie&range=1h", nil)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("status %d, Content-Type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	raw := body(t, res)
	for _, want := range []string{`"data":[[`, `"labels":["api CPU %"`, `"kinds":["cpu"`, "null"} {
		if !strings.Contains(raw, want) {
			t.Errorf("metrics.json lacks %q: %s", want, raw)
		}
	}
	if res := f.get(t, f.client, "/logs/metrics.json?app=galerie&range=banana", nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad range: %d", res.StatusCode)
	}
}
