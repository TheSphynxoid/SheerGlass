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

// A logs stream the store ends is told the same way as the app page's.
func TestLogsStreamEnds(t *testing.T) {
	f := newSecretsFixture(t)
	saveSettings(t, f, fakeTelemetry(t, []string{"one"}, true))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.hs.URL+"/logs/stream?app=galerie", nil)
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	ch := readEvents(res)
	var names []string
	for ev := range ch {
		names = append(names, ev.name)
	}
	if got := strings.Join(names, ","); got != "line,line,ended" {
		t.Errorf("events %q, want line,line,ended", got)
	}
}

func TestLogsTelemetryOff(t *testing.T) {
	f := newSecretsFixture(t)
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

	b := getPage(t, f, "/logs")
	if !strings.Contains(b, `href="/settings/telemetry"`) || !strings.Contains(b, "telemetry, which is off") {
		t.Error("the page does not say telemetry is off and link to its settings")
	}
	for _, s := range []string{"data-metrics", "logs/stream", "sg-log"} {
		if strings.Contains(b, s) {
			t.Errorf("telemetry is off but the page has %q", s)
		}
	}
	for _, path := range []string{"/logs/stream?app=galerie", "/logs/metrics.json?app=galerie"} {
		if res := f.get(t, f.client, path, nil); res.StatusCode != http.StatusConflict {
			t.Errorf("%s: %d, want 409", path, res.StatusCode)
		}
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
