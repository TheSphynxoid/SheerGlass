package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// telemetryConf is telemetry on the fixture's node "box".
var telemetryConf = config.TelemetryConf{
	Node: "box",
	Images: map[string]string{"otel": "otel/opentelemetry-collector-contrib:0.1",
		"victoriametrics": "victoriametrics/victoria-metrics:v1", "victorialogs": "victoriametrics/victoria-logs:v1"},
	MetricsRetention: "30d", LogsRetention: "14d", VMPort: 18428, VLPort: 19428,
}

// withTelemetry seeds settings that turn telemetry on as conf places it.
func withTelemetry(conf config.TelemetryConf) func(*fixtureConf) {
	return func(o *fixtureConf) {
		o.Settings["telemetry.enabled"] = true
		o.Settings["telemetry.node"] = conf.Node
		o.Settings["telemetry.images"] = conf.Images
		o.Settings["telemetry.metrics_retention"] = conf.MetricsRetention
		o.Settings["telemetry.logs_retention"] = conf.LogsRetention
		o.Settings["telemetry.vm_port"] = conf.VMPort
		o.Settings["telemetry.vl_port"] = conf.VLPort
	}
}

func TestDeployAddsTelemetryPlatform(t *testing.T) {
	f := newFixtureWith(t, time.Second, withTelemetry(telemetryConf))
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := containerNames(a)
	if got := names[len(names)-3:]; !slices.Equal(got, []string{telemetry.VMName, telemetry.VLName, telemetry.OtelName}) {
		t.Fatalf("telemetry containers not last: %v", names)
	}
	otel, _ := container(a, telemetry.OtelName)
	if !slices.Equal(otel.Networks, []string{telemetry.Network, objName(t, f.st, org, "galerie", "default")}) {
		t.Errorf("sg-otel networks = %v, want sg-telemetry and the app network (not sg-edge)", otel.Networks)
	}
	if !strings.Contains(string(otel.Files[0].Content), "value: box") {
		t.Errorf("collector config lacks host.name box:\n%s", otel.Files[0].Content)
	}
	// Every other container ships its logs to sg-otel; the telemetry
	// containers keep the default driver. Hashes follow the change.
	for _, c := range a.Containers {
		telemetryOwn := slices.Contains([]string{telemetry.VMName, telemetry.VLName, telemetry.OtelName}, c.Name)
		switch {
		case telemetryOwn && c.Log != nil:
			t.Errorf("%s log = %+v, want the default driver", c.Name, c.Log)
		case !telemetryOwn && (c.Log == nil || c.Log.Driver != "fluentd"):
			t.Errorf("%s log = %+v, want fluentd", c.Name, c.Log)
		}
		want := c
		want.Labels = maps0(c.Labels)
		if err := resolve.SetConfigHash(&want); err != nil {
			t.Fatal(err)
		}
		if c.ConfigHash != keyedOf(t, f.st, want.ConfigHash) || c.Labels[resolve.LabelConfigHash] != c.ConfigHash {
			t.Errorf("%s config hash is stale", c.Name)
		}
	}
	vols := map[string]model.VolumeSpec{}
	for _, v := range a.Volumes {
		vols[v.Name] = v
	}
	if vols[telemetry.VMName].Path != org+"/_platform/victoriametrics" || vols[telemetry.VLName].Path != org+"/_platform/victorialogs" {
		t.Errorf("volumes = %+v", a.Volumes)
	}
	if !slices.ContainsFunc(a.Networks, func(n model.NetworkSpec) bool { return n.Name == telemetry.Network }) {
		t.Errorf("no %s network: %+v", telemetry.Network, a.Networks)
	}

	// Services get the platform env. It does not name the deployment, so
	// an unchanged service keeps its hash across deploys.
	api, _ := container(a, objName(t, f.st, org, "galerie", "api"))
	if api.Env["OTEL_EXPORTER_OTLP_ENDPOINT"] != "http://sg-otel:4318" || api.Env["OTEL_SERVICE_NAME"] != "galerie-api" ||
		api.Env["OTEL_RESOURCE_ATTRIBUTES"] != "sheerglass.org=default,sheerglass.app=galerie,sheerglass.service=api" {
		t.Errorf("api env lacks the platform env: %v", api.Env)
	}
	db, _ := container(a, objName(t, f.st, org, "galerie", "db"))
	if _, ok := db.Env["OTEL_SERVICE_NAME"]; ok {
		t.Errorf("resource container got the platform env: %v", db.Env)
	}
	env, err := f.owner.Env(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, v := range env["web"] {
		if v.Name == "OTEL_SERVICE_NAME" {
			seen = v.Value == "galerie-web" && v.Source == resolve.SourcePlatform
		}
	}
	if !seen {
		t.Errorf("env view of web lacks OTEL_SERVICE_NAME from platform: %+v", env["web"])
	}
}

// Without telemetry, app containers log to the capped local driver; the
// platform containers (sg-caddy) are not built by Resolve and keep the default.
func TestNoTelemetryKeepsDefaultLogging(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range a.Containers {
		if c.Env["OTEL_EXPORTER_OTLP_ENDPOINT"] != "" || strings.HasPrefix(c.Name, telemetry.OtelName) {
			t.Errorf("%s has telemetry without telemetry configured", c.Name)
		}
		if c.Labels[resolve.LabelApp] == resolve.PlatformApp {
			continue
		}
		if !reflect.DeepEqual(c.Log, resolve.CappedLog()) {
			t.Errorf("%s log = %+v, want the capped local driver", c.Name, c.Log)
		}
	}
}

// With telemetry, fluentd still wins on the telemetry node's app containers,
// and sg-otel and its stores keep the default driver.
func TestTelemetryNodeStillShipsLogs(t *testing.T) {
	f := newFixtureWith(t, time.Second, withTelemetry(telemetryConf))
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{objName(t, f.st, org, "galerie", "api"), objName(t, f.st, org, "galerie", "web"), objName(t, f.st, org, "galerie", "db")} {
		c, ok := container(a, name)
		if !ok {
			t.Fatalf("no container %s", name)
		}
		if c.Log == nil || c.Log.Driver != "fluentd" {
			t.Errorf("%s log = %+v, want fluentd", name, c.Log)
		}
	}
	for _, name := range []string{telemetry.VMName, telemetry.VLName, telemetry.OtelName} {
		c, ok := container(a, name)
		if !ok {
			t.Fatalf("no container %s", name)
		}
		if c.Log != nil {
			t.Errorf("%s log = %+v, want its own (default) driver", name, c.Log)
		}
	}
}

// fakeStores serves VictoriaLogs' and VictoriaMetrics' query endpoints.
func fakeStores(t *testing.T) (config.TelemetryConf, *[]string) {
	t.Helper()
	var queries []string
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch r.URL.Path {
		case "/select/logsql/query":
			io.WriteString(w, `{"_time":"2026-12-02T10:00:00Z","_msg":"hello","sheerglass.service":"api"}`+"\n")
		case "/api/v1/query":
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
				map[string]any{"metric": map[string]string{"sheerglass_service": "api"}, "value": []any{1, "7"}},
			}}})
		case "/api/v1/query_range":
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
				map[string]any{"metric": map[string]string{"sheerglass_service": "api"}, "values": []any{[]any{1, "7"}}},
			}}})
		default:
			http.Error(w, "nope", http.StatusTeapot)
		}
	})
	// The two stores listen on different ports (settings refuse one port
	// for both); each fake answers both stores' queries.
	vm, vl := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(vm.Close)
	t.Cleanup(vl.Close)
	conf := telemetryConf
	conf.VMPort, conf.VLPort = vm.Listener.Addr().(*net.TCPAddr).Port, vl.Listener.Addr().(*net.TCPAddr).Port
	return conf, &queries
}

func TestLogsAndMetricsEndpoints(t *testing.T) {
	conf, queries := fakeStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	ctx := context.Background()
	deployGalerie(t, f) // the store is read by its containers' names

	rc, err := f.owner.Logs(ctx, "galerie", "api", 2*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "2026-12-02T10:00:00Z api hello\n" {
		t.Errorf("logs = %q", b)
	}
	if q := (*queries)[0]; !strings.Contains(q, "_time%3A%5B") || !strings.Contains(q, "sheerglass.service") {
		t.Errorf("logs query = %s", q)
	}

	m, err := f.owner.Metrics(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if m.App != "galerie" || len(m.Services) != 1 || m.Services[0].Service != "api" || m.Services[0].CPUPercent == nil || *m.Services[0].CPUPercent != 7 {
		t.Errorf("metrics = %+v", m)
	}

	// Owner token only; names and parameters are checked.
	if _, err := f.node.Metrics(ctx, "galerie"); !isStatus(err, http.StatusForbidden) {
		t.Errorf("node token: err = %v", err)
	}
	if _, err := f.node.Logs(ctx, "galerie", "", time.Hour, false); !isStatus(err, http.StatusForbidden) {
		t.Errorf("node token logs: err = %v", err)
	}
	for _, path := range []string{"/v1/apps/galerie/logs?since=soon", "/v1/apps/galerie/logs?since=-1h",
		"/v1/apps/galerie/logs?follow=maybe", "/v1/apps/galerie/logs?service=Bad.Name", "/v1/apps/Bad/metrics"} {
		req, _ := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+f.owner.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", path, resp.StatusCode)
		}
	}
}

// Metrics need telemetry; logs, followed or not, do not (the nodes are
// read: TestFollowWithoutTelemetry).
func TestMetricsNeedTelemetry(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Metrics(ctx, "galerie"); !isStatus(err, http.StatusConflict) || !strings.Contains(err.Error(), "telemetry") {
		t.Errorf("metrics err = %v", err)
	}
}

// A metrics store that does not answer is a bad gateway.
func TestMetricsStoreFailureIsBadGateway(t *testing.T) {
	conf := telemetryConf
	conf.VMPort, conf.VLPort = closedPorts(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	deployGalerie(t, f) // an app with no containers recorded asks nothing
	if _, err := f.owner.Metrics(context.Background(), "galerie"); !isStatus(err, http.StatusBadGateway) {
		t.Errorf("metrics err = %v", err)
	}
}

// A follow whose logs store does not answer opens: its past part reads the
// telemetry node instead, saying so.
func TestFollowStoreDownReadsTheNode(t *testing.T) {
	conf := telemetryConf
	conf.VMPort, conf.VLPort = closedPorts(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	// An app with no containers recorded asks nothing.
	deployGalerie(t, f)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	rc, err := f.owner.Logs(ctx, "galerie", "", time.Hour, true)
	if err != nil {
		t.Fatalf("logs follow err = %v", err)
	}
	defer rc.Close()
	line := make([]byte, len(logsStoreDown))
	if _, err := io.ReadFull(rc, line); err != nil || string(line) != logsStoreDown {
		t.Errorf("first line %q (%v), want %q", line, err, logsStoreDown)
	}
}

// closedPorts are two ports nothing listens on, never the same one: both
// listeners stay open until both ports are picked, so the system cannot
// hand the first one out again (two picks closed in turn sometimes got
// the same port, which the settings refuse).
func closedPorts(t *testing.T) (int, int) {
	t.Helper()
	var ports [2]int
	for i := range ports {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ports[i] = ln.Addr().(*net.TCPAddr).Port
	}
	return ports[0], ports[1]
}

func isStatus(err error, code int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == code
}

// A follow over HTTP streams the store's past lines, then stays open
// (for the nodes' live lines) once they end: a node's live line comes
// after them.
func TestLogsFollowStreams(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/select/logsql/query" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, `{"_time":"2026-12-02T10:00:00Z","_msg":"first","sheerglass.service":"web"}`+"\n")
	}))
	t.Cleanup(hs.Close)
	conf := telemetryConf
	conf.VLPort = hs.Listener.Addr().(*net.TCPAddr).Port
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	rc, err := f.owner.Logs(ctx, "galerie", "", time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	line := make([]byte, len("2026-12-02T10:00:00Z web first\n"))
	if _, err := io.ReadFull(rc, line); err != nil {
		t.Fatalf("first line: %v", err)
	}
	if string(line) != "2026-12-02T10:00:00Z web first\n" {
		t.Errorf("line = %q", line)
	}
	r := nextLogs(t, f.node, f.nodeID) // its follow only: the store has its past
	if !r.Follow {
		t.Fatalf("read %+v, want a follow", r)
	}
	l := lineAt(r.Since.Add(time.Second), "live") + "\n"
	answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, r, LogFollowHello+l)
	got := make([]byte, len(l))
	if _, err := io.ReadFull(rc, got); err != nil || string(got) != l {
		t.Errorf("after the past part: %q, %v; want the live line %q (the follow ended with its past part?)", got, err, l)
	}
}

// A follow of an app no node holds yet stays open: once a node holds the
// app, it joins and its live line comes. (The app has no containers
// recorded yet, so the store, read by their names, is not asked.)
func TestLogsFollowStaysOpenWithNoNodeHoldingTheApp(t *testing.T) {
	var asked atomic.Int32
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(hs.Close)
	conf := telemetryConf
	conf.VLPort = hs.Listener.Addr().(*net.TCPAddr).Port
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	svc := f.srv.Service()
	svc.followEvery = 10 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
	defer cancel()
	// The response's head comes with its first line: open it alongside.
	opened := make(chan io.ReadCloser, 1)
	go func() {
		rc, err := f.owner.Logs(ctx, "galerie", "", time.Minute, true)
		if err != nil {
			t.Error(err)
			rc = io.NopCloser(strings.NewReader(""))
		}
		opened <- rc
	}()
	testwait.For(t, "the follow open", func() bool {
		svc.followMu.Lock()
		defer svc.followMu.Unlock()
		return svc.followsOpen[org] > 0
	})
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	r := nextLogs(t, f.node, f.nodeID)
	if !r.Follow {
		t.Fatalf("read %+v, want a follow", r)
	}
	live := lineAt(r.Since.Add(time.Second), "live") + "\n"
	answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, r, LogFollowHello+live)
	rc := <-opened
	defer rc.Close()
	br := bufio.NewReader(rc)
	for _, want := range []string{"# node box joined\n", live} {
		if l, err := br.ReadString('\n'); err != nil || l != want {
			t.Fatalf("line %q, %v; want %q (the follow ended with its past part?)", l, err, want)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the store was asked %d times for an app with no containers recorded", n)
	}
}

// A followed log stream stays open, and carries what comes, over several
// checks of its access while that access holds; it ends once its token is
// revoked, or its account stops being a member, while the stream is open.
func TestLogsFollowEndsWhenAccessEnds(t *testing.T) {
	var more atomic.Pointer[chan struct{}] // closed: the store sends its second line
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"_time":"2026-12-02T10:00:00Z","_msg":"first","sheerglass.service":"web"}`+"\n")
		w.(http.Flusher).Flush()
		select {
		case <-*more.Load():
			io.WriteString(w, `{"_time":"2026-12-02T10:00:01Z","_msg":"second","sheerglass.service":"web"}`+"\n")
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
		<-r.Context().Done()
	}))
	t.Cleanup(hs.Close)
	conf := telemetryConf
	conf.VLPort = hs.Listener.Addr().(*net.TCPAddr).Port
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	svc := f.srv.Service()
	svc.logsRecheck = 20 * time.Millisecond
	var passed, failed atomic.Int64
	count := func(ok bool) {
		if ok {
			passed.Add(1)
		} else {
			failed.Add(1)
		}
	}
	svc.afterLogsRecheck.Store(&count)
	t.Cleanup(func() { svc.afterLogsRecheck.Store(nil) })
	deployGalerie(t, f)                                   // the store is read by its containers' names
	vic := memberActor(t, f.st, org, "vic", RoleDeployer) // a viewer reads no logs
	for _, tc := range []struct {
		name string
		end  func(tok string)
	}{
		{"token revoked", func(tok string) {
			if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `DELETE FROM api_tokens WHERE hash=?`, hashToken(tok)); err != nil {
				t.Fatal(err)
			}
		}},
		{"member removed", func(string) {
			if err := allApps(f.st, org).RemoveMember(context.Background(), vic.Account); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := make(chan struct{})
			more.Store(&ch)
			passed.Store(0)
			failed.Store(0)
			tok := putToken(t, f.st, org, vic.Account, kindPersonal, tc.name, []string{"read"}, time.Time{})
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a ceiling only
			defer cancel()
			rc, err := NewClient(f.http.URL, tok).Logs(ctx, "galerie", "", time.Minute, true)
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			br := bufio.NewReader(rc)
			if l, err := br.ReadString('\n'); err != nil || l != "2026-12-02T10:00:00Z web first\n" {
				t.Fatalf("first line %q, %v", l, err)
			}
			// While access holds: open over several checks, which all pass,
			// and a line that comes after them is carried.
			testwait.For(t, "three checks of the stream's access", func() bool { return passed.Load() >= 3 })
			close(ch)
			if l, err := br.ReadString('\n'); err != nil || l != "2026-12-02T10:00:01Z web second\n" {
				t.Fatalf("a line after the checks: %q, %v (the stream ended while access held?)", l, err)
			}
			if n := failed.Load(); n != 0 {
				t.Fatalf("%d checks failed while access held", n)
			}
			tc.end(tok)
			done := make(chan error, 1)
			go func() { _, err := io.Copy(io.Discard, br); done <- err }()
			select {
			case <-done:
				if ctx.Err() != nil {
					t.Fatal("the stream ended only at the test's deadline")
				}
			case <-time.After(testwait.Ceiling):
				t.Fatal("the stream stayed open after access ended")
			}
			if failed.Load() == 0 {
				t.Error("the stream ended, but not by a failed check of its access")
			}
		})
	}
}

func TestRedeployKeepsConfigHashes(t *testing.T) {
	f := newFixtureWith(t, time.Second, withTelemetry(telemetryConf))
	ctx := context.Background()
	hashes := func(after int64) (map[string]string, int64) {
		t.Helper()
		if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
			t.Fatal(err)
		}
		a, err := f.node.Assignment(ctx, f.nodeID, after)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, c := range a.Containers {
			out[c.Name] = c.ConfigHash
		}
		return out, a.Generation
	}
	first, gen := hashes(0)
	second, _ := hashes(gen)
	// Only the deployment id differs: nothing may be recreated.
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("containers %v then %v", first, second)
	}
	for name, h := range first {
		if second[name] != h {
			t.Errorf("%s config hash changed on a redeploy of the same spec", name)
		}
	}
}

func TestTelemetryOnlyOnTelemetryNode(t *testing.T) {
	f := newFixtureWith(t, time.Second, withTelemetry(telemetryConf))
	ctx := context.Background()
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{
		Name: "laptop", Arch: "amd64", Location: "home", Availability: "best-effort", CPUs: 4, MemoryMB: 8192,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	const workerSpec = "name: worker\nservices:\n  job:\n    image: busybox:1\n    placement:\n      node: laptop\n"
	if _, err := f.owner.Deploy(ctx, "worker", workerSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := NewClient(f.http.URL, reg.NodeToken).Assignment(ctx, reg.NodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range a.Containers {
		if !reflect.DeepEqual(c.Log, resolve.CappedLog()) || len(c.Env) != 0 {
			t.Errorf("%s off the telemetry node: log %+v, env names %d", c.Name, c.Log, len(c.Env))
		}
		if strings.HasPrefix(c.Name, telemetry.OtelName) {
			t.Errorf("telemetry container %s on laptop", c.Name)
		}
	}
	env, err := f.owner.Env(ctx, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if len(env["job"]) != 0 {
		t.Errorf("env view of an off-node service = %+v, want no platform env", env["job"])
	}
}

func TestMetricsRangeBounds(t *testing.T) {
	conf, _ := fakeStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	for _, rng := range []string{"1m", "30d", "soon"} {
		req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/apps/galerie/metrics?range="+rng, nil)
		req.Header.Set("Authorization", "Bearer "+f.owner.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("range=%s: status %d, want 400", rng, resp.StatusCode)
		}
	}
	if _, err := f.owner.MetricsRange(context.Background(), "galerie", 4*time.Minute); !isStatus(err, http.StatusBadRequest) {
		t.Errorf("4m: err = %v", err)
	}
}

func TestMetricsRangeSeries(t *testing.T) {
	conf, queries := fakeStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	deployGalerie(t, f) // an app with no containers recorded asks nothing
	s, err := f.owner.MetricsRange(context.Background(), "galerie", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if s.App != "galerie" || s.Step != 60 || len(s.Times) != 61 {
		t.Errorf("series = %+v", s)
	}
	found := false
	for _, q := range *queries {
		found = found || strings.HasPrefix(q, "/api/v1/query_range?")
	}
	if !found {
		t.Errorf("no query_range in %q", *queries)
	}
}

func TestMetricsWithoutRangeUnchanged(t *testing.T) {
	conf, _ := fakeStores(t)
	f := newFixtureWith(t, time.Second, withTelemetry(conf))
	deployGalerie(t, f) // an app with no containers recorded asks nothing
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/apps/galerie/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+f.owner.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	want := `{"app":"galerie","services":[{"service":"api","cpu_percent":7,"memory_bytes":7,"restarts_1h":7}]}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(b)) != want {
		t.Errorf("status %d body %s", resp.StatusCode, b)
	}
}
