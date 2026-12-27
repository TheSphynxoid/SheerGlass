package api

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// publicFixtureWith is publicEntryFixture whose options extra may change.
func publicFixtureWith(t *testing.T, poll time.Duration, extra func(*fixtureConf)) (*fixture, *testClock) {
	t.Helper()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, poll, func(o *fixtureConf) {
		o.Cloudflare = newFakeCloudflare()
		o.PublicListen = publicListen
		o.Now = clock.Now
		if extra != nil {
			extra(o)
		}
	})
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value"}, false)
	mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	return f, clock
}

// restarted is a new service over f's store, as after a restart of
// sheerglassd, keeping the gateways in file.
func restarted(f *fixture, file string) *Service {
	return NewService(Options{Store: f.st, Audit: f.log, Vault: f.vault, Data: fakeDriver{}, Settings: f.holder, SettingsStore: f.settings,
		PublicListen: publicListen, EdgeGatewaysFile: file})
}

// The box's case: after a restart of sheerglassd the gateway the ingress
// node reported before is known at once (kept in state_dir), so the public
// entry is routed without waiting for the node's next event.
func TestReportedGatewayOutlivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), EdgeGatewaysFile)
	f, _ := publicFixtureWith(t, time.Second, func(o *fixtureConf) { o.EdgeGatewaysFile = file })
	reportGateway(t, f, "10.254.254.1")
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("the gateway was not kept: %v", err)
	}
	if !strings.Contains(string(b), "10.254.254.1") || !strings.Contains(string(b), f.nodeID) {
		t.Errorf("kept %s", b)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", fi.Mode().Perm())
		}
	}
	if left, _ := filepath.Glob(file + ".tmp*"); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	s := restarted(f, file)
	gw, ok := s.edgeGW.get(f.nodeID)
	if !ok || gw.String() != "10.254.254.1" {
		t.Fatalf("after a restart: gateway %v known %v", gw, ok)
	}
	st, err := s.Status(context.Background(), OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range st.Warnings {
		if w.Kind == WarnEdgeGatewayUnknown || w.Kind == WarnPublicListenNotGateway {
			t.Errorf("after a restart: %s: %s", w.Kind, w.Message)
		}
	}
	// A later report still moves it, and is kept.
	s.edgeGW.note(f.nodeID, "10.254.254.128", edgeGatewaysOf(config.DefaultEdgeSubnet))
	if gw, _ := restarted(f, file).edgeGW.get(f.nodeID); gw.String() != "10.254.254.128" {
		t.Errorf("a report after the restart was not kept: %v", gw)
	}
}

// No file (a first start on 0.11.2) or an unusable one: the gateway is
// unknown, and the stored route is kept as before.
func TestNoOrBadGatewaysFileIsUnknown(t *testing.T) {
	dir := t.TempDir()
	var g reportedGateways
	g.load(filepath.Join(dir, "missing.json"))
	if _, ok := g.get("n"); ok {
		t.Error("known from a missing file")
	}
	bad := filepath.Join(dir, EdgeGatewaysFile)
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var g2 reportedGateways
	g2.load(bad)
	if _, ok := g2.get("n"); ok {
		t.Error("known from a malformed file")
	}
	if err := os.WriteFile(bad, []byte(`{"gateways":[{"org":"default","node":"n","gateway":"fe80::1"},{"org":"default","node":"m","gateway":"10.0.0.1"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var g3 reportedGateways
	g3.load(bad)
	if _, ok := g3.get("n"); ok {
		t.Error("an IPv6 gateway was taken")
	}
	if a, ok := g3.get("m"); !ok || a.String() != "10.0.0.1" {
		t.Errorf("m: %v %v", a, ok)
	}
}

// A node not heard from since the server started is asked to report on its
// poll's answer, at most once a minute, and no longer once it has reported.
func TestPollAsksANodeNotHeardSinceStartToReport(t *testing.T) {
	f, clock := publicFixtureWith(t, 50*time.Millisecond, nil)
	ctx := context.Background()
	poll := func() bool {
		t.Helper()
		ans, err := f.node.Poll(ctx, f.nodeID, 1<<40, "")
		if err != nil {
			t.Fatal(err)
		}
		return ans.ReportRequested
	}
	if !poll() {
		t.Fatal("a node not heard from since start was not asked to report")
	}
	if poll() {
		t.Error("asked again within a minute")
	}
	clock.Add(2 * time.Minute)
	if !poll() {
		t.Error("not asked again after a minute without a report")
	}
	reportGateway(t, f, "10.254.254.1")
	clock.Add(2 * time.Minute)
	if poll() {
		t.Error("asked after it reported")
	}
}

// Status warns when the public entry is on and routed and no pinned proxy
// has reached the listener for 10 minutes since it was routed; the wording
// says "no request yet" and names the firewall step, never "broken".
func TestStatusWarnsWhenNoProxyReachesThePublicListener(t *testing.T) {
	act := &PublicActivity{}
	f, clock := publicFixtureWith(t, time.Second, func(o *fixtureConf) { o.PublicActivity = act })
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg != "" {
		t.Errorf("warned at once: %s", msg)
	}
	clock.Add(9 * time.Minute)
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg != "" {
		t.Errorf("warned before 10 minutes: %s", msg)
	}
	clock.Add(2 * time.Minute)
	msg := warningOf(t, f, WarnPublicEntryNoRequest)
	for _, want := range []string{"No request", "yet", "or sheerglassd started", "sheerglassd-public.socket", "firewall", "10.254.254.0/24", publicListen, "docs/install.md"} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning %q does not say %q", msg, want)
		}
	}
	if strings.Contains(strings.ToLower(msg), "broken") {
		t.Errorf("warning says broken: %q", msg)
	}
	act.Seen(clock.Now())
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg != "" {
		t.Errorf("warned after a request: %s", msg)
	}
	// A gateway move re-routes it: the window starts again.
	clock.Add(time.Second)
	reportGateway(t, f, "10.254.254.128")
	reportGateway(t, f, "10.254.254.1")
	clock.Add(11 * time.Minute)
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg == "" {
		t.Error("no warning after the route was made again and no request came")
	}
	// Off: never.
	mustSaveSettings(t, f, map[string]any{"public.mode": "off"}, false)
	clock.Add(11 * time.Minute)
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg != "" {
		t.Errorf("warned with the public entry off: %s", msg)
	}
}

// Not routed (gateway unknown): the gateway warning says why, the quiet one
// stays out of it.
func TestNoQuietWarningWhileNotRouted(t *testing.T) {
	act := &PublicActivity{}
	f, clock := publicFixtureWith(t, time.Second, func(o *fixtureConf) { o.PublicActivity = act })
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	f.srv.service.edgeGW = reportedGateways{}
	clock.Add(11 * time.Minute)
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg != "" {
		t.Errorf("quiet warning while not routed: %s", msg)
	}
}

// The public entry tells its Activity of pinned peers' requests only.
func TestPublicEntryRecordsOnlyPinnedRequests(t *testing.T) {
	act := &PublicActivity{}
	e := entryFor("tunnel", "sheerglass.example.net", "172.30.0.3")
	e.Activity = act
	h := e.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	hdr := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	serve(h, "172.30.0.9:1", hdr)
	if !act.Last().IsZero() {
		t.Error("an unpinned peer counted")
	}
	serve(h, "172.30.0.3:1", hdr)
	if act.Last().IsZero() {
		t.Error("a pinned peer's request not recorded")
	}
}

// A save that fails must not leave the file saying an older gateway: the
// next start would trust it. The file is removed, so the next start waits
// for a report.
func TestFailedGatewaySaveLeavesNoStaleFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), EdgeGatewaysFile)
	f, _ := publicFixtureWith(t, time.Second, func(o *fixtureConf) { o.EdgeGatewaysFile = file })
	reportGateway(t, f, "10.254.254.128")
	if gw, ok := restarted(f, file).edgeGW.get(f.nodeID); !ok || gw.String() != "10.254.254.128" {
		t.Fatalf("fixture: kept %v %v", gw, ok)
	}
	old := writeGateways
	writeGateways = func(string, []byte) error { return os.ErrPermission }
	t.Cleanup(func() { writeGateways = old })
	reportGateway(t, f, "10.254.254.1")
	if gw, ok := restarted(f, file).edgeGW.get(f.nodeID); ok {
		t.Errorf("after a failed save the next start trusts %v", gw)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the stale file is still there: %v", err)
	}
}

// Only the public entry's own route moving restarts the quiet window: a
// gateway change of another node does not hide the warning. (A gateway is
// a node's, whichever organisations it serves.)
func TestOnlyTheIngressNodeRestartsTheQuietWindow(t *testing.T) {
	act := &PublicActivity{}
	f, clock := publicFixtureWith(t, time.Second, func(o *fixtureConf) { o.PublicActivity = act })
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	clock.Add(11 * time.Minute)
	s := f.srv.Service()
	ctx := context.Background()
	s.noteEdgeGateway(ctx, "another-node", "10.0.0.1")
	if msg := warningOf(t, f, WarnPublicEntryNoRequest); msg == "" {
		t.Error("another node's gateway change restarted the quiet window")
	}
}

// A report without a gateway (an older agent, sg-edge unreadable) does not
// answer the ask: the node is asked again.
func TestAReportWithoutAGatewayKeepsTheAsk(t *testing.T) {
	f, clock := publicFixtureWith(t, 50*time.Millisecond, nil)
	ctx := context.Background()
	poll := func() bool {
		t.Helper()
		ans, err := f.node.Poll(ctx, f.nodeID, 1<<40, "")
		if err != nil {
			t.Fatal(err)
		}
		return ans.ReportRequested
	}
	if !poll() {
		t.Fatal("not asked")
	}
	reportGateway(t, f, "")
	clock.Add(2 * time.Minute)
	if !poll() {
		t.Error("a report without a gateway stopped the asks")
	}
}
