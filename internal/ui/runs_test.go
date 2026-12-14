package ui

import (
	"bufio"
	"context"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const runsJobYAML = `
jobs:
  nightly:
    service: api
    command: [rake, nightly]
    schedule: "0 * * * *"
`

// runsFixture is galerie deployed (done) with a job "nightly".
func runsFixture(t *testing.T) *secretsFixture { return runsFixtureUI(t, nil) }

// runsFixtureUI is runsFixture with uiOpt adjusting the UI's options.
func runsFixtureUI(t *testing.T, uiOpt func(o *Options)) *secretsFixture {
	t.Helper()
	f := newSecretsFixtureUI(t, uiOpt)
	ctx := context.Background()
	spec, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	images := map[string]string{
		"api":   "ghcr.io/x/galerie-api@sha256:aaa",
		"web":   "ghcr.io/x/galerie-web@sha256:bbb",
		"caddy": "ghcr.io/x/galerie-caddy@sha256:ccc",
	}
	if _, err := f.svc.Deploy(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie",
		api.DeployRequest{Spec: string(spec) + runsJobYAML, Images: images}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	deps, err := allApps(f.st, fixtureOrg).Deployments(ctx, "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = api.DeployDone, time.Now()
	if err := allApps(f.st, "default").PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	return f
}

// seedRun stores a run of job nightly in state with output.
func seedRun(t *testing.T, f *secretsFixture, id, state, output string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	r := store.Run{Org: fixtureOrg, ID: id, App: "galerie", Service: "api", Job: "nightly", Trigger: store.TriggerJob,
		Actor: "owner", NodeID: "n1", Image: "img", Command: []string{"rake", "nightly"}, Timeout: time.Hour,
		State: state, CreatedAt: now, FetchedAt: now, StartedAt: now}
	if state != store.RunRunning && state != store.RunQueued {
		r.FinishedAt = now
	}
	if err := allApps(f.st, "default").InsertRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	// The run's node is granted to the organisation, so its handle reaches
	// the run.
	if err := f.st.GrantNode(ctx, "n1", fixtureOrg, "test", now); err != nil {
		t.Fatal(err)
	}
	if output != "" {
		if _, err := f.st.ForNode("n1").AppendRunOutput(ctx, id, 0, []byte(output)); err != nil {
			t.Fatal(err)
		}
	}
}

func runCount(t *testing.T, f *secretsFixture) int {
	t.Helper()
	rs, err := allApps(f.st, fixtureOrg).Runs(context.Background(), "galerie", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rs {
		if r.ID != sweepRunID {
			n++
		}
	}
	return n
}

func TestRunsSectionListsRunsAndJobs(t *testing.T) {
	f := runsFixture(t)
	seedRun(t, f, "rn-0000000000000001", store.RunSucceeded, "ok\n")
	page := getPage(t, f, "/apps/galerie/runs")
	for _, s := range []string{"Runs", "nightly", "0 * * * *", "UTC", "rake nightly", "rn-0000000000000001", "Succeeded",
		`href="/apps/galerie/runs/rn-0000000000000001"`, `action="/apps/galerie/jobs/nightly/run"`, `name="confirm"`, "Next"} {
		if !strings.Contains(page, s) {
			t.Errorf("the page lacks %q", s)
		}
	}
	// The one free-form command box is the Run a command dialog's, which
	// runs through StartRun (deploy on the app); a viewer has none.
	if strings.Count(page, `name="command"`) != 1 || !strings.Contains(page, `action="/apps/galerie/runs"`) {
		t.Error("the page's command box is not the Run a command dialog's")
	}
	vera := f.account(t, "vera", api.RoleViewer)
	f.signInAs(t, vera)
	if strings.Contains(getPage(t, f, "/apps/galerie/runs"), `name="command"`) {
		t.Error("a viewer is offered a command box")
	}
	if res := f.get(t, newClient(t), "/apps/galerie/runs", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: %d", res.StatusCode)
	}
}

func TestRunPageEscapesOutput(t *testing.T) {
	f := runsFixture(t)
	const out = "<script>alert(1)</script> & <b>bold</b>\nline two\n"
	seedRun(t, f, "rn-0000000000000002", store.RunSucceeded, out)
	page := getPage(t, f, "/apps/galerie/runs/rn-0000000000000002")
	if strings.Contains(page, "<script>alert") || strings.Contains(page, "<b>bold") || !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("the page does not escape the output: %.600s", page)
	}
	res := f.get(t, f.client, "/apps/galerie/runs/rn-0000000000000002/output", nil)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("output: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	b := body(t, res)
	if strings.Contains(b, "<script>") || strings.Contains(b, "<b>") || !strings.Contains(b, "event: chunk") ||
		!strings.Contains(b, "&lt;script&gt;") || !strings.Contains(b, "event: ended") {
		t.Errorf("stream: %q", b)
	}
	if res := f.get(t, f.client, "/apps/galerie/runs/rn-0000000000000099/output", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown run: %d", res.StatusCode)
	}
	if res := f.get(t, newClient(t), "/apps/galerie/runs/rn-0000000000000002/output", nil); res.StatusCode == http.StatusOK {
		t.Error("signed out stream answered")
	}
}

func TestRunNowRequiresCSRFAndConfirm(t *testing.T) {
	f := runsFixture(t)
	path := "/apps/galerie/jobs/nightly/run"
	// No CSRF token.
	res := f.postForm(t, f.client, path, f.origin(), url.Values{"confirm": {"yes"}}, nil)
	if res.StatusCode != http.StatusForbidden || runCount(t, f) != 0 {
		t.Fatalf("no csrf: %d, runs %d", res.StatusCode, runCount(t, f))
	}
	// No confirmation.
	res = f.post(t, path, nil)
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "Tick the confirmation") || runCount(t, f) != 0 {
		t.Fatalf("no confirm: %d, runs %d, %.300s", res.StatusCode, runCount(t, f), b)
	}
	// Confirmed.
	res = f.post(t, path, url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusSeeOther || runCount(t, f) != 1 {
		t.Fatalf("confirmed: %d, runs %d", res.StatusCode, runCount(t, f))
	}
	// An unknown job is refused.
	res = f.post(t, "/apps/galerie/jobs/nosuch/run", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusNotFound || runCount(t, f) != 1 {
		t.Errorf("unknown job: %d", res.StatusCode)
	}
}

func TestStopRunRequiresCSRFAndConfirm(t *testing.T) {
	f := runsFixture(t)
	const id = "rn-0000000000000003"
	seedRun(t, f, id, store.RunRunning, "")
	path := "/apps/galerie/runs/" + id + "/stop"
	stopped := func() bool {
		r, err := allApps(f.st, fixtureOrg).Run(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return r.StopRequested || r.State != store.RunRunning
	}
	res := f.postForm(t, f.client, path, f.origin(), url.Values{"confirm": {"yes"}}, nil)
	if res.StatusCode != http.StatusForbidden || stopped() {
		t.Fatalf("no csrf: %d, stopped %v", res.StatusCode, stopped())
	}
	res = f.post(t, path, nil)
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "Tick the confirmation") || stopped() {
		t.Fatalf("no confirm: %d, stopped %v, %.300s", res.StatusCode, stopped(), b)
	}
	// Another app's page does not reach the run, confirmed or not.
	for _, v := range []url.Values{nil, {"confirm": {"yes"}}} {
		res = f.post(t, "/apps/other/runs/"+id+"/stop", v)
		if b := body(t, res); res.StatusCode != http.StatusNotFound || stopped() {
			t.Fatalf("another app's stop: %d, stopped %v, %.300s", res.StatusCode, stopped(), b)
		}
	}
	res = f.post(t, path, url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusSeeOther || !stopped() {
		t.Fatalf("confirmed: %d, stopped %v", res.StatusCode, stopped())
	}
	// The running run's page offers Stop; a finished one's does not.
	seedRun(t, f, "rn-0000000000000004", store.RunRunning, "")
	if p := getPage(t, f, "/apps/galerie/runs/rn-0000000000000004"); !strings.Contains(p, `action="/apps/galerie/runs/rn-0000000000000004/stop"`) {
		t.Error("a running run has no stop form")
	}
	seedRun(t, f, "rn-0000000000000005", store.RunSucceeded, "")
	if p := getPage(t, f, "/apps/galerie/runs/rn-0000000000000005"); strings.Contains(p, "/stop") {
		t.Error("a finished run has a stop form")
	}
}

// stream opens a run's output with extra headers and returns its events (a
// block per event, as sent) as they arrive.
func openStream(t *testing.T, f *secretsFixture, path string, hdr map[string]string) (*http.Response, <-chan string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.hs.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	ch := make(chan string, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(res.Body)
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		var blk []string
		for sc.Scan() {
			if l := sc.Text(); l != "" {
				blk = append(blk, l)
				continue
			}
			if len(blk) > 0 {
				ch <- strings.Join(blk, "\n")
			}
			blk = nil
		}
	}()
	return res, ch
}

// nextEvent is the next event of ch that is not a comment.
func nextBlock(t *testing.T, ch <-chan string) string {
	t.Helper()
	for {
		select {
		case b, ok := <-ch:
			if !ok {
				t.Fatal("the stream closed")
			}
			if !strings.HasPrefix(b, ":") {
				return b
			}
		case <-time.After(testwait.Ceiling):
			t.Fatalf("no event within %s", testwait.Ceiling)
		}
	}
}

func fastHeartbeat(o *Options) { o.Heartbeat = 50 * time.Millisecond }

func TestRunOutputFollowsALiveRunToItsEnd(t *testing.T) {
	f := runsFixtureUI(t, fastHeartbeat)
	const id = "rn-0000000000000010"
	seedRun(t, f, id, store.RunRunning, "first\n")
	_, ch := openStream(t, f, "/apps/galerie/runs/"+id+"/output", nil)
	if ev := nextBlock(t, ch); !strings.Contains(ev, "event: chunk") || !strings.Contains(ev, "first") || !strings.Contains(ev, "id: 6") {
		t.Fatalf("first event: %q", ev)
	}
	ctx := context.Background()
	if _, err := f.st.ForNode("n1").AppendRunOutput(ctx, id, 6, []byte("second\n")); err != nil {
		t.Fatal(err)
	}
	if ev := nextBlock(t, ch); !strings.Contains(ev, "second") || strings.Contains(ev, "first") || !strings.Contains(ev, "id: 13") {
		t.Fatalf("second event: %q", ev)
	}
	code := 0
	if err := f.st.ForNode("n1").FinishRun(ctx, id, store.RunSucceeded, &code, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ev := nextBlock(t, ch); !strings.Contains(ev, "event: ended") {
		t.Fatalf("last event: %q", ev)
	}
}

func TestRunOutputResumesWithoutRepeats(t *testing.T) {
	f := runsFixture(t)
	const id = "rn-0000000000000011"
	seedRun(t, f, id, store.RunSucceeded, "abcdef\n")
	path := "/apps/galerie/runs/" + id + "/output"
	b := body(t, f.get(t, f.client, path, nil))
	if !strings.Contains(b, "id: 7\n") || !strings.Contains(b, "abcdef") {
		t.Fatalf("whole stream: %q", b)
	}
	// A browser that reconnects sends the last id it saw.
	b = body(t, f.get(t, f.client, path, map[string]string{"Last-Event-ID": "3"}))
	if !strings.Contains(b, "def") || strings.Contains(b, "abc") || !strings.Contains(b, "event: ended") {
		t.Errorf("resumed stream: %q", b)
	}
	// The later of ?from= and Last-Event-ID wins.
	b = body(t, f.get(t, f.client, path+"?from=5", map[string]string{"Last-Event-ID": "3"}))
	if strings.Contains(b, "<span>de") || !strings.Contains(b, "<span>f") {
		t.Errorf("from and Last-Event-ID: %q", b)
	}
	for _, bad := range []string{"?from=x", "?from=-1"} {
		if res := f.get(t, f.client, path+bad, nil); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, res.StatusCode)
		}
	}
}

func TestRunOutputKeepsACharacterWhole(t *testing.T) {
	f := runsFixtureUI(t, fastHeartbeat)
	const id = "rn-0000000000000012"
	seedRun(t, f, id, store.RunRunning, "ok \xc3") // the first byte of é
	_, ch := openStream(t, f, "/apps/galerie/runs/"+id+"/output", nil)
	ev := nextBlock(t, ch)
	if !strings.Contains(ev, "ok ") || strings.Contains(ev, "\uFFFD") || !strings.Contains(ev, "id: 3") {
		t.Fatalf("first event: %q", ev)
	}
	ctx := context.Background()
	if _, err := f.st.ForNode("n1").AppendRunOutput(ctx, id, 4, []byte("\xa9!")); err != nil {
		t.Fatal(err)
	}
	if ev := nextBlock(t, ch); !strings.Contains(ev, "é!") || strings.Contains(ev, "\uFFFD") {
		t.Fatalf("second event: %q", ev)
	}
}

func TestRunOutputSaysEarlierOutputWasNotKept(t *testing.T) {
	f := runsFixture(t)
	const id = "rn-0000000000000013"
	seedRun(t, f, id, store.RunSucceeded, strings.Repeat("x", store.MaxRunOutput+100)+"END\n")
	b := body(t, f.get(t, f.client, "/apps/galerie/runs/"+id+"/output", nil))
	if !strings.Contains(b, "[earlier output was not kept]") || !strings.Contains(b, "END") {
		t.Errorf("stream lacks the note or the end (%d bytes)", len(b))
	}
	if p := getPage(t, f, "/apps/galerie/runs/"+id); !strings.Contains(p, "[earlier output was not kept]") {
		t.Error("the page lacks the note")
	}
}

func TestRunActionsAnswerInPlace(t *testing.T) {
	f := runsFixture(t)
	const id = "rn-0000000000000014"
	seedRun(t, f, id, store.RunRunning, "")
	stop := "/apps/galerie/runs/" + id + "/stop"
	hx := map[string]string{"HX-Request": "true", "X-CSRF-Token": f.csrf()}
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {f.csrf()}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	// htmx, unconfirmed: a notice line, retargeted.
	res := f.postForm(t, f.client, stop, f.origin(), form(), hx)
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "Tick the confirmation") || res.Header.Get("HX-Retarget") != "#runs-notice" {
		t.Errorf("htmx refused: %d %q %.200s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	// Plain, unconfirmed: the run's page with the banner.
	res = f.postForm(t, f.client, stop, f.origin(), form(), nil)
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, `id="run-panel"`) || !strings.Contains(b, "Tick the confirmation") {
		t.Errorf("plain refused: %d %.200s", res.StatusCode, b)
	}
	// htmx, confirmed: the run's panel with the note.
	res = f.postForm(t, f.client, stop, f.origin(), form("confirm", "yes"), hx)
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, `id="run-panel"`) || !strings.Contains(b, "is stopping") {
		t.Errorf("htmx stop: %d %.300s", res.StatusCode, b)
	}
	// Plain stop of an already stopped-or-queued run goes back to its page; a
	// finished run is refused on the run's page.
	seedRun(t, f, "rn-0000000000000015", store.RunRunning, "")
	res = f.postForm(t, f.client, "/apps/galerie/runs/rn-0000000000000015/stop", f.origin(), form("confirm", "yes"), nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps/galerie/runs/rn-0000000000000015" {
		t.Errorf("plain stop: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	seedRun(t, f, "rn-0000000000000016", store.RunSucceeded, "")
	res = f.postForm(t, f.client, "/apps/galerie/runs/rn-0000000000000016/stop", f.origin(), form("confirm", "yes"), nil)
	if b := body(t, res); res.StatusCode != http.StatusConflict || !strings.Contains(b, `id="run-panel"`) {
		t.Errorf("stop of a finished run: %d %.200s", res.StatusCode, b)
	}
	// Run now: plain goes to the new run's page, htmx gets the list panel.
	res = f.postForm(t, f.client, "/apps/galerie/jobs/nightly/run", f.origin(), form("confirm", "yes"), nil)
	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/apps/galerie/runs/rn-") {
		t.Errorf("plain run now: %d %s", res.StatusCode, loc)
	}
}

// The state strings of runs.go are the store's.
func TestRunStatesAreTheStores(t *testing.T) {
	for _, s := range []string{store.RunQueued, store.RunRunning, store.RunSucceeded, store.RunFailed, store.RunTimedOut, store.RunStopped, store.RunSkipped} {
		if _, word := runBadge(s); word == s {
			t.Errorf("state %q has no badge", s)
		}
		running := s == store.RunQueued || s == store.RunRunning
		if got := runRow("galerie", api.RunInfo{State: s}).Running; got != running {
			t.Errorf("state %q: Running %v, want %v", s, got, running)
		}
	}
}

// allApps is a test's handle on every app of org.
func allApps(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
}

// orgRoles is account's organisation-scope roles in org, sorted: its
// access since members.role is no longer written.
func orgRoles(t *testing.T, st *store.Store, org, account string) []string {
	t.Helper()
	bs, err := allApps(st, org).Bindings(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range bs {
		if b.ScopeKind == store.ScopeKindOrg {
			out = append(out, b.RoleID)
		}
	}
	slices.Sort(out)
	return out
}
