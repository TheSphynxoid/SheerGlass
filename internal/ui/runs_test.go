package ui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const runsJobYAML = `
jobs:
  nightly:
    service: api
    command: [rake, nightly]
    schedule: "0 * * * *"
`

// runsFixture is galerie deployed (done) with a job "nightly".
func runsFixture(t *testing.T) *secretsFixture {
	t.Helper()
	f := newSecretsFixture(t)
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
	if _, err := f.svc.Deploy(ctx, api.Actor{Org: fixtureOrg, Name: "owner"}, "galerie",
		api.DeployRequest{Spec: string(spec) + runsJobYAML, Images: images}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	deps, err := f.st.Deployments(ctx, fixtureOrg, "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = api.DeployDone, time.Now()
	if err := f.st.PutDeployment(ctx, d); err != nil {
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
	if err := f.st.InsertRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	if output != "" {
		if _, err := f.st.AppendRunOutput(ctx, fixtureOrg, id, 0, []byte(output)); err != nil {
			t.Fatal(err)
		}
	}
}

func runCount(t *testing.T, f *secretsFixture) int {
	t.Helper()
	rs, err := f.st.Runs(context.Background(), fixtureOrg, "galerie", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(rs)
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
	if strings.Contains(page, `name="command"`) {
		t.Error("the page has a free-form command box")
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
		r, err := f.st.Run(context.Background(), fixtureOrg, id)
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
