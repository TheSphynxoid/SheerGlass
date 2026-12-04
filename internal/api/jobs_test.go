package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const jobEnvValue = "job-env-plain-value"

// jobsGalerie is galerie deployed, done, with jobsYAML (a top-level jobs:
// block) added to its spec.
func jobsGalerie(t *testing.T, jobsYAML string) *fixture {
	t.Helper()
	f := newFixture(t, time.Second)
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t)+"\n"+jobsYAML, galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if err := f.vault.Set(context.Background(), org, "galerie", "EXTRA", runExtraSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func (f *fixture) tick(t *testing.T, now string) {
	t.Helper()
	if err := f.srv.JobTick(context.Background(), utc(now)); err != nil {
		t.Fatalf("tick %s: %v", now, err)
	}
}

// jobRuns are job's runs, newest first.
func (f *fixture) jobRuns(t *testing.T, job string) []store.Run {
	t.Helper()
	rs, err := f.st.Runs(context.Background(), org, "galerie", job, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func countState(rs []store.Run, state string) int {
	n := 0
	for _, r := range rs {
		if r.State == state {
			n++
		}
	}
	return n
}

const hourlyJob = `jobs:
  nightly:
    service: api
    command: [rake, nightly]
    schedule: "0 * * * *"
    env:
      FOO: ` + jobEnvValue + `
    secrets: [EXTRA]
`

func TestJobTickFiresOnSchedule(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	f.tick(t, "2027-01-10T10:30:00Z")
	f.tick(t, "2027-01-10T10:59:59Z")
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("fired before its time: %+v", rs)
	}
	f.tick(t, "2027-01-10T11:00:20Z")
	f.tick(t, "2027-01-10T11:00:50Z")
	rs := f.jobRuns(t, "nightly")
	if len(rs) != 1 {
		t.Fatalf("runs %+v, want one", rs)
	}
	r := rs[0]
	if r.State != store.RunQueued || r.Trigger != store.TriggerSchedule || r.Actor != "system" || r.Job != "nightly" ||
		r.Service != "api" || r.Image != galerieImages["api"] || !slices.Equal(r.Command, []string{"rake", "nightly"}) ||
		!slices.Equal(r.EnvNames, []string{"FOO"}) || !slices.Equal(r.SecretNames, []string{"EXTRA"}) || r.Timeout != time.Hour {
		t.Errorf("run %+v", r)
	}
	last, ok, err := f.st.JobLastFire(context.Background(), org, "galerie", "nightly")
	if err != nil || !ok || !last.Equal(utc("2027-01-10T11:00:00Z")) {
		t.Errorf("last fire %v %v %v", last, ok, err)
	}
	// The node gets the job's env and secrets.
	nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 8)
	if err != nil || len(nr.Runs) != 1 {
		t.Fatalf("node runs %+v %v", nr, err)
	}
	if env := nr.Runs[0].Container.Env; env["FOO"] != jobEnvValue || env["EXTRA"] != runExtraSecret {
		t.Errorf("run env names %v", slices.Sorted(func(yield func(string) bool) {
			for k := range env {
				if !yield(k) {
					return
				}
			}
		}))
	}
	noRunSecretsIn(t, f, f.jobRuns(t, "nightly"))
}

func TestJobTickTimezone(t *testing.T) {
	f := jobsGalerie(t, `jobs:
  nightly:
    service: api
    command: [rake, nightly]
    schedule: "0 4 * * *"
    timezone: Europe/Paris
`)
	f.tick(t, "2027-01-10T02:00:00Z")
	f.tick(t, "2027-01-10T02:59:59Z")
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("fired early: %+v", rs)
	}
	f.tick(t, "2027-01-10T03:00:05Z") // 04:00:05 in Paris, winter
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one at 03:00 UTC", rs)
	}
}

func TestJobTickNewJobWaits(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	// The first tick ever falls just after a scheduled time: it does not fire.
	f.tick(t, "2027-01-10T11:00:30Z")
	f.tick(t, "2027-01-10T11:30:00Z")
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a new job fired at once: %+v", rs)
	}
	f.tick(t, "2027-01-10T12:00:10Z")
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one at its first time", rs)
	}
}

func TestJobTickCatchUpOnceWithinDeadline(t *testing.T) {
	f := jobsGalerie(t, `jobs:
  often:
    service: api
    command: [rake, often]
    schedule: "*/10 * * * *"
`)
	f.tick(t, "2027-01-10T10:00:30Z")
	// Down through 10:10, 10:20 and 10:30; back at 10:35, within the 1h deadline.
	f.tick(t, "2027-01-10T10:35:00Z")
	f.tick(t, "2027-01-10T10:36:00Z")
	rs := f.jobRuns(t, "often")
	if len(rs) != 1 || rs[0].State != store.RunQueued {
		t.Fatalf("runs %+v, want exactly one", rs)
	}
	last, _, _ := f.st.JobLastFire(context.Background(), org, "galerie", "often")
	if !last.Equal(utc("2027-01-10T10:30:00Z")) {
		t.Errorf("last fire %v", last)
	}
}

func TestJobTickNoBurstPastDeadline(t *testing.T) {
	f := jobsGalerie(t, `jobs:
  hourly:
    service: api
    command: [rake, hourly]
    schedule: "0 * * * *"
    starting_deadline: 30m
`)
	f.tick(t, "2027-01-10T10:00:30Z")
	// Down through 11:00, 12:00 and 13:00; back at 13:45, past the 30m deadline.
	f.tick(t, "2027-01-10T13:45:00Z")
	f.tick(t, "2027-01-10T13:50:00Z")
	rs := f.jobRuns(t, "hourly")
	if len(rs) != 1 || rs[0].State != store.RunSkipped || rs[0].Error != "missed its starting deadline" ||
		rs[0].Trigger != store.TriggerSchedule || rs[0].Actor != "system" {
		t.Fatalf("runs %+v, want one skipped record", rs)
	}
	last, _, _ := f.st.JobLastFire(context.Background(), org, "galerie", "hourly")
	if !last.Equal(utc("2027-01-10T13:00:00Z")) {
		t.Errorf("last fire %v", last)
	}
	if _, ok := findEntry(f.auditActions(t), "run.started"); ok {
		t.Error("a skipped run was audited")
	}
	if nr, _ := f.node.NodeRuns(context.Background(), f.nodeID, 8); len(nr.Runs) != 0 {
		t.Errorf("a skipped run reached the node: %+v", nr)
	}
	// The next time fires as usual.
	f.tick(t, "2027-01-10T14:00:10Z")
	if rs := f.jobRuns(t, "hourly"); countState(rs, store.RunQueued) != 1 {
		t.Errorf("runs after the next time %+v", rs)
	}
}

func TestJobConcurrencyForbidReplaceAllow(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, `jobs:
  forbid:
    service: api
    command: [sleep, "1000"]
    schedule: "*/10 * * * *"
  replace:
    service: api
    command: [sleep, "1000"]
    schedule: "*/10 * * * *"
    concurrency: replace
  allow:
    service: api
    command: [sleep, "1000"]
    schedule: "*/10 * * * *"
    concurrency: allow
`)
	f.tick(t, "2027-01-10T10:00:30Z")
	f.tick(t, "2027-01-10T10:10:05Z")
	// The node takes and starts the three runs.
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || len(nr.Runs) != 3 {
		t.Fatalf("node runs %+v %v", nr, err)
	}
	for _, r := range nr.Runs {
		if err := f.node.RunStarted(ctx, f.nodeID, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	first := map[string]string{}
	for _, j := range []string{"forbid", "replace", "allow"} {
		first[j] = f.jobRuns(t, j)[0].ID
	}
	f.tick(t, "2027-01-10T10:20:05Z")

	forbid := f.jobRuns(t, "forbid")
	if len(forbid) != 2 || forbid[0].State != store.RunSkipped || forbid[0].Error == "" ||
		forbid[1].ID != first["forbid"] || forbid[1].State != store.RunRunning || forbid[1].StopRequested {
		t.Errorf("forbid runs %+v", forbid)
	}
	replace := f.jobRuns(t, "replace")
	if len(replace) != 2 || replace[0].State != store.RunQueued || replace[1].ID != first["replace"] || !replace[1].StopRequested {
		t.Errorf("replace runs %+v", replace)
	}
	allow := f.jobRuns(t, "allow")
	if len(allow) != 2 || allow[0].State != store.RunQueued || allow[1].State != store.RunRunning || allow[1].StopRequested {
		t.Errorf("allow runs %+v", allow)
	}
	nr, err = f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || !slices.Equal(nr.Stops, []string{first["replace"]}) || len(nr.Runs) != 2 {
		t.Errorf("node runs after the second tick %+v %v", nr, err)
	}
}

func TestRemovedJobStops(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	f.tick(t, "2027-01-10T10:30:00Z")
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	f.tick(t, "2027-01-10T11:00:20Z")
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a removed job fired: %+v", rs)
	}
}

func TestRunJobManual(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, hourlyJob)
	info, err := f.owner.RunJob(ctx, "galerie", "nightly")
	if err != nil {
		t.Fatal(err)
	}
	if info.Job != "nightly" || info.Trigger != store.TriggerJob || info.Actor != ActorOwner || info.Service != "api" ||
		info.State != store.RunQueued || !slices.Equal(info.Command, []string{"rake", "nightly"}) ||
		!slices.Equal(info.EnvNames, []string{"FOO"}) || !slices.Equal(info.SecretNames, []string{"EXTRA"}) {
		t.Errorf("run info %+v", info)
	}
	e, ok := findEntry(f.auditActions(t), "run.started")
	if !ok || e.Data["run"] != info.ID || e.Data["job"] != "nightly" || e.Data["trigger"] != store.TriggerJob || e.Actor != ActorOwner {
		t.Errorf("run.started = %+v", e)
	}
	noRunSecretsIn(t, f, info)
	if strings.Contains(toJSON(t, f.auditActions(t)), jobEnvValue) {
		t.Error("the job's env value is in the audit log")
	}

	_, err = f.owner.RunJob(ctx, "galerie", "nope")
	wantStatus(t, err, http.StatusNotFound)
	_, err = f.owner.RunJob(ctx, "blog", "nightly")
	wantStatus(t, err, http.StatusNotFound)
	_, err = f.owner.RunJob(ctx, "galerie", "Bad_Job")
	wantStatus(t, err, http.StatusBadRequest)
	_, err = f.node.RunJob(ctx, "galerie", "nightly")
	wantStatus(t, err, http.StatusForbidden)
}

// finishJobRun has the node take, start and finish the job's queued run.
func finishJobRun(t *testing.T, f *fixture, id, state string, code *int) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil {
		t.Fatal(err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, id); err != nil {
		t.Fatal(err)
	}
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: state, ExitCode: code}); err != nil {
		t.Fatal(err)
	}
}

func jobWarnings(t *testing.T, f *fixture) []Warning {
	t.Helper()
	st, err := f.owner.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []Warning
	for _, w := range st.Warnings {
		if w.Kind == WarnJobFailed {
			out = append(out, w)
		}
	}
	return out
}

func TestWarnJobFailed(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, hourlyJob)
	if ws := jobWarnings(t, f); len(ws) != 0 {
		t.Fatalf("warnings before any run %+v", ws)
	}
	info, err := f.owner.RunJob(ctx, "galerie", "nightly")
	if err != nil {
		t.Fatal(err)
	}
	three := 3
	finishJobRun(t, f, info.ID, store.RunFailed, &three)
	r, err := f.st.Run(ctx, org, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	ws := jobWarnings(t, f)
	want := "job galerie/nightly failed at " + r.FinishedAt.UTC().Format(jobTimeFormat) + " (exit 3): sheerglass runs logs " + info.ID
	if len(ws) != 1 || ws[0].Message != want {
		t.Fatalf("warnings %+v, want %q", ws, want)
	}
	noRunSecretsIn(t, f, ws)

	// A later success clears it.
	info, err = f.owner.RunJob(ctx, "galerie", "nightly")
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	finishJobRun(t, f, info.ID, store.RunSucceeded, &zero)
	if ws := jobWarnings(t, f); len(ws) != 0 {
		t.Errorf("warnings after a success %+v", ws)
	}

	// A timeout warns too.
	info, err = f.owner.RunJob(ctx, "galerie", "nightly")
	if err != nil {
		t.Fatal(err)
	}
	finishJobRun(t, f, info.ID, store.RunTimedOut, nil)
	if ws := jobWarnings(t, f); len(ws) != 1 || !strings.Contains(ws[0].Message, info.ID) {
		t.Errorf("warnings after a timeout %+v", ws)
	}
}

func TestScheduledSuccessNotAudited(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	before := len(f.auditActions(t))
	f.tick(t, "2027-01-10T10:30:00Z")
	f.tick(t, "2027-01-10T11:00:10Z")
	rs := f.jobRuns(t, "nightly")
	if len(rs) != 1 {
		t.Fatalf("runs %+v", rs)
	}
	zero := 0
	finishJobRun(t, f, rs[0].ID, store.RunSucceeded, &zero)
	if es := f.auditActions(t); len(es) != before {
		t.Errorf("a successful scheduled run was audited: %+v", es[before:])
	}
	// A failed one is audited when it finishes, and only then.
	f.tick(t, "2027-01-10T12:00:10Z")
	rs = f.jobRuns(t, "nightly")
	one := 1
	finishJobRun(t, f, rs[0].ID, store.RunFailed, &one)
	es := f.auditActions(t)[before:]
	if len(es) != 1 || es[0].Action != "run.finished" || es[0].Data["run"] != rs[0].ID || es[0].Data["job"] != "nightly" {
		t.Errorf("audit after a failed scheduled run %+v", es)
	}
}

func TestJobTickSkipsABrokenApp(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, hourlyJob)
	// Another app whose stored spec no longer parses.
	if _, err := f.st.PutSpec(ctx, org, "broken", []byte("name: broken\nnot-a-field: 1\n"), "sha256:x"); err != nil {
		t.Fatal(err)
	}
	_ = f.srv.JobTick(ctx, utc("2027-01-10T10:30:00Z"))
	if err := f.srv.JobTick(ctx, utc("2027-01-10T11:00:10Z")); err == nil {
		t.Error("the broken app's error was not reported")
	}
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Errorf("the good app's job did not fire: %+v", rs)
	}
}
