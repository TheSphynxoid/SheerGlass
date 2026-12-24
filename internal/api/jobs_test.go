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
	f.deployJobs(t, jobsYAML)
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "galerie", "EXTRA", runExtraSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

// deployJobs deploys galerie with jobsYAML and marks the deployment done.
func (f *fixture) deployJobs(t *testing.T, jobsYAML string) {
	t.Helper()
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t)+"\n"+jobsYAML, galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
}

// baseTime is the next full hour. The scheduler's clock in most tests is
// near the real one, because the read paths judge lost runs by real time.
func baseTime() time.Time { return time.Now().UTC().Truncate(time.Hour).Add(time.Hour) }

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func (f *fixture) tick(t *testing.T, now time.Time) {
	t.Helper()
	if err := f.srv.JobTick(context.Background(), now); err != nil {
		t.Fatalf("tick %s: %v", now, err)
	}
}

// tickEvery ticks from from to to (inclusive) every step.
func (f *fixture) tickEvery(t *testing.T, from, to time.Time, step time.Duration) {
	t.Helper()
	for now := from; !now.After(to); now = now.Add(step) {
		f.tick(t, now)
	}
}

// jobRuns are job's runs, newest first, read from the store (no sweep).
func (f *fixture) jobRuns(t *testing.T, job string) []store.Run {
	t.Helper()
	rs, err := allApps(f.st, org).Runs(context.Background(), "galerie", job, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func (f *fixture) lastFire(t *testing.T, job string) time.Time {
	t.Helper()
	st, ok, err := allApps(f.st, org).JobState(context.Background(), "galerie", job)
	if err != nil || !ok {
		t.Fatalf("job state %v %v", ok, err)
	}
	return st.LastFire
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
	b := baseTime()
	f.tick(t, b.Add(-30*time.Minute))
	f.tick(t, b.Add(-time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("fired before its time: %+v", rs)
	}
	f.tick(t, b.Add(20*time.Second))
	f.tick(t, b.Add(50*time.Second))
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
	if last := f.lastFire(t, "nightly"); !last.Equal(b) {
		t.Errorf("last fire %v, want %v", last, b)
	}
	// The node gets the job's env and secrets.
	nr, err := f.node.NodeRuns(context.Background(), f.nodeID, 8)
	if err != nil || len(nr.Runs) != 1 {
		t.Fatalf("node runs %+v %v", nr, err)
	}
	if env := nr.Runs[0].Container.Env; env["FOO"] != jobEnvValue || env["EXTRA"] != runExtraSecret {
		t.Error("the run lacks the job's env or secret")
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
	f.tick(t, utc("2027-01-10T02:00:00Z"))
	f.tick(t, utc("2027-01-10T02:59:59Z"))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("fired early: %+v", rs)
	}
	f.tick(t, utc("2027-01-10T03:00:05Z")) // 04:00:05 in Paris, winter
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one at 03:00 UTC", rs)
	}
}

const dstJob = `jobs:
  dst:
    service: api
    command: [rake, dst]
    schedule: "30 2 * * *"
    timezone: Europe/Paris
    concurrency: allow
`

func TestJobTickDSTFallBackFiresOnce(t *testing.T) {
	f := jobsGalerie(t, dstJob)
	// 02:30 happens twice in Paris on 2027-10-31 (CEST, then CET).
	f.tickEvery(t, utc("2027-10-30T20:00:00Z"), utc("2027-10-31T20:00:00Z"), 10*time.Minute)
	rs := f.jobRuns(t, "dst")
	if len(rs) != 1 || !rs[0].CreatedAt.Equal(utc("2027-10-31T00:30:00Z")) {
		t.Fatalf("runs %+v, want one at 02:30 CEST", rs)
	}
	f.tickEvery(t, utc("2027-10-31T20:10:00Z"), utc("2027-11-01T02:00:00Z"), 10*time.Minute)
	if rs := f.jobRuns(t, "dst"); len(rs) != 2 || !rs[0].CreatedAt.Equal(utc("2027-11-01T01:30:00Z")) {
		t.Fatalf("runs %+v, want the next day's at 02:30 CET", rs)
	}
}

// A job that runs every hour or more often runs in both passes of the
// hour a fall-back repeats; only fixed-time jobs are run once.
func TestJobTickDSTFallBackHourlyKeepsTheRepeatedHour(t *testing.T) {
	for _, c := range []struct {
		schedule string
		want     []string
	}{
		{"0 * * * *", []string{"2027-10-31T00:00:00Z", "2027-10-31T01:00:00Z", "2027-10-31T02:00:00Z"}}, // 02:00 CEST, 02:00 CET, 03:00 CET
		{"*/15 * * * *", []string{"2027-10-31T00:00:00Z", "2027-10-31T00:15:00Z", "2027-10-31T00:30:00Z", "2027-10-31T00:45:00Z",
			"2027-10-31T01:00:00Z", "2027-10-31T01:15:00Z", "2027-10-31T01:30:00Z", "2027-10-31T01:45:00Z", "2027-10-31T02:00:00Z"}},
	} {
		f := jobsGalerie(t, strings.Replace(dstJob, `"30 2 * * *"`, `"`+c.schedule+`"`, 1))
		f.tick(t, utc("2027-10-30T23:50:00Z"))
		f.tickEvery(t, utc("2027-10-30T23:55:00Z"), utc("2027-10-31T02:00:00Z"), 5*time.Minute)
		var got []string
		for _, r := range f.jobRuns(t, "dst") {
			got = append(got, r.CreatedAt.UTC().Format(time.RFC3339))
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: runs at %v, want %v", c.schedule, got, c.want)
		}
	}
}

func TestJobTickDSTSpringForwardFiresAtTheChange(t *testing.T) {
	f := jobsGalerie(t, dstJob)
	// 02:30 does not exist in Paris on 2027-03-28: 02:00 CET becomes 03:00 CEST.
	f.tickEvery(t, utc("2027-03-27T20:00:00Z"), utc("2027-03-28T20:00:00Z"), 10*time.Minute)
	rs := f.jobRuns(t, "dst")
	if len(rs) != 1 || !rs[0].CreatedAt.Equal(utc("2027-03-28T01:00:00Z")) {
		t.Fatalf("runs %+v, want one at 03:00 CEST", rs)
	}
	f.tickEvery(t, utc("2027-03-28T20:10:00Z"), utc("2027-03-29T01:00:00Z"), 10*time.Minute)
	if rs := f.jobRuns(t, "dst"); len(rs) != 2 || !rs[0].CreatedAt.Equal(utc("2027-03-29T00:30:00Z")) {
		t.Fatalf("runs %+v, want the next day's at 02:30 CEST", rs)
	}
}

func TestJobTickNewJobWaits(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	b := baseTime()
	// The first tick ever falls just after a scheduled time: it does not fire.
	f.tick(t, b.Add(30*time.Second))
	f.tick(t, b.Add(30*time.Minute))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a new job fired at once: %+v", rs)
	}
	f.tick(t, b.Add(time.Hour+10*time.Second))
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
	b := baseTime()
	f.tick(t, b.Add(30*time.Second))
	// Down through :10, :20 and :30; back at :35, within the 1h deadline.
	f.tick(t, b.Add(35*time.Minute))
	f.tick(t, b.Add(36*time.Minute))
	rs := f.jobRuns(t, "often")
	if len(rs) != 1 || rs[0].State != store.RunQueued {
		t.Fatalf("runs %+v, want exactly one", rs)
	}
	if last := f.lastFire(t, "often"); !last.Equal(b.Add(30 * time.Minute)) {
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
	b := baseTime()
	f.tick(t, b.Add(30*time.Second))
	// Down through three hours; back 45m after the last one, past the 30m deadline.
	f.tick(t, b.Add(3*time.Hour+45*time.Minute))
	f.tick(t, b.Add(3*time.Hour+50*time.Minute))
	rs := f.jobRuns(t, "hourly")
	if len(rs) != 1 || rs[0].State != store.RunSkipped || rs[0].Error != "missed its starting deadline" ||
		rs[0].Trigger != store.TriggerSchedule || rs[0].Actor != "system" {
		t.Fatalf("runs %+v, want one skipped record", rs)
	}
	if last := f.lastFire(t, "hourly"); !last.Equal(b.Add(3 * time.Hour)) {
		t.Errorf("last fire %v", last)
	}
	if _, ok := findEntry(f.auditActions(t), "run.started"); ok {
		t.Error("a skipped run was audited")
	}
	if nr, _ := f.node.NodeRuns(context.Background(), f.nodeID, 8); len(nr.Runs) != 0 {
		t.Errorf("a skipped run reached the node: %+v", nr)
	}
	// The next time fires as usual.
	f.tick(t, b.Add(4*time.Hour+10*time.Second))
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
    timeout: 24h
  replace:
    service: api
    command: [sleep, "1000"]
    schedule: "*/10 * * * *"
    timeout: 24h
    concurrency: replace
  allow:
    service: api
    command: [sleep, "1000"]
    schedule: "*/10 * * * *"
    timeout: 24h
    concurrency: allow
`)
	b := baseTime()
	f.tick(t, b.Add(30*time.Second))
	f.tick(t, b.Add(10*time.Minute+5*time.Second))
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
	f.tick(t, b.Add(20*time.Minute+5*time.Second))

	forbid := f.jobRuns(t, "forbid")
	if len(forbid) != 2 || forbid[0].State != store.RunSkipped || forbid[0].Error == "" ||
		forbid[1].ID != first["forbid"] || forbid[1].State != store.RunRunning || forbid[1].StopRequested {
		t.Errorf("forbid runs %+v", forbid)
	}
	replace := f.jobRuns(t, "replace")
	if len(replace) != 2 || replace[0].State != store.RunQueued || replace[1].ID != first["replace"] || !replace[1].StopRequested {
		t.Errorf("replace runs %+v", replace)
	}
	if e, ok := findEntry(f.auditActions(t), "run.stop"); !ok || e.Actor != ActorSystem || e.Data["run"] != first["replace"] ||
		e.Data["job"] != "replace" {
		t.Errorf("run.stop = %+v", e)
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

func TestJobForbidAgainstAQueuedRun(t *testing.T) {
	f := jobsGalerie(t, `jobs:
  often:
    service: api
    command: [rake, often]
    schedule: "*/10 * * * *"
`)
	b := baseTime()
	f.tick(t, b.Add(30*time.Second))
	f.tick(t, b.Add(10*time.Minute+5*time.Second))
	f.tick(t, b.Add(20*time.Minute+5*time.Second)) // the first run is still queued
	rs := f.jobRuns(t, "often")
	if len(rs) != 2 || rs[0].State != store.RunSkipped || rs[1].State != store.RunQueued {
		t.Fatalf("runs %+v, want a skipped record behind the queued run", rs)
	}
}

func TestJobSkipsDoNotHideAFailedRun(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, `jobs:
  minutely:
    service: api
    command: [sleep, "1000"]
    schedule: "* * * * *"
    timeout: 2h
`)
	b := baseTime()
	f.tick(t, b.Add(5*time.Second))
	f.tick(t, b.Add(time.Minute+5*time.Second))
	rs := f.jobRuns(t, "minutely")
	if len(rs) != 1 {
		t.Fatalf("runs %+v, want one", rs)
	}
	hung := rs[0].ID
	if _, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil {
		t.Fatal(err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, hung); err != nil {
		t.Fatal(err)
	}
	// The run hangs through 60 ticks: one skipped record stands for them.
	f.tickEvery(t, b.Add(2*time.Minute+5*time.Second), b.Add(61*time.Minute+5*time.Second), time.Minute)
	rs = f.jobRuns(t, "minutely")
	if len(rs) != 2 || rs[0].State != store.RunSkipped || rs[1].ID != hung {
		t.Fatalf("runs %+v, want one skipped record and the hung run", rs)
	}
	if last := f.lastFire(t, "minutely"); !last.Equal(b.Add(61 * time.Minute)) {
		t.Errorf("last fire %v", last)
	}
	if err := f.node.FinishRun(ctx, f.nodeID, hung, RunFinish{State: store.RunTimedOut}); err != nil {
		t.Fatal(err)
	}
	f.tick(t, b.Add(62*time.Minute+5*time.Second)) // fires anew, pruning as it inserts
	rs = f.jobRuns(t, "minutely")
	if i := slices.IndexFunc(rs, func(r store.Run) bool { return r.ID == hung }); i < 0 || rs[i].State != store.RunTimedOut {
		t.Fatalf("runs %+v, want the timed out run kept", rs)
	}
	if ws := jobWarnings(t, f); len(ws) != 1 || !strings.Contains(ws[0].Message, hung) {
		t.Errorf("warnings %+v, want the timed out run", ws)
	}
}

func TestJobReplaceDoesNotStopTwice(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, `jobs:
  replace:
    service: api
    command: [sleep, "1000"]
    schedule: "*/10 * * * *"
    timeout: 24h
    concurrency: replace
`)
	b := baseTime()
	f.tick(t, b.Add(30*time.Second))
	f.tick(t, b.Add(10*time.Minute+5*time.Second))
	first := f.jobRuns(t, "replace")[0].ID
	if _, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil {
		t.Fatal(err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, first); err != nil {
		t.Fatal(err)
	}
	f.tick(t, b.Add(20*time.Minute+5*time.Second)) // asks first to stop
	f.tick(t, b.Add(30*time.Minute+5*time.Second)) // first still running, already asked
	n := 0
	for _, e := range f.auditActions(t) {
		if e.Action == "run.stop" && e.Data["run"] == first {
			n++
		}
	}
	if n != 1 {
		t.Errorf("run.stop for the first run audited %d times, want 1", n)
	}
}

func TestJobThatCannotStartIsRecordedFailed(t *testing.T) {
	f := newFixture(t, time.Second)
	// Deployed but never done: there is no live image to run.
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t)+"\n"+`jobs:
  nightly:
    service: api
    command: [rake, nightly]
    schedule: "0 * * * *"
`, galerieImages); err != nil {
		t.Fatal(err)
	}
	b := baseTime()
	f.tick(t, b.Add(-30*time.Minute))
	f.tick(t, b.Add(20*time.Second))
	f.tick(t, b.Add(50*time.Second))
	rs := f.jobRuns(t, "nightly")
	if len(rs) != 1 || rs[0].State != store.RunFailed || !strings.HasPrefix(rs[0].Error, "could not start: ") ||
		!strings.Contains(rs[0].Error, "live image") || rs[0].Actor != ActorSystem {
		t.Fatalf("runs %+v, want one failed record", rs)
	}
	if last := f.lastFire(t, "nightly"); !last.Equal(b) {
		t.Errorf("last fire %v", last)
	}
	if e, ok := findEntry(f.auditActions(t), "run.finished"); !ok || e.Actor != ActorSystem || e.Data["run"] != rs[0].ID ||
		e.Data["state"] != store.RunFailed {
		t.Errorf("run.finished = %+v", e)
	}
	if ws := jobWarnings(t, f); len(ws) != 1 || !strings.Contains(ws[0].Message, "(did not run)") {
		t.Errorf("warnings %+v", ws)
	}
}

func TestJobLastFireSavedWithTheRun(t *testing.T) {
	ctx := context.Background()
	f := jobsGalerie(t, hourlyJob)
	b := baseTime()
	f.tick(t, b.Add(-30*time.Minute))
	// Saving the job's state fails: the run must not be kept either.
	store.TriggersForTest(t, f.st)
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `CREATE TRIGGER block_job_state BEFORE UPDATE ON job_state
		BEGIN SELECT RAISE(ABORT, 'job_state blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.JobTick(ctx, b.Add(20*time.Second)); err == nil {
		t.Fatal("the failed save was not reported")
	}
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a run was kept without its last fire: %+v", rs)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DROP TRIGGER block_job_state`); err != nil {
		t.Fatal(err)
	}
	f.tick(t, b.Add(30*time.Second))
	f.tick(t, b.Add(40*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one", rs)
	}
}

// A job whose last fire is "after now", written by a clock that was ahead
// and was put right, starts afresh: it fires at its next time, not after the
// time that clock gave.
func TestJobLastFireAheadStartsAfresh(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	b := baseTime()
	f.tick(t, b.Add(365*24*time.Hour-30*time.Minute)) // the clock a year ahead
	f.tick(t, b.Add(-30*time.Minute))                 // put right
	f.tick(t, b.Add(20*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one at its next time", rs)
	}
}

func TestJobScheduleChangeStartsAfresh(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	b := baseTime()
	f.tick(t, b.Add(-30*time.Minute))
	// Every 5 minutes now: counted from the old last fire, :35 to :00 would be due.
	f.deployJobs(t, strings.Replace(hourlyJob, `"0 * * * *"`, `"*/5 * * * *"`, 1))
	f.tick(t, b.Add(20*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a changed schedule fired for its old last fire: %+v", rs)
	}
	f.tick(t, b.Add(5*time.Minute+10*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one at the new schedule's first time", rs)
	}
}

func TestRemovedJobStops(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	b := baseTime()
	f.tick(t, b.Add(-30*time.Minute))
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	f.tick(t, b.Add(20*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a removed job fired: %+v", rs)
	}
	// Added again, it waits for its next time like a new job.
	f.deployJobs(t, hourlyJob)
	f.tick(t, b.Add(30*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 0 {
		t.Fatalf("a re-added job fired at once: %+v", rs)
	}
	f.tick(t, b.Add(time.Hour+10*time.Second))
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Fatalf("runs %+v, want one", rs)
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
	// Its end is audited even when it succeeds.
	zero := 0
	finishJobRun(t, f, info.ID, store.RunSucceeded, &zero)
	if e, ok := findEntry(f.auditActions(t), "run.finished"); !ok || e.Data["run"] != info.ID || e.Data["state"] != store.RunSucceeded {
		t.Errorf("run.finished = %+v", e)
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
	r, err := allApps(f.st, org).Run(ctx, info.ID)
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
	b := baseTime()
	before := len(f.auditActions(t))
	f.tick(t, b.Add(-30*time.Minute))
	f.tick(t, b.Add(10*time.Second))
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
	f.tick(t, b.Add(time.Hour+10*time.Second))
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
	if _, err := allApps(f.st, org).PutSpec(ctx, "broken", []byte("name: broken\nnot-a-field: 1\n")); err != nil {
		t.Fatal(err)
	}
	b := baseTime()
	_ = f.srv.JobTick(ctx, b.Add(-30*time.Minute))
	if err := f.srv.JobTick(ctx, b.Add(10*time.Second)); err == nil {
		t.Error("the broken app's error was not reported")
	}
	if rs := f.jobRuns(t, "nightly"); len(rs) != 1 {
		t.Errorf("the good app's job did not fire: %+v", rs)
	}
}
