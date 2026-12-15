package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func sampleRun(id string) Run {
	return Run{Org: "default", ID: id, App: "shop", Service: "web", Trigger: TriggerManual, Actor: "owner",
		NodeID: "n1", Image: "img:1", Command: []string{"rake", "db:migrate"},
		EnvNames: []string{"A"}, SecretNames: []string{"S"}, PendingEnv: map[string]string{"A": "1"},
		Timeout: time.Hour, State: RunQueued, CreatedAt: time.Now().UTC().Truncate(time.Nanosecond)}
}

func TestRunRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	r := sampleRun("r1")
	if err := scopeAll(s, "default").InsertRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := scopeAll(s, "default").Run(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if got.App != "shop" || got.Image != "img:1" || len(got.Command) != 2 || got.Command[1] != "db:migrate" ||
		got.EnvNames[0] != "A" || got.SecretNames[0] != "S" || got.PendingEnv["A"] != "1" ||
		got.Timeout != time.Hour || got.State != RunQueued || got.ExitCode != nil || !got.CreatedAt.Equal(r.CreatedAt) ||
		!got.FetchedAt.IsZero() || !got.StartedAt.IsZero() || !got.FinishedAt.IsZero() || got.StopRequested {
		t.Fatalf("got %+v", got)
	}
	if _, err := scopeAll(s, "default").Run(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := scopeAll(s, "other").Run(ctx, "r1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other org err = %v", err)
	}
}

func TestRunPendingEnvClearedOnFetch(t *testing.T) {
	s := openTest(t)
	grantNodes(t, s, "default", "n1", "n2")
	ctx := context.Background()
	if err := scopeAll(s, "default").InsertRun(ctx, sampleRun("r1")); err != nil {
		t.Fatal(err)
	}
	pend, err := s.ForNode("n1").PendingRuns(ctx)
	if err != nil || len(pend) != 1 || pend[0].PendingEnv["A"] != "1" {
		t.Fatalf("pending = %+v %v", pend, err)
	}
	if other, _ := s.ForNode("n2").PendingRuns(ctx); len(other) != 0 {
		t.Fatalf("other node saw %d", len(other))
	}
	at := time.Now().UTC()
	if ok, err := s.ForNode("n1").ClaimRun(ctx, "r1", at); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if ok, err := s.ForNode("n1").ClaimRun(ctx, "r1", at); err != nil || ok {
		t.Fatalf("second claim: %v %v", ok, err)
	}
	if ok, err := s.ForNode("n1").ClaimRun(ctx, "nope", at); err != nil || ok {
		t.Fatalf("unknown claim: %v %v", ok, err)
	}
	got, _ := scopeAll(s, "default").Run(ctx, "r1")
	if got.PendingEnv != nil || got.FetchedAt.IsZero() {
		t.Fatalf("got %+v", got)
	}
	var isNull bool
	if err := s.db.QueryRow(`SELECT pending_env IS NULL FROM runs WHERE id='r1'`).Scan(&isNull); err != nil || !isNull {
		t.Fatalf("pending_env not NULL: %v %v", isNull, err)
	}
	// A run with no pending env stores NULL too.
	r := sampleRun("r2")
	r.PendingEnv = nil
	if err := scopeAll(s, "default").InsertRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT pending_env IS NULL FROM runs WHERE id='r2'`).Scan(&isNull); err != nil || !isNull {
		t.Fatalf("empty pending_env not NULL")
	}
	// A run never fetched cannot start.
	if err := s.ForNode("n1").StartRun(ctx, "r2", at); !errors.Is(err, ErrRunFinished) {
		t.Fatalf("unfetched run started: %v", err)
	}
	if ok, err := s.ForNode("n1").ClaimRun(ctx, "r2", at); err != nil || !ok {
		t.Fatalf("claim r2: %v %v", ok, err)
	}
	// Running with stop requested is pending; running without is not.
	if err := s.ForNode("n1").StartRun(ctx, "r1", at); err != nil {
		t.Fatal(err)
	}
	if err := s.ForNode("n1").StartRun(ctx, "r2", at); err != nil {
		t.Fatal(err)
	}
	pend, _ = s.ForNode("n1").PendingRuns(ctx)
	if len(pend) != 0 {
		t.Fatalf("running runs pending: %d", len(pend))
	}
	if err := scopeAll(s, "default").RequestStop(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	pend, _ = s.ForNode("n1").PendingRuns(ctx)
	if len(pend) != 1 || pend[0].ID != "r1" || !pend[0].StopRequested {
		t.Fatalf("pending = %+v", pend)
	}
	if err := scopeAll(s, "default").RequestStop(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestAppendRunOutputKeepsTailAndRejectsWrongOffset(t *testing.T) {
	s := openTest(t)
	grantNodes(t, s, "default", "n1", "n2")
	ctx := context.Background()
	if err := scopeAll(s, "default").InsertRun(ctx, sampleRun("r1")); err != nil {
		t.Fatal(err)
	}
	total := 300 << 10
	all := make([]byte, total)
	for i := range all {
		all[i] = byte(i % 251)
	}
	var off int64
	for off < int64(total) {
		end := off + 10000
		if end > int64(total) {
			end = int64(total)
		}
		n, err := s.ForNode("n1").AppendRunOutput(ctx, "r1", off, all[off:end])
		if err != nil || n != end {
			t.Fatalf("append at %d = %d %v", off, n, err)
		}
		// duplicate is not written twice
		if n, err := s.ForNode("n1").AppendRunOutput(ctx, "r1", off, all[off:end]); err != nil || n != end {
			t.Fatalf("dup at %d = %d %v", off, n, err)
		}
		off = end
	}
	var stored int
	if err := s.db.QueryRow(`SELECT length(output) FROM runs WHERE id='r1'`).Scan(&stored); err != nil || stored != MaxRunOutput {
		t.Fatalf("stored = %d %v", stored, err)
	}
	data, start, tot, err := scopeAll(s, "default").RunOutput(ctx, "r1", 0)
	if err != nil || tot != int64(total) || start != int64(total-MaxRunOutput) || !bytes.Equal(data, all[total-MaxRunOutput:]) {
		t.Fatalf("start=%d total=%d len=%d err=%v", start, tot, len(data), err)
	}
	if n, err := s.ForNode("n1").AppendRunOutput(ctx, "r1", 5, []byte("x")); err != nil || n != int64(total) {
		t.Fatalf("wrong offset = %d %v", n, err)
	}
	if _, err := s.ForNode("n1").AppendRunOutput(ctx, "nope", 0, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunOutputFromOffset(t *testing.T) {
	s := openTest(t)
	grantNodes(t, s, "default", "n1", "n2")
	ctx := context.Background()
	if err := scopeAll(s, "default").InsertRun(ctx, sampleRun("r1")); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("a"), MaxRunOutput)
	if _, err := s.ForNode("n1").AppendRunOutput(ctx, "r1", 0, big); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ForNode("n1").AppendRunOutput(ctx, "r1", int64(MaxRunOutput), []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	data, start, total, err := scopeAll(s, "default").RunOutput(ctx, "r1", 0)
	if err != nil || start != 10 || total != int64(MaxRunOutput)+10 || len(data) != MaxRunOutput {
		t.Fatalf("start=%d total=%d len=%d %v", start, total, len(data), err)
	}
	data, start, total, err = scopeAll(s, "default").RunOutput(ctx, "r1", int64(MaxRunOutput))
	if err != nil || start != int64(MaxRunOutput) || string(data) != "0123456789" || total != int64(MaxRunOutput)+10 {
		t.Fatalf("start=%d data=%q %v", start, data, err)
	}
	data, start, total, err = scopeAll(s, "default").RunOutput(ctx, "r1", total)
	if err != nil || len(data) != 0 || start != total {
		t.Fatalf("at end: start=%d len=%d %v", start, len(data), err)
	}
	if _, _, _, err := scopeAll(s, "default").RunOutput(ctx, "nope", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestFinishRunOnce(t *testing.T) {
	s := openTest(t)
	grantNodes(t, s, "default", "n1", "n2")
	ctx := context.Background()
	if err := scopeAll(s, "default").InsertRun(ctx, sampleRun("r1")); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	if _, err := s.ForNode("n1").ClaimRun(ctx, "r1", at); err != nil {
		t.Fatal(err)
	}
	if err := s.ForNode("n1").StartRun(ctx, "r1", at); err != nil {
		t.Fatal(err)
	}
	got, _ := scopeAll(s, "default").Run(ctx, "r1")
	if got.State != RunRunning || got.StartedAt.IsZero() {
		t.Fatalf("got %+v", got)
	}
	code := 3
	if err := s.ForNode("n1").FinishRun(ctx, "r1", RunFailed, &code, "boom", at); err != nil {
		t.Fatal(err)
	}
	got, _ = scopeAll(s, "default").Run(ctx, "r1")
	if got.State != RunFailed || got.ExitCode == nil || *got.ExitCode != 3 || got.Error != "boom" || got.FinishedAt.IsZero() {
		t.Fatalf("got %+v", got)
	}
	if err := s.ForNode("n1").FinishRun(ctx, "r1", RunSucceeded, nil, "", at); err == nil {
		t.Fatal("second finish accepted")
	}
	got, _ = scopeAll(s, "default").Run(ctx, "r1")
	if got.State != RunFailed {
		t.Fatalf("state changed to %s", got.State)
	}
	if err := s.ForNode("n1").StartRun(ctx, "r1", at); err == nil {
		t.Fatal("finished run started")
	}
	// A queued run can finish directly (skipped).
	if err := scopeAll(s, "default").InsertRun(ctx, sampleRun("r2")); err != nil {
		t.Fatal(err)
	}
	// SheerGlass's own finish, through an all-apps handle.
	if err := scopeAll(s, "default").FinishRun(ctx, "r2", RunSkipped, nil, "overlap", at); err != nil {
		t.Fatal(err)
	}
	if err := s.ForNode("n1").FinishRun(ctx, "nope", RunFailed, nil, "", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestInsertRunPrunesSkippedApart(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	mk := func(id string, i int, state string) Run {
		r := sampleRun(id)
		r.Service, r.Job, r.State = "web", "nightly", state
		r.CreatedAt = base.Add(time.Duration(i) * time.Second)
		return r
	}
	if err := scopeAll(s, "default").InsertRun(ctx, mk("failed", 0, RunFailed)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 60; i++ {
		if err := scopeAll(s, "default").InsertRun(ctx, mk(fmt.Sprintf("s%02d", i), i, RunSkipped)); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := scopeAll(s, "default").Runs(ctx, "shop", "nightly", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 11 || rs[0].ID != "s60" || rs[9].ID != "s51" || rs[10].ID != "failed" {
		ids := make([]string, len(rs))
		for i, r := range rs {
			ids[i] = r.ID
		}
		t.Fatalf("runs %v, want the newest 10 skips and the failed run", ids)
	}
}

func TestInsertRunPrunesHistory(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	mk := func(id, svc, job string, i int, state string) Run {
		r := sampleRun(id)
		r.Service, r.Job, r.State = svc, job, state
		r.CreatedAt = base.Add(time.Duration(i) * time.Second)
		return r
	}
	// one running run, oldest of its job
	if err := scopeAll(s, "default").InsertRun(ctx, mk("running", "web", "nightly", 0, RunRunning)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 55; i++ {
		if err := scopeAll(s, "default").InsertRun(ctx, mk(fmt.Sprintf("j%02d", i), "web", "nightly", i, RunSucceeded)); err != nil {
			t.Fatal(err)
		}
	}
	// another job and another app are untouched
	if err := scopeAll(s, "default").InsertRun(ctx, mk("other", "web", "weekly", 1, RunSucceeded)); err != nil {
		t.Fatal(err)
	}
	count := func(where string, args ...any) int {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM runs WHERE `+where, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`job='nightly' AND state='succeeded'`); n != 50 {
		t.Fatalf("finished kept = %d", n)
	}
	if n := count(`id='running'`); n != 1 {
		t.Fatal("running run pruned")
	}
	if n := count(`id='j01'`) + count(`id='j05'`); n != 0 {
		t.Fatal("oldest not pruned")
	}
	if n := count(`id='j06'`); n != 1 {
		t.Fatal("newest 50 not kept")
	}
	if n := count(`id='other'`); n != 1 {
		t.Fatal("other job pruned")
	}
	// one-off runs prune per service
	for i := 1; i <= 55; i++ {
		if err := scopeAll(s, "default").InsertRun(ctx, mk(fmt.Sprintf("w%02d", i), "web", "", i, RunFailed)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 3; i++ {
		if err := scopeAll(s, "default").InsertRun(ctx, mk(fmt.Sprintf("a%02d", i), "api", "", i, RunFailed)); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(`service='web' AND job=''`); n != 50 {
		t.Fatalf("web one-offs = %d", n)
	}
	if n := count(`service='api' AND job=''`); n != 3 {
		t.Fatalf("api one-offs = %d", n)
	}
	if n := count(`job='nightly'`); n != 51 {
		t.Fatalf("job runs changed by one-off prune: %d", n)
	}
	// Runs lists newest first and filters by job.
	rs, err := scopeAll(s, "default").Runs(ctx, "shop", "weekly", 10)
	if err != nil || len(rs) != 1 || rs[0].ID != "other" {
		t.Fatalf("runs = %+v %v", rs, err)
	}
	rs, err = scopeAll(s, "default").Runs(ctx, "shop", "", 5)
	if err != nil || len(rs) != 5 {
		t.Fatalf("runs = %d %v", len(rs), err)
	}
	for i := 1; i < len(rs); i++ {
		if rs[i].CreatedAt.After(rs[i-1].CreatedAt) {
			t.Fatal("not newest first")
		}
	}
}

func TestJobState(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, ok, err := scopeAll(s, "default").JobState(ctx, "shop", "nightly"); err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	if err := scopeAll(s, "default").SetJobState(ctx, "shop", "nightly", JobState{LastFire: at, Schedule: "0 4 * * * UTC"}); err != nil {
		t.Fatal(err)
	}
	later := at.Add(time.Hour)
	if err := scopeAll(s, "default").SetJobState(ctx, "shop", "nightly", JobState{LastFire: later, Schedule: "0 5 * * * UTC"}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := scopeAll(s, "default").JobState(ctx, "shop", "nightly")
	if err != nil || !ok || !got.LastFire.Equal(later) || got.Schedule != "0 5 * * * UTC" {
		t.Fatalf("got %+v %v %v", got, ok, err)
	}
	if _, ok, _ := scopeAll(s, "other").JobState(ctx, "shop", "nightly"); ok {
		t.Fatal("leaked across orgs")
	}

	// DeleteJobStates forgets the app's jobs not kept, and nothing else.
	for _, k := range []struct{ org, app, job string }{{"default", "shop", "weekly"}, {"default", "blog", "nightly"}, {"other", "shop", "weekly"}} {
		if err := scopeAll(s, k.org).SetJobState(ctx, k.app, k.job, JobState{LastFire: at}); err != nil {
			t.Fatal(err)
		}
	}
	if err := scopeAll(s, "default").DeleteJobStates(ctx, "shop", []string{"nightly"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		org, app, job string
		want          bool
	}{{"default", "shop", "nightly", true}, {"default", "shop", "weekly", false}, {"default", "blog", "nightly", true}, {"other", "shop", "weekly", true}} {
		if _, ok, err := scopeAll(s, c.org).JobState(ctx, c.app, c.job); err != nil || ok != c.want {
			t.Errorf("%+v: ok=%v err=%v", c, ok, err)
		}
	}
	if err := scopeAll(s, "default").DeleteJobStates(ctx, "shop", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := scopeAll(s, "default").JobState(ctx, "shop", "nightly"); ok {
		t.Error("an app with no jobs kept its job state")
	}
}

func TestMigration0015OnExistingDB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scopeAll(s, "default").PutSpec(context.Background(), "a", []byte("x"), "d"); err != nil {
		t.Fatal(err)
	}
	// Rewind to the state before 0015: no tables, migration forgotten.
	for _, q := range []string{`DROP TABLE runs`, `DROP TABLE job_state`, `DELETE FROM schema_migrations WHERE version=15`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, v, err := scopeAll(s, "default").LatestSpec(context.Background(), "a"); err != nil || v != 1 {
		t.Fatalf("existing data lost: %d %v", v, err)
	}
	if err := scopeAll(s, "default").InsertRun(context.Background(), sampleRun("r1")); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "default").SetJobState(context.Background(), "a", "j", JobState{LastFire: time.Now(), Schedule: "0 4 * * * UTC"}); err != nil {
		t.Fatal(err)
	}
	if st, ok, err := scopeAll(s, "default").JobState(context.Background(), "a", "j"); err != nil || !ok || st.Schedule != "0 4 * * * UTC" {
		t.Fatalf("job state %+v %v %v", st, ok, err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version=15`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0015 rows = %d %v", n, err)
	}
}

// Every run, job state and known-command statement on the handle sees only
// its organisation's rows and, on an app handle, only its apps'.
func TestRunsAndJobStatesStayInScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	one, every := scopedPair(t, s)
	at := time.Unix(1000, 0)
	for _, org := range []string{"o1", "o2"} {
		for _, app := range []string{"a", "b"} {
			h := scopeAll(s, org)
			r := sampleRun("r-" + org + "-" + app)
			r.Org, r.App, r.Job, r.State, r.Actor = "", app, "nightly", RunSucceeded, org+"/"+app
			if err := h.InsertRun(ctx, r); err != nil {
				t.Fatal(err)
			}
			if err := h.SetJobState(ctx, app, "nightly", JobState{LastFire: at, Schedule: org + "/" + app}); err != nil {
				t.Fatal(err)
			}
			if err := h.RecordCommand(ctx, "acc", app, "h"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r, err := every.Run(ctx, "r-o1-b"); err != nil || r.Actor != "o1/b" {
		t.Errorf("every Run(o1 b) = %+v, %v", r, err)
	}
	if _, err := every.Run(ctx, "r-o2-a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("every Run(o2's): err = %v", err)
	}
	if _, err := one.Run(ctx, "r-o1-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("one Run(b): err = %v", err)
	}
	if rs, err := every.Runs(ctx, "b", "", 0); err != nil || len(rs) != 1 || rs[0].Actor != "o1/b" {
		t.Errorf("every Runs(b) = %+v, %v", rs, err)
	}
	if rs, err := one.Runs(ctx, "b", "nightly", 0); err != nil || len(rs) != 0 {
		t.Errorf("one Runs(b) = %+v, %v", rs, err)
	}
	if rs, err := one.Runs(ctx, "a", "", 0); err != nil || len(rs) != 1 || rs[0].Actor != "o1/a" {
		t.Errorf("one Runs(a) = %+v, %v", rs, err)
	}
	if err := one.RequestStop(ctx, "r-o1-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("one RequestStop(b): err = %v", err)
	}
	if err := every.RequestStop(ctx, "r-o2-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("every RequestStop(o2's): err = %v", err)
	}
	r := sampleRun("r-new")
	r.Org, r.App = "", "b"
	if err := one.InsertRun(ctx, r); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one InsertRun(b): err = %v", err)
	}
	r.Org = "o2"
	if err := every.InsertRun(ctx, r); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("every InsertRun(of o2): err = %v", err)
	}
	if st, ok, err := every.JobState(ctx, "b", "nightly"); err != nil || !ok || st.Schedule != "o1/b" {
		t.Errorf("every JobState(b) = %+v, %v, %v", st, ok, err)
	}
	if _, ok, err := one.JobState(ctx, "b", "nightly"); err != nil || ok {
		t.Errorf("one JobState(b) = %v, %v", ok, err)
	}
	if err := one.SetJobState(ctx, "b", "nightly", JobState{Schedule: "x"}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one SetJobState(b): err = %v", err)
	}
	if err := one.DeleteJobStates(ctx, "b", nil); err != nil {
		t.Fatal(err)
	}
	if known, err := every.KnownCommand(ctx, "acc", "b", "h"); err != nil || !known {
		t.Errorf("every KnownCommand(b) = %v, %v", known, err)
	}
	if known, err := one.KnownCommand(ctx, "acc", "b", "h"); err != nil || known {
		t.Errorf("one KnownCommand(b) = %v, %v", known, err)
	}
	if err := one.RecordCommand(ctx, "acc", "b", "h2"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one RecordCommand(b): err = %v", err)
	}
	// o1's all-apps writes leave o2 alone.
	if err := every.SetJobState(ctx, "b", "nightly", JobState{LastFire: at, Schedule: "changed"}); err != nil {
		t.Fatal(err)
	}
	if err := every.DeleteJobStates(ctx, "a", nil); err != nil {
		t.Fatal(err)
	}
	if err := every.RequestStop(ctx, "r-o1-a"); err != nil {
		t.Fatal(err)
	}
	o2 := scopeAll(s, "o2")
	for _, app := range []string{"a", "b"} {
		if st, ok, err := o2.JobState(ctx, app, "nightly"); err != nil || !ok || st.Schedule != "o2/"+app {
			t.Errorf("o2 JobState(%s) = %+v, %v, %v", app, st, ok, err)
		}
		if r, err := o2.Run(ctx, "r-o2-"+app); err != nil || r.StopRequested {
			t.Errorf("o2 Run(%s) = %+v, %v", app, r, err)
		}
	}
	if st, ok, err := every.JobState(ctx, "b", "nightly"); err != nil || !ok || st.Schedule != "changed" {
		t.Errorf("o1 JobState(b) = %+v, %v, %v", st, ok, err)
	}
	if _, ok, _ := every.JobState(ctx, "a", "nightly"); ok {
		t.Error("o1 a's job state outlived DeleteJobStates")
	}
}

// grantNodes makes the box's nodes and grants each to org.
func grantNodes(t *testing.T, s *Store, org string, nodes ...string) {
	t.Helper()
	ctx := context.Background()
	for _, n := range nodes {
		if err := s.UpsertNode(ctx, Node{ID: n, Name: n}); err != nil {
			t.Fatal(err)
		}
		if err := s.GrantNode(ctx, n, org, "test", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
}
