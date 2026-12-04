package api

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const (
	runEnvValue    = "run-env-s3ntinel-value"
	runExtraSecret = "run-extra-s3cr3t-value"
)

// runnableGalerie is galerie deployed on its node, the deployment done, and
// an extra secret EXTRA set for it.
func runnableGalerie(t *testing.T) *fixture {
	t.Helper()
	f := deployedGalerie(t)
	markDone(t, f, "galerie")
	if err := f.vault.Set(context.Background(), org, "galerie", "EXTRA", runExtraSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

// markDone marks app's latest deployment done, as the node's report would.
func markDone(t *testing.T, f *fixture, app string) {
	t.Helper()
	ctx := context.Background()
	deps, err := f.st.Deployments(ctx, org, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = DeployDone, time.Now()
	if err := f.st.PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
}

func migrateReq() RunRequest {
	return RunRequest{Service: "api", Command: []string{"rake", "db:migrate"},
		Env: map[string]string{"FOO": runEnvValue}, Secrets: []string{"EXTRA"}}
}

// noRunSecretsIn fails if any audit entry or v carries a secret or env value.
func noRunSecretsIn(t *testing.T, f *fixture, vs ...any) {
	t.Helper()
	noSecretsIn(t, f, vs...)
	var texts []string
	for _, e := range f.auditActions(t) {
		texts = append(texts, e.Action+" "+e.Target+" "+toJSON(t, e.Data))
	}
	for _, v := range vs {
		texts = append(texts, toJSON(t, v))
	}
	for _, s := range texts {
		for _, secret := range []string{runEnvValue, runExtraSecret, sessionSecret} {
			if strings.Contains(s, secret) {
				t.Errorf("secret value in %s", s)
			}
		}
	}
}

func TestStartRunQueuesAndAudits(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(info.ID, "rn-") || len(info.ID) != 3+16 {
		t.Errorf("run id %q", info.ID)
	}
	if info.State != store.RunQueued || info.App != "galerie" || info.Service != "api" || info.Trigger != store.TriggerManual ||
		info.Actor != ActorOwner || info.Image != galerieImages["api"] ||
		!slices.Equal(info.Command, []string{"rake", "db:migrate"}) || !slices.Equal(info.EnvNames, []string{"FOO"}) ||
		!slices.Equal(info.SecretNames, []string{"EXTRA"}) || info.CreatedAt == nil {
		t.Errorf("run info %+v", info)
	}
	row, err := f.st.Run(ctx, org, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.PendingEnv["FOO"] != runEnvValue || row.NodeID != f.nodeID || row.Timeout != time.Hour {
		t.Errorf("row %+v", row)
	}
	e, ok := findEntry(f.auditActions(t), "run.started")
	if !ok || e.Target != "galerie/api" || e.Data["run"] != info.ID || e.Data["image"] != galerieImages["api"] ||
		e.Data["trigger"] != store.TriggerManual || e.Data["timeout"] != "1h0m0s" ||
		toJSON(t, e.Data["env"]) != `["FOO"]` || toJSON(t, e.Data["secrets"]) != `["EXTRA"]` ||
		toJSON(t, e.Data["command"]) != `["rake","db:migrate"]` {
		t.Errorf("run.started audit = %+v", e)
	}
	got, err := f.owner.Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	list, err := f.owner.Runs(ctx, "galerie", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != info.ID {
		t.Errorf("runs %+v", list)
	}
	noRunSecretsIn(t, f, info, got, list)

	// An explicit image and timeout are kept.
	req := migrateReq()
	req.Image, req.Timeout = "ghcr.io/x/galerie-api@sha256:old", "90m"
	info, err = f.owner.StartRun(ctx, "galerie", req)
	if err != nil {
		t.Fatal(err)
	}
	row, _ = f.st.Run(ctx, org, info.ID)
	if info.Image != req.Image || row.Timeout != 90*time.Minute {
		t.Errorf("explicit image/timeout: %+v, %s", info, row.Timeout)
	}
}

func TestStartRunRefusals(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	with := func(fn func(*RunRequest)) RunRequest {
		r := migrateReq()
		fn(&r)
		return r
	}
	for _, c := range []struct {
		name string
		app  string
		req  RunRequest
		code int
		want string
	}{
		{"unknown app", "blog", migrateReq(), http.StatusNotFound, "blog"},
		{"bad app", "Bad_App", migrateReq(), http.StatusBadRequest, "app name"},
		{"unknown service", "galerie", with(func(r *RunRequest) { r.Service = "nope" }), http.StatusNotFound, "nope"},
		{"empty command", "galerie", with(func(r *RunRequest) { r.Command = nil }), http.StatusBadRequest, "command"},
		{"NUL in command", "galerie", with(func(r *RunRequest) { r.Command = []string{"sh", "a\x00b"} }), http.StatusBadRequest, "NUL"},
		{"bad env name", "galerie", with(func(r *RunRequest) { r.Env = map[string]string{"1BAD": runEnvValue} }), http.StatusBadRequest, "1BAD"},
		{"env name of a secret", "galerie", with(func(r *RunRequest) { r.Env = map[string]string{"SESSION_SECRET": runEnvValue} }), http.StatusBadRequest, "SESSION_SECRET"},
		{"NUL in env value", "galerie", with(func(r *RunRequest) { r.Env = map[string]string{"FOO": runEnvValue + "\x00"} }), http.StatusBadRequest, "FOO"},
		{"bad secret name", "galerie", with(func(r *RunRequest) { r.Secrets = []string{"bad"} }), http.StatusBadRequest, "secret name"},
		{"missing secret", "galerie", with(func(r *RunRequest) { r.Secrets = []string{"MISSING"} }), http.StatusNotFound, "MISSING"},
		{"long timeout", "galerie", with(func(r *RunRequest) { r.Timeout = "25h" }), http.StatusBadRequest, "24h"},
		{"bad timeout", "galerie", with(func(r *RunRequest) { r.Timeout = "soon" }), http.StatusBadRequest, "timeout"},
		{"negative timeout", "galerie", with(func(r *RunRequest) { r.Timeout = "-1m" }), http.StatusBadRequest, "timeout"},
	} {
		_, err := f.owner.StartRun(ctx, c.app, c.req)
		if err == nil {
			t.Errorf("%s: started", c.name)
			continue
		}
		wantStatus(t, err, c.code)
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to say %q", c.name, err, c.want)
		}
		if strings.Contains(err.Error(), runEnvValue) {
			t.Errorf("%s: env value in %v", c.name, err)
		}
	}

	// A node cannot start runs.
	_, err := f.node.StartRun(ctx, "galerie", migrateReq())
	wantStatus(t, err, http.StatusForbidden)

	// The placement changed since the last deploy.
	if _, err := f.st.DB().ExecContext(ctx, `UPDATE app_fragments SET node_id='n-elsewhere' WHERE org_id=? AND app=?`, org, "galerie"); err != nil {
		t.Fatal(err)
	}
	_, err = f.owner.StartRun(ctx, "galerie", migrateReq())
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "redeploy") {
		t.Errorf("placement: %v", err)
	}

	// No live image until a deployment is done, unless one is given.
	g := deployedGalerie(t)
	_, err = g.owner.StartRun(ctx, "galerie", RunRequest{Service: "api", Command: []string{"true"}})
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "image") {
		t.Errorf("no live image: %v", err)
	}
	if _, err := g.owner.StartRun(ctx, "galerie", RunRequest{Service: "api", Image: "ghcr.io/x/galerie-api@sha256:new", Command: []string{"true"}}); err != nil {
		t.Errorf("with an image: %v", err)
	}

	runs, _ := f.st.Runs(ctx, org, "galerie", "", 0)
	if len(runs) != 0 {
		t.Errorf("refusals queued %+v", runs)
	}
	noRunSecretsIn(t, f)
}

func TestNodeRunsResolvesAtFetchAndClearsPendingEnv(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	nr, err := f.node.NodeRuns(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(nr.Runs) != 1 || len(nr.Stops) != 0 {
		t.Fatalf("node runs %+v", nr)
	}
	r := nr.Runs[0]
	c := r.Container
	if r.ID != info.ID || c.Name != "sg-galerie_run_"+strings.TrimPrefix(info.ID, "rn-") || c.Image != galerieImages["api"] ||
		!slices.Equal(c.Cmd, []string{"rake", "db:migrate"}) {
		t.Errorf("run %+v", r)
	}
	if c.Env["FOO"] != runEnvValue || c.Env["EXTRA"] != runExtraSecret || c.Env["SESSION_SECRET"] != sessionSecret ||
		c.Env["STORAGE_ROOT"] != "/data" {
		t.Errorf("env names %v", envNames(c.Env))
	}
	if c.Labels[resolve.LabelRun] != info.ID || c.Labels[resolve.LabelManaged] != "true" || c.Labels[resolve.LabelApp] != "galerie" ||
		c.Labels[resolve.LabelOrg] != org || c.Labels[resolve.LabelRunDeadline] == "" {
		t.Errorf("labels %v", c.Labels)
	}
	for _, l := range []string{resolve.LabelService, resolve.LabelConfigHash} {
		if _, ok := c.Labels[l]; ok {
			t.Errorf("label %s kept", l)
		}
	}
	if len(c.Aliases) != 0 || c.Health != nil || len(c.Ports) != 0 || len(c.DependsOn) != 0 || len(c.Files) != 0 ||
		c.ConfigHash != "" || len(c.IPv4) != 0 {
		t.Errorf("not stripped: %+v", c)
	}
	if c.CPUs <= 0 || c.MemoryMB <= 0 {
		t.Errorf("size %v %v", c.CPUs, c.MemoryMB)
	}
	if len(c.Mounts) != 1 || c.Mounts[0].ContainerPath != "/data" || len(r.Volumes) != 1 || r.Volumes[0].Name != c.Mounts[0].Volume ||
		len(r.Networks) == 0 || r.Networks[0].Name != c.Networks[0] {
		t.Errorf("mounts %+v volumes %+v networks %+v", c.Mounts, r.Volumes, r.Networks)
	}
	if r.Deadline.Before(before.Add(time.Hour-time.Minute)) || r.Deadline.After(time.Now().Add(time.Hour+time.Minute)) {
		t.Errorf("deadline %s", r.Deadline)
	}
	row, err := f.st.Run(ctx, org, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.PendingEnv != nil || row.FetchedAt.IsZero() || row.State != store.RunQueued {
		t.Errorf("row after fetch %+v", row)
	}
	// Delivered once.
	if nr, err := f.node.NodeRuns(ctx, f.nodeID); err != nil || len(nr.Runs) != 0 {
		t.Errorf("second fetch %+v %v", nr, err)
	}
	got, _ := f.owner.Run(ctx, info.ID)
	noRunSecretsIn(t, f, got)
}

func envNames(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestNodeRunsOnlyOwnNode(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "other", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	other := NewClient(f.http.URL, reg.NodeToken)
	if nr, err := other.NodeRuns(ctx, reg.NodeID); err != nil || len(nr.Runs) != 0 {
		t.Errorf("other node's runs %+v %v", nr, err)
	}
	_, err = other.NodeRuns(ctx, f.nodeID)
	wantStatus(t, err, http.StatusForbidden)
	_, err = f.owner.NodeRuns(ctx, f.nodeID)
	wantStatus(t, err, http.StatusForbidden)
	wantStatus(t, other.RunStarted(ctx, reg.NodeID, info.ID), http.StatusNotFound)
	_, err = other.AppendRunOutput(ctx, reg.NodeID, info.ID, 0, []byte("x"))
	wantStatus(t, err, http.StatusNotFound)
	wantStatus(t, other.FinishRun(ctx, reg.NodeID, info.ID, RunFinish{State: store.RunFailed}), http.StatusNotFound)
	if row, _ := f.st.Run(ctx, org, info.ID); row.State != store.RunQueued || row.OutputLen != 0 || row.PendingEnv == nil {
		t.Errorf("row %+v", row)
	}
}

// fetchAndStart queues a run, has the node fetch and start it, and returns
// its id.
func fetchAndStart(t *testing.T, f *fixture) string {
	t.Helper()
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.node.NodeRuns(ctx, f.nodeID); err != nil {
		t.Fatal(err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, info.ID); err != nil {
		t.Fatal(err)
	}
	return info.ID
}

func TestRunOutputLongPoll(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)

	// Nothing yet: it waits the asked time and returns empty.
	t0 := time.Now()
	out, err := f.owner.RunOutput(ctx, id, 0, 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Data) != 0 || out.Done || time.Since(t0) < 100*time.Millisecond {
		t.Errorf("empty poll %+v after %s", out, time.Since(t0))
	}

	// It returns as soon as a chunk arrives.
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = f.node.AppendRunOutput(ctx, f.nodeID, id, 0, []byte("hello\n"))
	}()
	t0 = time.Now()
	out, err = f.owner.RunOutput(ctx, id, 0, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Data) != "hello\n" || out.Start != 0 || out.Total != 6 || out.Done || time.Since(t0) > 5*time.Second {
		t.Errorf("chunk poll %+v after %s", out, time.Since(t0))
	}

	// It returns Done as soon as the run finishes.
	go func() {
		time.Sleep(200 * time.Millisecond)
		zero := 0
		_ = f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunSucceeded, ExitCode: &zero})
	}()
	t0 = time.Now()
	out, err = f.owner.RunOutput(ctx, id, 6, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Data) != 0 || !out.Done || out.Total != 6 || time.Since(t0) > 5*time.Second {
		t.Errorf("finish poll %+v after %s", out, time.Since(t0))
	}

	_, err = f.owner.RunOutput(ctx, "rn-0000000000000000", 0, 0)
	wantStatus(t, err, http.StatusNotFound)
}

func TestAppendOutputOffsets(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)
	for _, c := range []struct {
		offset int64
		data   string
		total  int64
	}{
		{0, "abc", 3},
		{0, "abc", 3}, // a resent chunk is not written twice
		{5, "xyz", 3}, // a gap is refused; the node resends from 3
		{3, "def", 6},
	} {
		total, err := f.node.AppendRunOutput(ctx, f.nodeID, id, c.offset, []byte(c.data))
		if err != nil || total != c.total {
			t.Errorf("append %q at %d: total %d, %v; want %d", c.data, c.offset, total, err, c.total)
		}
	}
	out, err := f.owner.RunOutput(ctx, id, 0, 0)
	if err != nil || string(out.Data) != "abcdef" || out.Total != 6 {
		t.Errorf("output %+v %v", out, err)
	}
	if out, _ = f.owner.RunOutput(ctx, id, 4, 0); string(out.Data) != "ef" || out.Start != 4 {
		t.Errorf("from 4: %+v", out)
	}

	// A chunk over 1 MiB is refused.
	_, err = f.node.AppendRunOutput(ctx, f.nodeID, id, 6, bytes.Repeat([]byte("x"), 1<<20+1))
	wantStatus(t, err, http.StatusRequestEntityTooLarge)
	if out, _ = f.owner.RunOutput(ctx, id, 0, 0); out.Total != 6 {
		t.Errorf("after an oversized chunk: %+v", out)
	}

	// Late chunks after the finish are kept; Done stays true.
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunFailed}); err != nil {
		t.Fatal(err)
	}
	if total, err := f.node.AppendRunOutput(ctx, f.nodeID, id, 6, []byte("!")); err != nil || total != 7 {
		t.Errorf("late chunk: %d %v", total, err)
	}
	if out, _ = f.owner.RunOutput(ctx, id, 0, 0); string(out.Data) != "abcdef!" || !out.Done {
		t.Errorf("after the late chunk: %+v", out)
	}
}

func TestFinishRunAuditsAndOnce(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)

	wantStatus(t, f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: "exploded"}), http.StatusBadRequest)
	wantStatus(t, f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunQueued}), http.StatusBadRequest)
	three := 3
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunFailed, ExitCode: &three, Error: "exit status 3"}); err != nil {
		t.Fatal(err)
	}
	info, err := f.owner.Run(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if info.State != store.RunFailed || info.ExitCode == nil || *info.ExitCode != 3 || info.Error != "exit status 3" ||
		info.FinishedAt == nil || info.StartedAt == nil {
		t.Errorf("info %+v", info)
	}
	e, ok := findEntry(f.auditActions(t), "run.finished")
	if !ok || e.Target != "galerie/api" || e.Data["run"] != id || e.Data["state"] != store.RunFailed {
		t.Errorf("run.finished = %+v", e)
	}
	// Once.
	wantStatus(t, f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunSucceeded}), http.StatusConflict)
	wantStatus(t, f.node.RunStarted(ctx, f.nodeID, id), http.StatusConflict)

	// A scheduled run is audited only when it fails.
	now := time.Now()
	for _, r := range []struct{ id, state string }{{"rn-00000000000000a1", store.RunSucceeded}, {"rn-00000000000000a2", store.RunTimedOut}} {
		if err := f.st.InsertRun(ctx, store.Run{Org: org, ID: r.id, App: "galerie", Service: "api", Job: "nightly",
			Trigger: store.TriggerSchedule, Actor: "scheduler", NodeID: f.nodeID, Image: "img", Command: []string{"true"},
			Timeout: time.Hour, State: store.RunRunning, CreatedAt: now, FetchedAt: now, StartedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := f.node.FinishRun(ctx, f.nodeID, r.id, RunFinish{State: r.state}); err != nil {
			t.Fatal(err)
		}
	}
	var finished []string
	for _, e := range f.auditActions(t) {
		if e.Action == "run.finished" {
			finished = append(finished, e.Data["run"].(string))
		}
	}
	want := []string{id, "rn-00000000000000a2"}
	slices.Sort(finished)
	slices.Sort(want)
	if !slices.Equal(finished, want) {
		t.Errorf("run.finished for %v", finished)
	}
}

func TestStopRunDeliveredAsStop(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)
	if err := f.owner.StopRun(ctx, id); err != nil {
		t.Fatal(err)
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID)
	if err != nil || len(nr.Runs) != 0 || !slices.Equal(nr.Stops, []string{id}) {
		t.Errorf("node runs %+v %v", nr, err)
	}
	if e, ok := findEntry(f.auditActions(t), "run.stop"); !ok || e.Data["run"] != id || e.Target != "galerie/api" {
		t.Errorf("run.stop = %+v", e)
	}
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunStopped}); err != nil {
		t.Fatal(err)
	}
	// Finished: nothing more to stop.
	wantStatus(t, f.owner.StopRun(ctx, id), http.StatusConflict)
	if nr, _ := f.node.NodeRuns(ctx, f.nodeID); len(nr.Stops) != 0 {
		t.Errorf("stops after the finish %+v", nr)
	}

	// A queued run is stopped without ever reaching the node.
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.owner.StopRun(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	if nr, _ := f.node.NodeRuns(ctx, f.nodeID); len(nr.Runs) != 0 {
		t.Errorf("stopped queued run delivered: %+v", nr)
	}
	if got, _ := f.owner.Run(ctx, info.ID); got.State != store.RunStopped {
		t.Errorf("stopped queued run %+v", got)
	}
	// So is one whose stop was asked for before the node fetched it.
	info, err = f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.RequestStop(ctx, org, info.ID); err != nil {
		t.Fatal(err)
	}
	if nr, _ := f.node.NodeRuns(ctx, f.nodeID); len(nr.Runs) != 0 {
		t.Errorf("stop-requested queued run delivered: %+v", nr)
	}
	if row, _ := f.st.Run(ctx, org, info.ID); row.State != store.RunStopped || row.PendingEnv != nil {
		t.Errorf("stop-requested queued run %+v", row)
	}

	wantStatus(t, f.owner.StopRun(ctx, "rn-0000000000000000"), http.StatusNotFound)
	wantStatus(t, f.node.StopRun(ctx, id), http.StatusForbidden)
}

func TestLostRunsSwept(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	now := time.Now()
	for _, r := range []store.Run{
		// Running, 10 minutes past its deadline and more.
		{ID: "rn-00000000000000b1", State: store.RunRunning, CreatedAt: now.Add(-2 * time.Hour), FetchedAt: now.Add(-2 * time.Hour), StartedAt: now.Add(-2 * time.Hour)},
		// Running, within its deadline's grace.
		{ID: "rn-00000000000000b2", State: store.RunRunning, CreatedAt: now.Add(-65 * time.Minute), FetchedAt: now.Add(-65 * time.Minute), StartedAt: now.Add(-65 * time.Minute)},
		// Queued and never fetched for a day.
		{ID: "rn-00000000000000b3", State: store.RunQueued, CreatedAt: now.Add(-25 * time.Hour)},
		// Queued an hour ago.
		{ID: "rn-00000000000000b4", State: store.RunQueued, CreatedAt: now.Add(-time.Hour)},
	} {
		r.Org, r.App, r.Service, r.Trigger, r.Actor, r.NodeID, r.Image = org, "galerie", "api", store.TriggerManual, "owner", "n-gone", "img"
		r.Command, r.Timeout, r.PendingEnv = []string{"true"}, time.Hour, map[string]string{"FOO": runEnvValue}
		if err := f.st.InsertRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	list, err := f.owner.Runs(ctx, "galerie", "")
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]RunInfo{}
	for _, r := range list {
		state[r.ID] = r
	}
	for id, want := range map[string]string{"rn-00000000000000b1": store.RunFailed, "rn-00000000000000b2": store.RunRunning,
		"rn-00000000000000b3": store.RunFailed, "rn-00000000000000b4": store.RunQueued} {
		if state[id].State != want {
			t.Errorf("%s: %+v, want %s", id, state[id], want)
		}
		if want == store.RunFailed && !strings.Contains(state[id].Error, "lost") {
			t.Errorf("%s: error %q", id, state[id].Error)
		}
	}
	if row, _ := f.st.Run(ctx, org, "rn-00000000000000b3"); row.PendingEnv != nil {
		t.Errorf("lost run kept its env")
	}
}

func TestNoSecretInRunsListingOrErrors(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	// The named secret is gone by the time the node fetches the run.
	if _, err := f.st.DB().ExecContext(ctx, `DELETE FROM secrets WHERE org_id=? AND app=? AND name=?`, org, "galerie", "EXTRA"); err != nil {
		t.Fatal(err)
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(nr.Runs) != 0 {
		t.Errorf("unresolvable run delivered: %+v", nr)
	}
	got, err := f.owner.Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != store.RunFailed || !strings.Contains(got.Error, "EXTRA") {
		t.Errorf("run %+v", got)
	}
	list, err := f.owner.Runs(ctx, "galerie", "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.owner.RunOutput(ctx, info.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	row, _ := f.st.Run(ctx, org, info.ID)
	if row.PendingEnv != nil {
		t.Errorf("failed run kept its env")
	}
	_, refused := f.owner.StartRun(ctx, "galerie", RunRequest{Service: "api", Command: []string{"x"}, Env: map[string]string{"SESSION_SECRET": runEnvValue}})
	noRunSecretsIn(t, f, nr, got, list, out, row.Error, refused.Error())
}

// rawCall sends body to path with token and returns the status.
func rawCall(t *testing.T, f *fixture, method, path, token, body string) int {
	t.Helper()
	req, err := http.NewRequest(method, f.http.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestRunRoutesHTTP(t *testing.T) {
	f := runnableGalerie(t)
	id := fetchAndStart(t, f)
	own, node := f.owner.Token, f.node.Token
	nodeRun := "/v1/nodes/" + f.nodeID + "/runs/" + id
	for _, c := range []struct {
		method, path, token, body string
		code                      int
	}{
		{"POST", "/v1/apps/galerie/runs", own, "{", http.StatusBadRequest},
		{"POST", "/v1/apps/galerie/runs", own, `{"service":"api","command":["x"],"bogus":1}`, http.StatusBadRequest},
		{"POST", "/v1/apps/galerie/runs", node, `{"service":"api","command":["x"]}`, http.StatusForbidden},
		{"GET", "/v1/apps/galerie/runs", node, "", http.StatusForbidden},
		{"GET", "/v1/apps/galerie/runs", own, "", http.StatusOK},
		{"GET", "/v1/runs/rn-0000000000000000", own, "", http.StatusNotFound},
		{"GET", "/v1/runs/" + id, node, "", http.StatusForbidden},
		{"GET", "/v1/runs/" + id + "/output?from=abc", own, "", http.StatusBadRequest},
		{"GET", "/v1/runs/" + id + "/output?from=-1", own, "", http.StatusBadRequest},
		{"GET", "/v1/runs/" + id + "/output?wait=soon", own, "", http.StatusBadRequest},
		{"GET", "/v1/runs/" + id + "/output?from=0&wait=0s", own, "", http.StatusOK},
		{"GET", "/v1/runs/rn-0000000000000000/output", own, "", http.StatusNotFound},
		{"POST", "/v1/runs/rn-0000000000000000/stop", own, "", http.StatusNotFound},
		{"GET", "/v1/nodes/" + f.nodeID + "/runs", own, "", http.StatusForbidden},
		{"POST", nodeRun + "/output", node, "x", http.StatusBadRequest},
		{"POST", nodeRun + "/output?offset=-2", node, "x", http.StatusBadRequest},
		{"POST", nodeRun + "/output?offset=0", own, "x", http.StatusForbidden},
		{"POST", nodeRun + "/finish", node, "{", http.StatusBadRequest},
		{"POST", nodeRun + "/finish", node, `{"state":"failed","extra":1}`, http.StatusBadRequest},
		{"POST", "/v1/nodes/" + f.nodeID + "/runs/rn-0000000000000000/finish", node, `{"state":"failed"}`, http.StatusNotFound},
		{"POST", "/v1/nodes/" + f.nodeID + "/runs/rn-0000000000000000/started", node, "", http.StatusNotFound},
	} {
		if got := rawCall(t, f, c.method, c.path, c.token, c.body); got != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, got, c.code)
		}
	}
}
