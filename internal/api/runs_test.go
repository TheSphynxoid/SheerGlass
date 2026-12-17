package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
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
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "galerie", "EXTRA", runExtraSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

// markDone marks app's latest deployment done, as the node's report would.
func markDone(t *testing.T, f *fixture, app string) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(f.st, org).Deployments(ctx, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = DeployDone, time.Now()
	if err := allApps(f.st, "default").PutDeployment(ctx, d); err != nil {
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

// An argument of a command may be a secret. The entry of a run has the
// program's name and a fingerprint of the command, whoever started it; the run
// itself has the whole command.
func TestRunAuditHasNoArguments(t *testing.T) {
	const marker = "arg-marker-91"
	h := newHoldFixture(t)
	ctx, svc := context.Background(), h.srv.Service()
	spec := blogSpec + `jobs:
  nightly:
    service: site
    command: [/usr/bin/tool, --token=` + marker + `]
    schedule: "0 3 * * *"
`
	if _, err := h.owner.Deploy(ctx, "blog", spec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	person := adminOf(org)
	person.Account = h.person.ID
	agent := person
	agent.GrantID, agent.ClientName, agent.Source = "g", "helper", SourceAgent
	argv := []string{"/usr/bin/tool", "--token=" + marker}
	var runs []RunInfo
	for _, a := range []Actor{person, agent} {
		r, err := svc.StartRun(ctx, a, "blog", RunRequest{Service: "site", Command: argv})
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, r)
	}
	r, err := svc.RunJob(ctx, person, "blog", "nightly")
	if err != nil {
		t.Fatal(err)
	}
	runs = append(runs, r)
	for _, r := range runs {
		if info, err := svc.RunInfo(ctx, person, r.ID); err != nil || !slices.Equal(info.Command, argv) {
			t.Errorf("the run shows %q, %v", info.Command, err)
		}
	}
	prints := map[any]bool{}
	for _, e := range h.auditActions(t) {
		if strings.Contains(toJSON(t, e), marker) {
			t.Errorf("an argument is in the entry %s: %s", e.Action, toJSON(t, e.Data))
		}
		if e.Action == "run.started" {
			prints[e.Data["command_fp"]] = true
			if fp, _ := e.Data["command_fp"].(string); e.Data["program"] != "tool" || !atrest.IsKeyed(fp) {
				t.Errorf("run.started has %s", toJSON(t, e.Data))
			}
		}
	}
	if len(prints) != 1 {
		t.Errorf("one command has %d fingerprints", len(prints))
	}
}

func TestSameCommandSameFingerprint(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx, svc := context.Background(), f.srv.Service()
	fp := func(place string, argv ...string) string {
		t.Helper()
		p := strings.Split(place, "/")
		h, err := svc.commandFingerprint(ctx, p[0], p[1], p[2], argv)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	same := fp("a/app/web", "rake", "db:migrate")
	if fp("a/app/web", "rake", "db:migrate") != same {
		t.Error("one command, two fingerprints")
	}
	for what, other := range map[string]string{"another argument": fp("a/app/web", "rake", "db:seed"), "other words": fp("a/app/web", "rake db:migrate"),
		"another organisation": fp("b/app/web", "rake", "db:migrate"), "another app": fp("a/app2/web", "rake", "db:migrate"), "another service": fp("a/app/api", "rake", "db:migrate")} {
		if other == same {
			t.Errorf("%s has the same fingerprint", what)
		}
	}
}

func TestProgramIsAPlainName(t *testing.T) {
	for arg, want := range map[string]string{
		"rake": "rake", "/usr/bin/psql": "psql", "./run.sh": "run.sh", "g++": "g++",
		"PGPASSWORD=x psql": "", "psql postgres://app:pw@db/app": "", "sh -c x": "", "": "", "/": "", "--token=x": "",
	} {
		if got := audit.Program([]string{arg}); got != want {
			t.Errorf("program(%q) = %q, want %q", arg, got, want)
		}
	}
	if audit.Program(nil) != "" {
		t.Error("no command has a program")
	}
}

// What a person approves, and its audit entries, name no command.
func TestApprovalSummaryHasNoCommand(t *testing.T) {
	const marker = "arg-marker-92"
	f := runnableGalerie(t)
	ctx := context.Background()
	for _, image := range []string{"", "nginx:1.27"} {
		body := toJSON(t, RunRequest{Service: "api", Command: []string{marker, "--x=" + marker}, Image: image})
		r, err := startRunRule(ctx, f.srv.Service(), adminOf(org), HeldRequest{Path: map[string]string{"app": "galerie"}, Body: []byte(body)})
		if err != nil || !r.Risky || strings.Contains(r.Summary, marker) {
			t.Errorf("image %q: %+v, %v", image, r, err)
		}
	}
}

func TestEnvOverrideAuditHasNoValue(t *testing.T) {
	f := runnableGalerie(t)
	if err := f.srv.Service().SetEnv(context.Background(), adminOf(org), "galerie", "api.WARN_DAYS", "env-marker-93"); err != nil {
		t.Fatal(err)
	}
	e, ok := findEntry(f.auditActions(t), "env.set")
	if !ok || e.Data["name"] != "WARN_DAYS" {
		t.Errorf("env.set = %+v", e)
	}
	for _, e := range f.auditActions(t) {
		if strings.Contains(toJSON(t, e), "env-marker-93") {
			t.Errorf("the value is in the entry %s", e.Action)
		}
	}
}

// A value in the file whose variable is a secret by its name is told of, by
// name, and deployed all the same.
func TestLiteralSecretWarns(t *testing.T) {
	const marker = "literal-marker-94"
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "a", "REAL", "v", "owner"); err != nil {
		t.Fatal(err)
	}
	res, err := tryDeploy(f, org, "a", `name: a
services:
  web:
    image: nginx:1.27
    secrets: [REAL]
    env:
      DB_PASSWORD: `+marker+`
      API_TOKEN: ${secrets.REAL}
      TOKEN_TTL: 1h
      DATABASE_URL: postgres://app:`+marker+`@db/app
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"the password in DATABASE_URL of web is written in sheerglass.yaml: put it in a secret instead (sheerglass secret set) and name it there as ${secrets.NAME}",
		"DB_PASSWORD of web is written in sheerglass.yaml: put it in a secret instead (sheerglass secret set)"}
	if got := slices.DeleteFunc(slices.Clone(res.Warnings), func(w string) bool { return !strings.Contains(w, "sheerglass.yaml") }); !slices.Equal(got, want) {
		t.Errorf("warnings %q, want %q", res.Warnings, want)
	}
	if strings.Contains(toJSON(t, f.auditActions(t)), marker) || strings.Contains(strings.Join(res.Warnings, " "), marker) {
		t.Error("the value is shown")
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
	row, err := allApps(f.st, org).Run(ctx, info.ID)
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
		e.Data["program"] != "rake" || e.Data["command"] != nil {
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
	row, _ = allApps(f.st, org).Run(ctx, info.ID)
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
	if err := storetest.Exec(ctx, f.st, `UPDATE app_fragments SET node_id='n-elsewhere' WHERE org_id=? AND app=?`, org, "galerie"); err != nil {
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

	runs, _ := allApps(f.st, org).Runs(ctx, "galerie", "", 0)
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
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(nr.Runs) != 1 || len(nr.Stops) != 0 {
		t.Fatalf("node runs %+v", nr)
	}
	r := nr.Runs[0]
	c := r.Container
	if r.ID != info.ID || c.Name != names.Run(prefixOf(t, f.st, org), "galerie", info.ID) || c.Image != galerieImages["api"] ||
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
	row, err := allApps(f.st, org).Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.PendingEnv != nil || row.FetchedAt.IsZero() || row.State != store.RunQueued {
		t.Errorf("row after fetch %+v", row)
	}
	// Delivered once.
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil || len(nr.Runs) != 0 {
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
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "other", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	other := NewClient(f.http.URL, reg.NodeToken)
	if nr, err := other.NodeRuns(ctx, reg.NodeID, 8); err != nil || len(nr.Runs) != 0 {
		t.Errorf("other node's runs %+v %v", nr, err)
	}
	_, err = other.NodeRuns(ctx, f.nodeID, 8)
	wantStatus(t, err, http.StatusForbidden)
	_, err = f.owner.NodeRuns(ctx, f.nodeID, 8)
	wantStatus(t, err, http.StatusForbidden)
	wantStatus(t, other.RunStarted(ctx, reg.NodeID, info.ID), http.StatusNotFound)
	_, err = other.AppendRunOutput(ctx, reg.NodeID, info.ID, 0, []byte("x"))
	wantStatus(t, err, http.StatusNotFound)
	wantStatus(t, other.FinishRun(ctx, reg.NodeID, info.ID, RunFinish{State: store.RunFailed}), http.StatusNotFound)
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.State != store.RunQueued || row.OutputLen != 0 || row.PendingEnv == nil {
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
	if _, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil {
		t.Fatal(err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, info.ID); err != nil {
		t.Fatal(err)
	}
	return info.ID
}

// The long-poll's wait runs on a fake clock: an answer before the clock is
// stepped came from the chunk or the finish, not from the wait running out.
func TestRunOutputLongPoll(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)
	fk := onFakeClock(f)
	type res struct {
		out RunOutput
		err error
	}
	poll := func(from int64, wait time.Duration) <-chan res {
		ch := make(chan res, 1)
		go func() {
			out, err := f.owner.RunOutput(ctx, id, from, wait)
			ch <- res{out, err}
		}()
		return ch
	}
	answer := func(ch <-chan res) RunOutput {
		t.Helper()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatal(r.err)
			}
			return r.out
		case <-time.After(testwait.Ceiling):
			t.Fatal("the long-poll did not answer")
			return RunOutput{}
		}
	}

	// Nothing yet: it waits the asked time and returns empty.
	ch := poll(0, 150*time.Millisecond)
	fk.BlockUntil(1)
	fk.Advance(149 * time.Millisecond)
	// Its timer has not fired: it still waits (an Advance takes off every
	// timer it fires before it returns).
	if n := fk.Waiting(); n != 1 {
		t.Fatalf("%d timers waiting 1 ms before the asked wait ends, want the poll's", n)
	}
	fk.Advance(time.Millisecond)
	if out := answer(ch); len(out.Data) != 0 || out.Done {
		t.Errorf("empty poll %+v", out)
	}

	// It returns as soon as a chunk arrives.
	ch = poll(0, 20*time.Second)
	fk.BlockUntil(1) // waiting
	if _, err := f.node.AppendRunOutput(ctx, f.nodeID, id, 0, []byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if out := answer(ch); string(out.Data) != "hello\n" || out.Start != 0 || out.Total != 6 || out.Done {
		t.Errorf("chunk poll %+v", out)
	}

	// It returns Done as soon as the run finishes.
	ch = poll(6, 20*time.Second)
	fk.BlockUntil(1)
	zero := 0
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunSucceeded, ExitCode: &zero}); err != nil {
		t.Fatal(err)
	}
	if out := answer(ch); len(out.Data) != 0 || !out.Done || out.Total != 6 {
		t.Errorf("finish poll %+v", out)
	}

	_, err := f.owner.RunOutput(ctx, "rn-0000000000000000", 0, 0)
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
	if info.State != store.RunFailed || info.ExitCode == nil || *info.ExitCode != 3 || info.Error != reasonUnknown ||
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
		if err := allApps(f.st, org).InsertRun(ctx, store.Run{Org: org, ID: r.id, App: "galerie", Service: "api", Job: "nightly",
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
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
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
	if nr, _ := f.node.NodeRuns(ctx, f.nodeID, 8); len(nr.Stops) != 0 {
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
	if nr, _ := f.node.NodeRuns(ctx, f.nodeID, 8); len(nr.Runs) != 0 {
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
	if err := allApps(f.st, org).RequestStop(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	if nr, _ := f.node.NodeRuns(ctx, f.nodeID, 8); len(nr.Runs) != 0 {
		t.Errorf("stop-requested queued run delivered: %+v", nr)
	}
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.State != store.RunStopped || row.PendingEnv != nil {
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
		if err := allApps(f.st, "default").InsertRun(ctx, r); err != nil {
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
	if row, _ := allApps(f.st, org).Run(ctx, "rn-00000000000000b3"); row.PendingEnv != nil {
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
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM secrets WHERE org_id=? AND app=? AND name=?`, org, "galerie", "EXTRA"); err != nil {
		t.Fatal(err)
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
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
	row, _ := allApps(f.st, org).Run(ctx, info.ID)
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

func TestNodeRunsKeepsClaimedRunsOnALaterError(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	first, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond) // created_at orders the two
	second, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	// The store fails to claim the second run.
	store.TriggersForTest(t, f.st)
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `CREATE TRIGGER fail_claim BEFORE UPDATE OF fetched_at ON runs
		WHEN NEW.id='`+second.ID+`' BEGIN SELECT RAISE(ABORT, 'claim failed'); END`); err != nil {
		t.Fatal(err)
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(nr.Runs) != 1 || nr.Runs[0].ID != first.ID {
		t.Fatalf("node runs %+v", nr)
	}
	if row, _ := allApps(f.st, org).Run(ctx, second.ID); row.State != store.RunQueued || !row.FetchedAt.IsZero() || row.PendingEnv == nil {
		t.Errorf("second run %+v", row)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DROP TRIGGER fail_claim`); err != nil {
		t.Fatal(err)
	}
	if nr, err = f.node.NodeRuns(ctx, f.nodeID, 8); err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != second.ID {
		t.Errorf("next fetch %+v %v", nr, err)
	}
}

func TestLiveImageIsTheDoneDeployments(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "blog")
	// A later deploy changed the image and failed.
	if _, err := f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "nginx:1.27", "nginx:1.28", 1), nil); err != nil {
		t.Fatal(err)
	}
	deps, _ := allApps(f.st, org).Deployments(ctx, "blog")
	d := deps[0]
	d.State = DeployFailed
	if err := allApps(f.st, "default").PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	info, err := f.owner.StartRun(ctx, "blog", RunRequest{Service: "site", Command: []string{"nginx", "-t"}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Image != "nginx:1.27" {
		t.Errorf("image %q, want the done deployment's", info.Image)
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || len(nr.Runs) != 1 || nr.Runs[0].Container.Image != "nginx:1.27" {
		t.Errorf("node runs %+v %v", nr, err)
	}
}

func TestRunOutputReader(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)
	svc := f.srv.Service()
	_, err := svc.RunOutput(ctx, Actor{Org: org, Name: "node:box"}, id, 0, 0)
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindForbidden {
		t.Errorf("a node read the output: %v", err)
	}
	if _, err := svc.RunOutput(ctx, OwnerActor(org, "ui"), id, 0, 0); err != nil {
		t.Errorf("owner: %v", err)
	}

	// No wake entry is left for an unknown or finished run.
	if _, err := svc.RunOutput(ctx, OwnerActor(org, "ui"), "rn-0000000000000000", 0, time.Second); err == nil {
		t.Error("unknown run read")
	}
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunSucceeded}); err != nil {
		t.Fatal(err)
	}
	if out, err := svc.RunOutput(ctx, OwnerActor(org, "ui"), id, 0, time.Second); err != nil || !out.Done {
		t.Errorf("finished: %+v %v", out, err)
	}
	svc.wake.mu.Lock()
	_, unknown := svc.wake.ch[runKey(org, "rn-0000000000000000")]
	_, finished := svc.wake.ch[runKey(org, id)]
	svc.wake.mu.Unlock()
	if unknown || finished {
		t.Errorf("wake entries left: unknown %v, finished %v", unknown, finished)
	}
}

func TestWakeHoldLeavesNoEntry(t *testing.T) {
	n := newNotifier()
	// Answered without a notify (the second read was ready): no entry.
	_, release := n.hold("k")
	release()
	release() // twice is harmless
	if n.len() != 0 {
		t.Fatalf("entries %d after release", n.len())
	}
	// A release does not drop a channel another waiter still holds.
	a, releaseA := n.hold("k")
	b, releaseB := n.hold("k")
	releaseA()
	n.notify("k")
	select {
	case <-b:
	default:
		t.Fatal("the other waiter was not woken")
	}
	if a != b {
		t.Error("waiters of one key got different channels")
	}
	releaseB() // after the notify: must not drop a newer entry
	c, releaseC := n.hold("k")
	releaseB()
	if n.len() != 1 {
		t.Errorf("a stale release dropped a newer entry")
	}
	releaseC()
	if n.len() != 0 {
		t.Errorf("entries %d at the end", n.len())
	}
	select {
	case <-c:
		t.Error("an unnotified channel was closed")
	default:
	}
}

func TestRunOutputWaitLeavesNoEntry(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)
	svc := f.srv.Service()
	if out, err := svc.RunOutput(ctx, OwnerActor(org, "ui"), id, 0, 20*time.Millisecond); err != nil || out.Done {
		t.Fatalf("output %+v %v", out, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // cancel once the wait holds its entry
		for svc.wake.len() == 0 && cctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if _, err := svc.RunOutput(cctx, OwnerActor(org, "ui"), id, 0, 10*time.Second); err == nil {
		t.Fatal("a cancelled wait answered")
	}
	if n := svc.wake.len(); n != 0 {
		t.Errorf("wake entries left: %d", n)
	}
}

func TestRunOutputSweepsALostRun(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	at := time.Now().Add(-2 * time.Hour)
	if err := allApps(f.st, org).InsertRun(ctx, store.Run{Org: org, ID: "rn-00000000000000c1", App: "galerie", Service: "api",
		Trigger: store.TriggerManual, Actor: "owner", NodeID: f.nodeID, Image: "img", Command: []string{"true"},
		Timeout: time.Hour, State: store.RunRunning, CreatedAt: at, FetchedAt: at, StartedAt: at}); err != nil {
		t.Fatal(err)
	}
	// Inserted behind the sweep's back: the follower's wait ends in a sweep.
	out, err := f.owner.RunOutput(ctx, "rn-00000000000000c1", 0, 100*time.Millisecond)
	if err != nil || !out.Done {
		t.Errorf("output %+v %v", out, err)
	}
}

func TestFetchedRunNeverStartedIsLost(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	for id, ago := range map[string]time.Duration{"rn-00000000000000d1": 61 * time.Minute, "rn-00000000000000d2": 30 * time.Minute} {
		at := time.Now().Add(-ago)
		if err := allApps(f.st, org).InsertRun(ctx, store.Run{Org: org, ID: id, App: "galerie", Service: "api",
			Trigger: store.TriggerManual, Actor: "owner", NodeID: f.nodeID, Image: "img", Command: []string{"true"},
			Timeout: time.Hour, State: store.RunQueued, CreatedAt: at, FetchedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := f.owner.Run(ctx, "rn-00000000000000d1"); got.State != store.RunFailed || !strings.Contains(got.Error, "never started") {
		t.Errorf("fetched 61 minutes ago: %+v", got)
	}
	if got, _ := f.owner.Run(ctx, "rn-00000000000000d2"); got.State != store.RunQueued {
		t.Errorf("fetched 30 minutes ago (a slow pull): %+v", got)
	}
}

// failAtFetch queues a run, breaks it with breakIt, has the node fetch,
// and checks the run failed with an error saying want and no value leaked.
func failAtFetch(t *testing.T, breakIt func(f *fixture), want string) {
	t.Helper()
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	breakIt(f)
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(nr.Runs) != 0 {
		t.Errorf("delivered %+v", nr)
	}
	got, err := f.owner.Run(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != store.RunFailed || !strings.Contains(got.Error, want) {
		t.Errorf("run %+v, want an error saying %q", got, want)
	}
	list, _ := f.owner.Runs(ctx, "galerie", "")
	out, _ := f.owner.RunOutput(ctx, info.ID, 0, 0)
	row, _ := allApps(f.st, org).Run(ctx, info.ID)
	if row.PendingEnv != nil {
		t.Error("failed run kept its env")
	}
	noRunSecretsIn(t, f, nr, got, list, out, row.Error)
}

func TestFetchFailsWhenTheServiceNoLongerResolves(t *testing.T) {
	failAtFetch(t, func(f *fixture) {
		if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `DELETE FROM secrets WHERE org_id=? AND app=? AND name=?`,
			org, "galerie", "SESSION_SECRET"); err != nil {
			t.Fatal(err)
		}
	}, "SESSION_SECRET")
}

func TestFetchFailsWhenTheSpecCannotBeRead(t *testing.T) {
	failAtFetch(t, func(f *fixture) {
		if _, err := allApps(f.st, org).PutSpec(context.Background(), "galerie", []byte("name: galerie\nservices: [\n")); err != nil {
			t.Fatal(err)
		}
	}, "could not prepare the run")
}

func TestFetchFailsWhenAnEnvNameBecameASecret(t *testing.T) {
	failAtFetch(t, func(f *fixture) {
		ctx := context.Background()
		if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "FOO", runExtraSecret, "owner"); err != nil {
			t.Fatal(err)
		}
		raw := strings.Replace(galerieSpec(t), "secrets: [SESSION_SECRET]", "secrets: [SESSION_SECRET, FOO]", 1)
		if _, err := allApps(f.st, org).PutSpec(ctx, "galerie", []byte(raw)); err != nil {
			t.Fatal(err)
		}
	}, "FOO")
}

func TestErrorTruncatedOnARune(t *testing.T) {
	got := truncateText(strings.Repeat("a", maxRunError-1)+"ééé", maxRunError)
	if !utf8.ValidString(got) || !strings.HasSuffix(got, "...") || len(got) > maxRunError+3 {
		t.Errorf("error %q", got[len(got)-10:])
	}
}

// The node takes at most max runs, oldest first; the rest stay queued for
// its next fetch, and stops are listed whatever max is.
func TestNodeRunsHandsOutAtMostMax(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	running := fetchAndStart(t, f)
	if err := f.owner.StopRun(ctx, running); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for range 3 {
		info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, info.ID)
		time.Sleep(2 * time.Millisecond) // distinct created_at
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 0)
	if err != nil || len(nr.Runs) != 0 || !slices.Equal(nr.Stops, []string{running}) {
		t.Fatalf("max 0: %+v %v", nr, err)
	}
	nr, err = f.node.NodeRuns(ctx, f.nodeID, 2)
	if err != nil || len(nr.Runs) != 2 || nr.Runs[0].ID != ids[0] || nr.Runs[1].ID != ids[1] {
		t.Fatalf("max 2: %+v %v", nr, err)
	}
	if row, _ := allApps(f.st, org).Run(ctx, ids[2]); !row.FetchedAt.IsZero() || row.PendingEnv == nil {
		t.Errorf("the run past max was claimed: %+v", row)
	}
	nr, err = f.node.NodeRuns(ctx, f.nodeID, 2)
	if err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != ids[2] {
		t.Fatalf("next fetch: %+v %v", nr, err)
	}
	// A bad max is refused.
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/nodes/"+f.nodeID+"/runs?max=-1", nil)
	req.Header.Set("Authorization", "Bearer "+f.node.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("max=-1: %d", resp.StatusCode)
	}
}

// An agent that restarted between starting a run's container and reporting
// it reports it on adoption: accepted late, again when already running,
// and refused only once the run finished. A stop then reaches the node.
func TestRunStartedIsIdempotentAndLate(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	// Not fetched yet: it cannot be running.
	wantStatus(t, f.node.RunStarted(ctx, f.nodeID, info.ID), http.StatusConflict)
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.State != store.RunQueued || !row.StartedAt.IsZero() {
		t.Fatalf("unfetched run after started: %+v", row)
	}
	if _, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil {
		t.Fatal(err)
	}
	// The agent restarts here; the adoption reports the start.
	if err := f.node.RunStarted(ctx, f.nodeID, info.ID); err != nil {
		t.Fatalf("late started: %v", err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, info.ID); err != nil {
		t.Fatalf("started again: %v", err)
	}
	if row, _ := allApps(f.st, org).Run(ctx, info.ID); row.State != store.RunRunning {
		t.Fatalf("row %+v", row)
	}
	if err := f.owner.StopRun(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || !slices.Equal(nr.Stops, []string{info.ID}) {
		t.Fatalf("stops %+v %v", nr, err)
	}
	if err := f.node.FinishRun(ctx, f.nodeID, info.ID, RunFinish{State: store.RunStopped}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f.node.RunStarted(ctx, f.nodeID, info.ID), http.StatusConflict)
}

// A run given secrets needs secrets.read to read its output; one of a
// service that holds none, given none, needs only logs.read.
func TestRunOutputWithSecretsNeedsSecrets(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	withSecrets := fetchAndStart(t, f)
	plain, err := f.owner.StartRun(ctx, "galerie", RunRequest{Service: "web", Command: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	// A deployer: logs.read without secrets.read (a viewer holds neither).
	vera := putMember(t, f.st, org, "vera", RoleDeployer, false)
	viewer := Actor{Org: org, Name: "vera", Account: vera.ID, Source: SourceCLI, Access: testAccess(org, vera.ID, RoleDeployer)}
	_, err = svc.RunOutput(ctx, viewer, withSecrets, 0, 0)
	if code, _ := ErrorStatus(err); code != http.StatusForbidden {
		t.Errorf("viewer read the output of a run given secrets: %v", err)
	}
	if _, err := svc.RunOutput(ctx, viewer, plain.ID, 0, 0); err != nil {
		t.Errorf("viewer, run without secrets: %v", err)
	}
	viewer.Access = testAccess(org, vera.ID, RoleAdmin, "read", "secrets")
	if _, err := svc.RunOutput(ctx, viewer, withSecrets, 0, 0); err != nil {
		t.Errorf("read+secrets, run given secrets: %v", err)
	}
}
