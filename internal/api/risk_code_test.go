package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A deploy that adds a job or changes what a job runs or receives, or a
// service's health command or mounts, is held; the same spec is not.
func TestDeployRiskCodeAndData(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	a := agentOf("acct")
	path := map[string]string{"app": "galerie"}
	deploy := func(spec string) Risk {
		return assess(t, f, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: spec, Images: galerieImages}))
	}
	base := galerieSpec(t) + "\n" + hourlyJob
	if r := deploy(base); r.Risky {
		t.Errorf("unchanged: risky (%s)", r.Summary)
	}
	// A removed job is not a change.
	if r := deploy(galerieSpec(t)); r.Risky {
		t.Errorf("job removed: risky (%s)", r.Summary)
	}
	cases := []struct{ name, spec, want string }{
		{"add job", base + "  other:\n    service: api\n    command: [env]\n    schedule: \"0 5 * * *\"\n    secrets: [EXTRA]\n", "job `other` is added"},
		{"job command", strings.Replace(base, "[rake, nightly]", "[env]", 1), "job `nightly` changes (command)"},
		{"job secrets", strings.Replace(base, "secrets: [EXTRA]", "secrets: [EXTRA, SESSION_SECRET]", 1), "job `nightly` changes (secrets)"},
		{"job env", strings.Replace(base, jobEnvValue, "other", 1), "job `nightly` changes (env)"},
		{"job service", strings.Replace(base, "service: api\n    command: [rake", "service: web\n    command: [rake", 1), "job `nightly` changes (service)"},
		{"health cmd", strings.Replace(base, "    mounts:\n      /data: media\n", "    mounts:\n      /data: media\n    health:\n      cmd: [\"true\"]\n", 1), "health command of `api`"},
		{"mounts", strings.Replace(base, "/data: media", "/srv: media", 1), "mounts of `api`"},
	}
	for _, c := range cases {
		if c.spec == base {
			t.Fatalf("%s: the spec did not change", c.name)
		}
		r := deploy(c.spec)
		if !r.Risky || !strings.Contains(holdSummary(r), c.want) {
			t.Errorf("%s: %+v, want risky naming %q", c.name, r, c.want)
		}
		if strings.Contains(holdSummary(r), jobEnvValue) {
			t.Errorf("%s: the summary carries a value", c.name)
		}
	}
}

// A redeploy puts the stored spec (jobs included) back with older images, so
// an app with jobs is not held for them.
func TestRedeployRiskWithJobs(t *testing.T) {
	f := jobsGalerie(t, hourlyJob)
	path := map[string]string{"app": "galerie"}
	r := assess(t, f, agentOf("acct"), "Redeploy", held(t, "POST", "POST /v1/apps/{app}/redeploy", path, nil, RedeployRequest{}))
	if r.Risky {
		t.Errorf("redeploy with unchanged jobs: risky (%s)", r.Summary)
	}
}

// The known-command key covers the service and the env.
func TestRunRiskServiceAndEnv(t *testing.T) {
	f := runnableGalerie(t)
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	a := agentOf(acc.ID)
	path := map[string]string{"app": "galerie"}
	run := func(req RunRequest) Risk {
		return assess(t, f, a, "StartRun", held(t, "POST", "POST /v1/apps/{app}/runs", path, nil, req))
	}
	req := RunRequest{Service: "api", Command: []string{"env"}, Env: map[string]string{"PGHOST": "db"}}
	if err := allApps(f.st, org).RecordCommand(context.Background(), acc.ID, "galerie", reqKey(req)); err != nil {
		t.Fatal(err)
	}
	if r := run(req); r.Risky {
		t.Errorf("identical: risky (%s)", r.Summary)
	}
	other := req
	other.Service = "web"
	if !run(other).Risky {
		t.Error("the same argv in another service: not risky")
	}
	other = req
	other.Env = map[string]string{"PGHOST": "evil.example"}
	if !run(other).Risky {
		t.Error("the same argv with another env value: not risky")
	}
	other.Env = nil
	if !run(other).Risky {
		t.Error("the same argv without the env: not risky")
	}
}

// A deploy that changes how a service is replaced is held.
func TestAgentDeployChangingUpdateIsHeld(t *testing.T) {
	f := newFixture(t, time.Second)
	at := "    mounts:\n      /data: media\n"
	with := func(update string) string {
		s := galerieSpec(t)
		if !strings.Contains(s, at) {
			t.Fatal("galerie spec has no api mounts")
		}
		return strings.Replace(s, at, at+"    health:\n      cmd: [\"true\"]\n    update: "+update+"\n", 1)
	}
	if _, err := f.owner.Deploy(context.Background(), "galerie", with("stop-first"), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	a := agentOf("acct")
	path := map[string]string{"app": "galerie"}
	deploy := func(spec string) Risk {
		return assess(t, f, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: spec, Images: galerieImages}))
	}
	if r := deploy(with("stop-first")); r.Risky {
		t.Errorf("unchanged update mode: risky (%s)", r.Summary)
	}
	if r := deploy(with("start-first")); !r.Risky || !strings.Contains(holdSummary(r), "the update mode of `api` changes") {
		t.Errorf("changed update mode: %+v", r)
	}
}

// The update mode is compared as the mode it gives: no update on a service
// with a health check is start-first, so a change between the two is not
// held, while one to stop-first is.
func TestAgentDeployComparesTheEffectiveUpdateMode(t *testing.T) {
	f := newFixture(t, time.Second)
	at := "    mounts:\n      /data: media\n"
	with := func(update string) string {
		s := galerieSpec(t)
		if !strings.Contains(s, at) {
			t.Fatal("galerie spec has no api mounts")
		}
		add := at + "    health:\n      cmd: [\"true\"]\n"
		if update != "" {
			add += "    update: " + update + "\n"
		}
		return strings.Replace(s, at, add, 1)
	}
	if _, err := f.owner.Deploy(context.Background(), "galerie", with("start-first"), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	a := agentOf("acct")
	path := map[string]string{"app": "galerie"}
	deploy := func(spec string) Risk {
		return assess(t, f, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: spec, Images: galerieImages}))
	}
	if r := deploy(with("")); r.Risky {
		t.Errorf("start-first to none (start-first with a health check): risky (%s)", r.Summary)
	}
	if r := deploy(with("stop-first")); !r.Risky || !strings.Contains(holdSummary(r), "the update mode of `api` changes") {
		t.Errorf("start-first to stop-first: %+v", r)
	}
}
