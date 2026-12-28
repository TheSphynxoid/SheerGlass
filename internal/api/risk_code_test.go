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

// The known-command key covers the service; a run with an env the agent sets
// is held whatever was run before (TestAgentRunShowsItsEnv).
func TestRunRiskServiceAndEnv(t *testing.T) {
	f := runnableGalerie(t)
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	a := agentOf(acc.ID)
	path := map[string]string{"app": "galerie"}
	run := func(req RunRequest) Risk {
		return assess(t, f, a, "StartRun", held(t, "POST", "POST /v1/apps/{app}/runs", path, nil, req))
	}
	req := RunRequest{Service: "api", Command: []string{"env"}}
	if err := allApps(f.st, org).RecordCommand(context.Background(), acc.ID, "galerie", reqKey(req)); err != nil {
		t.Fatal(err)
	}
	if r := run(req); r.Risky {
		t.Errorf("identical: risky (%s)", r.Summary)
	}
	withEnv := req
	withEnv.Env = map[string]string{"PGHOST": "db"}
	if err := allApps(f.st, org).RecordCommand(context.Background(), acc.ID, "galerie", reqKey(withEnv)); err != nil {
		t.Fatal(err)
	}
	if !run(withEnv).Risky {
		t.Error("identical with an env: not risky")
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

// An agent's deploy that moves a domain to another port of its service, that
// starts keeping request paths in the access log, that changes when a job
// runs, that changes who may reach a service (a list added, widened,
// narrowed or taken away), or that adds, takes away or moves a route, is
// held, saying so.
func TestAgentDeployChangingExposureOrScheduleIsHeld(t *testing.T) {
	f := newFixture(t, time.Second)
	const job = "\njobs:\n  wipe:\n    service: api\n    command: [rake, wipe]\n    schedule: \"0 4 1 1 *\"\n"
	base := "version: 2\n" + galerieSpec(t) + job
	const expose = "    expose:\n      port: 80\n      domain: galerie.example.net\n"
	if !strings.Contains(base, expose) {
		t.Fatal("galerie spec exposes no port 80")
	}
	if _, err := f.owner.Deploy(context.Background(), "galerie", base, galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	path := map[string]string{"app": "galerie"}
	deploy := func(spec string) Risk {
		return assess(t, f, agentOf("acct"), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: spec, Images: galerieImages}))
	}
	if r := deploy(base); r.Risky {
		t.Fatalf("unchanged: risky (%s)", r.Summary)
	}
	for what, c := range map[string]struct{ spec, says string }{
		"another port": {strings.Replace(base, "      port: 80\n", "      port: 9229\n", 1), "the exposed port of `caddy` changes to `9229`"},
		"paths logged": {strings.Replace(base, expose, expose+"      log_paths: true\n", 1), "the access log of `caddy` starts keeping request paths"},
		"a schedule":   {strings.Replace(base, `"0 4 1 1 *"`, `"* * * * *"`, 1), "job `wipe` changes (schedule to `* * * * *`)"},
		"a timezone":   {strings.Replace(base, `"0 4 1 1 *"`, "\"0 4 1 1 *\"\n    timezone: Pacific/Kiritimati", 1), "job `wipe` changes (timezone)"},
		"a timeout":    {strings.Replace(base, `"0 4 1 1 *"`, "\"0 4 1 1 *\"\n    timeout: 23h", 1), "job `wipe` changes (timeout)"},
		"a list added": {strings.Replace(base, expose, expose+"      allow:\n        - ips: [203.0.113.0/24]\n", 1),
			"`caddy`: everybody not in this list is cut off, live users included: it admits only requests from `203.0.113.0/24`"},
	} {
		r := deploy(c.spec)
		if !r.Risky || !strings.Contains(holdSummary(r), c.says) {
			t.Errorf("%s: %v %q, want %q", what, r.Risky, holdSummary(r), c.says)
		}
	}
	// A list widened, narrowed or taken away.
	listed := func(ranges string) string {
		return strings.Replace(base, expose, expose+"      allow:\n        - ips: ["+ranges+"]\n", 1)
	}
	if _, err := f.owner.Deploy(context.Background(), "galerie", listed("203.0.113.0/24, 198.51.100.0/24"), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if r := deploy(listed("203.0.113.0/24, 198.51.100.0/24")); r.Risky {
		t.Errorf("the same list: risky (%s)", r.Summary)
	}
	for what, c := range map[string]struct{ spec, says string }{
		"widened":    {listed("203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24"), "`caddy`: admits requests from `192.0.2.0/24`"},
		"narrowed":   {listed("203.0.113.0/24"), "`caddy`: no longer admits requests from `198.51.100.0/24`"},
		"taken away": {base, "`caddy`: opens it to everybody: anyone may reach it, not only requests from `203.0.113.0/24`, `198.51.100.0/24`"},
	} {
		r := deploy(c.spec)
		if !r.Risky || !strings.Contains(holdSummary(r), c.says) {
			t.Errorf("a list %s: %v %q, want %q", what, r.Risky, holdSummary(r), c.says)
		}
	}
	if _, err := f.owner.Deploy(context.Background(), "galerie", base, galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")

	// A route added, taken away or moved, by the agent of an operator.
	g, _, op := routeBox(t)
	for what, c := range map[string]struct{ spec, says string }{
		"added": {routedSpec("back.example.com", 9100) + "  admin:\n    domain: admin.example.com\n    port: 9200\n",
			"route `admin` reaches port `9200` of the ingress host at `admin.example.com`, for everybody"},
		"taken away": {"name: office\nservices: {}\n", "route `back` to port `9100` of the ingress host goes, and its domain `back.example.com`, which admitted everybody"},
		"moved":      {routedSpec("back.example.com", 9300), "route `back` at `back.example.com` moves from port `9100` to port `9300` of the ingress host"},
	} {
		r := assess(t, g, op, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", pathOf("app", "office"), nil, DeployRequest{Spec: c.spec}))
		if !r.Risky || !strings.Contains(holdSummary(r), c.says) {
			t.Errorf("a route %s: %v %q, want %q", what, r.Risky, holdSummary(r), c.says)
		}
	}

	// Keeping fewer paths is no risk.
	if _, err := f.owner.Deploy(context.Background(), "galerie", strings.Replace(base, expose, expose+"      log_paths: true\n", 1), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if r := deploy(base); r.Risky {
		t.Errorf("paths no longer logged: risky (%s)", r.Summary)
	}
}
