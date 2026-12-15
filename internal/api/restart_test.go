package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// restartSpec has a start-first service (web, with a health check) and a
// stop-first one (worker).
const restartSpec = `name: till
services:
  web:
    image: nginx:1.27
    health:
      cmd: ["CMD", "true"]
  worker:
    image: busybox:1.36
`

// deployedRestartShop deploys till and reports its containers running (web
// healthy), so the deployment is done.
func deployedRestartShop(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "till", restartSpec, nil); err != nil {
		t.Fatal(err)
	}
	reportShop(t, f, "running", "healthy")
	if d := latest(t, f, "till"); d.State != "done" {
		t.Fatalf("deployment = %+v", d)
	}
	return f
}

// reportShop reports till's containers with worker in state and web
// healthy as health says, for the node's current assignment.
func reportShop(t *testing.T, f *fixture, workerState, webHealth string) {
	t.Helper()
	ctx := context.Background()
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	rep := Report{Generation: a.Generation, Containers: []ContainerState{
		{Name: objName(t, f.st, org, "till", "web"), State: "running", Health: webHealth},
		{Name: objName(t, f.st, org, "till", "worker"), State: workerState},
	}}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}

// shopHashes is each till container's config hash and restart generation
// in the node's assignment, by service.
func shopHashes(t *testing.T, f *fixture) map[string]model.Container {
	t.Helper()
	a, err := f.node.Assignment(context.Background(), f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]model.Container{}
	for _, c := range a.Containers {
		if c.Labels[resolve.LabelApp] == "till" && c.Labels[resolve.LabelService] != "" {
			out[c.Labels[resolve.LabelService]] = c
		}
	}
	return out
}

// A restart changes the restarted service's config hash, and no other
// container's; a second restart changes it again.
func TestRestartChangesHashOfOneService(t *testing.T) {
	f := deployedRestartShop(t)
	ctx := context.Background()
	before := shopHashes(t, f)
	res, err := f.owner.RestartService(ctx, "till", "worker")
	if err != nil {
		t.Fatal(err)
	}
	if res.Gen != 1 || res.App != "till" || res.Service != "worker" || len(res.Nodes) != 1 || res.Nodes[0] != "box" {
		t.Errorf("restart = %+v", res)
	}
	after := shopHashes(t, f)
	if after["worker"].ConfigHash == before["worker"].ConfigHash || after["worker"].Restart != 1 {
		t.Errorf("worker after restart: hash %s (was %s), gen %d", after["worker"].ConfigHash, before["worker"].ConfigHash, after["worker"].Restart)
	}
	if after["web"].ConfigHash != before["web"].ConfigHash || after["web"].Restart != 0 {
		t.Errorf("web changed: %s -> %s", before["web"].ConfigHash, after["web"].ConfigHash)
	}
	if _, err := f.owner.RestartService(ctx, "till", "worker"); err != nil {
		t.Fatal(err)
	}
	if again := shopHashes(t, f); again["worker"].ConfigHash == after["worker"].ConfigHash || again["worker"].Restart != 2 {
		t.Errorf("second restart: hash %s, gen %d", again["worker"].ConfigHash, again["worker"].Restart)
	}
	var audited bool
	for _, e := range f.auditActions(t) {
		if e.Action == "service.restart" && e.Target == "till/worker" && e.Actor == "owner" {
			audited = true
		}
	}
	if !audited {
		t.Error("no service.restart audit entry")
	}
	// A later deploy keeps the generation: the restart is not undone.
	if _, err := f.owner.Deploy(ctx, "till", restartSpec, nil); err != nil {
		t.Fatal(err)
	}
	if got := shopHashes(t, f)["worker"].Restart; got != 2 {
		t.Errorf("gen after a deploy = %d", got)
	}
}

func TestRestartRefusals(t *testing.T) {
	f := deployedRestartShop(t)
	ctx := context.Background()
	svc, ada := f.srv.Service(), memberActor(t, f.st, org, "ada", RoleAdmin)
	if _, err := svc.RestartService(ctx, ada, "till", "nope"); kindOf(err) != KindNotFound {
		t.Errorf("unknown service: %v", err)
	}
	if _, err := svc.RestartService(ctx, ada, "ghost", "web"); kindOf(err) != KindNotFound {
		t.Errorf("unknown app: %v", err)
	}
}

// A restart while the app's deployment runs is refused, naming the app.
func TestRestartRefusedDuringDeploy(t *testing.T) {
	f := deployedRestartShop(t)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "till", strings.Replace(restartSpec, "nginx:1.27", "nginx:1.28", 1), nil); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "till"); d.State != "running" {
		t.Fatalf("deployment = %+v", d)
	}
	_, err := f.srv.Service().RestartService(ctx, memberActor(t, f.st, org, "ada", RoleAdmin), "till", "worker")
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "till is deploying; restart after it ends") {
		t.Fatalf("restart during a deploy: %v", err)
	}
	if g := shopHashes(t, f)["worker"].Restart; g != 0 {
		t.Errorf("gen raised by a refused restart: %d", g)
	}
}

// A stop-first service running and healthy is risky to restart (brief
// downtime); down or unhealthy, it is not; a start-first one never is.
func TestRestartRuleStopFirstHealthyRisky(t *testing.T) {
	f := deployedRestartShop(t)
	ctx := context.Background()
	svc, ada := f.srv.Service(), memberActor(t, f.st, org, "ada", RoleAdmin)
	judge := func(service string) Risk {
		t.Helper()
		r, err := restartRule(ctx, svc, ada, HeldRequest{Method: "POST",
			Pattern: "POST /v1/apps/{app}/services/{service}/restart", Path: map[string]string{"app": "till", "service": service}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := judge("worker"); !r.Risky || r.Summary != "restart worker of till: brief downtime" {
		t.Errorf("healthy stop-first: %+v", r)
	}
	if r := judge("web"); r.Risky || r.Summary != "restart web of till" {
		t.Errorf("start-first: %+v", r)
	}
	reportShop(t, f, "exited", "unhealthy")
	if r := judge("worker"); r.Risky || r.Summary != "restart worker of till" {
		t.Errorf("stopped stop-first: %+v", r)
	}
	if r := judge("web"); r.Risky {
		t.Errorf("unhealthy start-first: %+v", r)
	}
}
