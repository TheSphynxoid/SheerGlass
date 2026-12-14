package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func serveApps(h *harness) {
	dep := &api.Deployment{ID: "d1", App: "galerie", SpecVersion: 2, State: "done", Actor: "owner", Commit: testSHA + "-dirty",
		StartedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), FinishedAt: time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC)}
	sum := api.AppSummary{Name: "galerie", Status: "running", Node: "box", Domains: []string{"galerie.example.org"}, LatestDeployment: dep}
	h.mux.HandleFunc("GET /v1/apps", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.AppSummary{sum, {Name: "blog", Status: "none", Domains: []string{}}})
	})
	h.mux.HandleFunc("GET /v1/apps/galerie", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AppDetail{AppSummary: sum, SpecVersion: 2,
			Spec:        []api.SpecField{{Path: "services.api.size", Value: "small", Explain: "How much the service may use."}},
			Containers:  []api.AppContainer{{Node: "box", ContainerState: api.ContainerState{Name: "sg-galerie-api", State: "running", Health: "healthy"}}},
			Deployments: []api.Deployment{*dep}, Resources: []string{"db"}})
	})
	h.mux.HandleFunc("GET /v1/apps/galerie/secrets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.SecretInfo{{Name: "SESSION_SECRET", UpdatedAt: time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)}})
	})
}

func TestAppsCommand(t *testing.T) {
	h := newHarness(t)
	serveApps(h)
	if code := h.run("apps"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"APP", "STATUS", "NODE", "DOMAINS", "galerie", "running", "box", "galerie.example.org", "blog", "none"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
	h.stdout.Reset()
	if code := h.run("apps", "--json"); code != 0 || !strings.Contains(h.stdout.String(), `"status": "running"`) {
		t.Errorf("--json = %q (%s)", h.stdout, h.stderr)
	}
}

func TestAppCommand(t *testing.T) {
	h := newHarness(t)
	serveApps(h)
	if code := h.run("app", "galerie"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"galerie", "running", "services.api.size", "small", "How much the service may use.",
		"sg-galerie-api", "healthy", "d1", "done", "db", "commit: abc1234-dirty"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
	h.stdout.Reset()
	if code := h.run("app", "--json", "galerie"); code != 0 || !strings.Contains(h.stdout.String(), `"explain"`) {
		t.Errorf("--json = %q (%s)", h.stdout, h.stderr)
	}
	if code := h.run("app"); code == 0 {
		t.Error("app without a name succeeded")
	}
}

func TestSecretList(t *testing.T) {
	h := newHarness(t)
	serveApps(h)
	if code := h.run("secret", "list", "galerie"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"NAME", "UPDATED", "SESSION_SECRET", "2026-11-30T08:00Z"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
	if code := h.run("secret", "list"); code == 0 {
		t.Error("secret list without an app succeeded")
	}
}

func TestUsageListsAppCommands(t *testing.T) {
	for _, c := range []string{"apps [--json]", "app <app> [--json]", "secret list <app>", "redeploy <app>", "env reset <app>"} {
		if !strings.Contains(usage, "\n  "+c) {
			t.Errorf("usage lacks %q", c)
		}
	}
}

func TestRedeployPrintsChanges(t *testing.T) {
	h := newHarness(t)
	var got api.RedeployRequest
	h.mux.HandleFunc("POST /v1/apps/shop/redeploy", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		res := api.RedeployResponse{Plan: api.RedeployPlan{From: "d-old",
			Changes: []api.ImageChange{{Service: "api", From: "reg/api@sha256:new", To: "reg/api@sha256:old"}},
			Ignored: []string{"gone"}}}
		if r.URL.Query().Get("dry_run") != "true" {
			res.DeploymentID = "d-1"
		}
		writeJSON(w, res)
	})
	h.mux.HandleFunc("GET /v1/deployments/d-1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	})
	if code := h.run("redeploy", "shop", "--deployment", "d-old", "--dry-run"); code != 0 {
		t.Fatalf("dry run exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"api", "reg/api@sha256:new", "reg/api@sha256:old", "gone"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
	if strings.Contains(out, "started") || got.DeploymentID != "d-old" {
		t.Errorf("dry run out = %q, req = %+v", out, got)
	}
	if !strings.Contains(out, "image: follow the current spec") {
		t.Errorf("no image-only note in %q", out)
	}
	h.stdout.Reset()
	if code := h.run("redeploy", "shop"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out = h.stdout.String()
	if !strings.Contains(out, "deployment d-1 started") || !strings.Contains(out, "deployment d-1 done") {
		t.Errorf("out = %q", out)
	}
	h.stdout.Reset()
	if code := h.run("redeploy", "shop", "--no-wait"); code != 0 || strings.Contains(h.stdout.String(), "done") {
		t.Errorf("--no-wait: exit %d, %q", code, h.stdout)
	}
}

func TestEnvReset(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("DELETE /v1/apps/shop/env/{name}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("name") != "api.LOG_LEVEL" {
			t.Errorf("name = %q", r.PathValue("name"))
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("env", "reset", "shop", "api.LOG_LEVEL"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "api.LOG_LEVEL") {
		t.Errorf("out = %q", h.stdout)
	}
	for _, bad := range [][]string{{"env", "reset", "shop", "api."}, {"env", "reset", "shop", "LOG_LEVEL"}, {"env", "reset", "shop"}} {
		if code := h.run(bad...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", bad, code, exitUsage)
		}
	}
}
