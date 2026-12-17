package cli

import (
	"encoding/json"
	"io"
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

// An app that only holds secrets so far has nothing more to print.
func TestAppNeverDeployed(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AppDetail{AppSummary: api.AppSummary{Name: "shop", Status: api.StatusNone, Domains: []string{}}})
	})
	if code := h.run("app", "shop"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "never deployed") || !strings.Contains(out, "sheerglass secret list shop") || strings.Contains(out, "SPEC") {
		t.Errorf("app shop = %q", out)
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

func serveMove(t *testing.T, h *harness, posted *[]api.MoveRequest, renamed *[]string, state ...string) {
	st := ""
	if len(state) > 0 {
		st = state[0]
	}
	plan := api.MovePlan{App: "galerie", To: "acme", Name: "perline", GrantNodes: []string{"box"},
		Hosts:   []api.HostChange{{Host: "galerie.example.net", Action: api.HostAssign}},
		Dropped: []string{"token ci (limited to galerie)", "member dee removed"}, Secrets: []string{"SESSION_SECRET"},
		PreMoveSnapshots: 3, Warnings: []string{"a local backup password will be made in acme"}, Digest: "sha256:abc"}
	h.mux.HandleFunc("GET /v1/apps/galerie/move", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("to") != "acme" || q.Get("name") != "perline" {
			t.Errorf("plan query %v", q)
		}
		writeJSON(w, plan)
	})
	h.mux.HandleFunc("POST /v1/apps/galerie/move", func(w http.ResponseWriter, r *http.Request) {
		var req api.MoveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		*posted = append(*posted, req)
		writeJSON(w, api.MoveResult{App: "galerie", To: "acme", Name: "perline", Plan: plan, Secrets: 1, State: st})
	})
	h.mux.HandleFunc("POST /v1/apps/galerie/rename", func(w http.ResponseWriter, r *http.Request) {
		var req api.RenameRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		*renamed = append(*renamed, req.Name)
		writeJSON(w, api.RenameResult{From: "galerie", To: req.Name, Secrets: 1, State: "renaming"})
	})
	// A renamed app is in this organisation; a moved one is not.
	h.mux.HandleFunc("GET /v1/apps/perline", func(w http.ResponseWriter, r *http.Request) {
		if len(*renamed) > 0 {
			writeJSON(w, api.AppDetail{AppSummary: api.AppSummary{Name: "perline"}})
			return
		}
		http.Error(w, `{"error":"app \"perline\" not found"}`, http.StatusNotFound)
	})
}

func TestAppsRenameCommand(t *testing.T) {
	h := newHarness(t)
	var posted []api.MoveRequest
	var renamed []string
	serveMove(t, h, &posted, &renamed)
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return false }
	// Without a terminal and --yes nothing is sent, and the command fails:
	// a script that left out --yes must not read success.
	if code := h.run("apps", "rename", "galerie", "perline"); code != exitOther || len(renamed) != 0 {
		t.Fatalf("no terminal, no --yes: exit %d, sent %v (%s)", code, renamed, h.stderr)
	}
	if !strings.Contains(h.stderr.String(), "pass --yes") || !strings.Contains(h.stdout.String(), "name:") {
		t.Errorf("stdout %q, stderr %q", h.stdout, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("apps", "rename", "galerie", "perline", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(renamed) != 1 || renamed[0] != "perline" || !strings.Contains(h.stdout.String(), "renamed galerie to perline") {
		t.Errorf("sent %v, output %q", renamed, h.stdout)
	}
}

func TestAppsMoveCommand(t *testing.T) {
	h := newHarness(t)
	var posted []api.MoveRequest
	var renamed []string
	serveMove(t, h, &posted, &renamed)
	if code := h.run("apps", "move", "galerie", "--to", "acme", "--name", "perline", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(posted) != 1 || posted[0] != (api.MoveRequest{To: "acme", Name: "perline", Plan: "sha256:abc"}) {
		t.Errorf("posted %+v", posted)
	}
	out := h.stdout.String()
	for _, w := range []string{"grant node box", "assign host galerie.example.net", "token ci (limited to galerie)", "member dee removed",
		"SESSION_SECRET", "3 stay in the source", "warning: a local backup password", "moved galerie to acme as perline"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
	if strings.Contains(out, "still") {
		t.Errorf("settled move says it is still settling: %q", out)
	}
	h.stdout.Reset()
	if code := h.run("apps", "move", "galerie", "--to", "acme", "--name", "perline", "--yes", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	var res api.MoveResult
	if err := json.Unmarshal(h.stdout.Bytes(), &res); err != nil || res.Name != "perline" || res.Plan.Digest != "sha256:abc" {
		t.Errorf("--json = %q, %v", h.stdout, err)
	}
	if len(posted) != 2 || posted[1].Plan != "sha256:abc" {
		t.Errorf("second post %+v", posted)
	}
}

func TestAppsMoveStillSettling(t *testing.T) {
	h := newHarness(t)
	var posted []api.MoveRequest
	var renamed []string
	serveMove(t, h, &posted, &renamed, "moving")
	if code := h.run("apps", "move", "galerie", "--to", "acme", "--name", "perline", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "moved galerie to acme") || !strings.Contains(out, "org use acme") {
		t.Errorf("output %q", out)
	}
}

func TestAppsMoveAbortedSendsNothing(t *testing.T) {
	h := newHarness(t)
	var posted []api.MoveRequest
	var renamed []string
	serveMove(t, h, &posted, &renamed)
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return false }
	if code := h.run("apps", "move", "galerie", "--to", "acme", "--name", "perline"); code != exitOther || len(posted) != 0 {
		t.Fatalf("no terminal: exit %d, posted %v", code, posted)
	}
	if !strings.Contains(h.stderr.String(), "pass --yes") {
		t.Errorf("stderr %q", h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "grant node box") {
		t.Errorf("plan not shown: %q", h.stdout)
	}
	stdinIsTerminal = func(io.Reader) bool { return true }
	h.cli.Stdin = strings.NewReader("n\n")
	if code := h.run("apps", "move", "galerie", "--to", "acme", "--name", "perline"); code != exitOther || len(posted) != 0 {
		t.Errorf("answered no: exit %d, posted %v", code, posted)
	}
	h.cli.Stdin = strings.NewReader("y\n")
	if code := h.run("apps", "move", "galerie", "--to", "acme", "--name", "perline"); code != 0 || len(posted) != 1 || posted[0].Plan != "sha256:abc" {
		t.Errorf("answered yes: exit %d, posted %v: %s", code, posted, h.stderr)
	}
}

// TestAppsMoveRefusedExitCodes: a refused plan or move exits with the
// code of its refusal (#24), and with --json prints one error object on
// stderr and nothing on stdout.
func TestAppsMoveRefusedExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		planCode string // the plan's refusal; "" serves the plan
		moveCode string // the move's refusal
		status   int
		want     int
	}{
		{"not an operator", api.CodeForbidden, "", http.StatusForbidden, exitDenied},
		{"unknown organisation", api.CodeNotFound, "", http.StatusNotFound, exitNotFound},
		{"app busy", api.CodeConflict, "", http.StatusConflict, exitConflict},
		{"plan changed", "", api.CodePlanChanged, http.StatusConflict, exitConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, jsonOut := range []bool{false, true} {
				h := newHarness(t)
				refuse := func(w http.ResponseWriter, code string) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(api.ErrorBody{Error: "refused: " + code, Code: code})
				}
				posted := 0
				h.mux.HandleFunc("GET /v1/apps/galerie/move", func(w http.ResponseWriter, r *http.Request) {
					if tc.planCode != "" {
						refuse(w, tc.planCode)
						return
					}
					writeJSON(w, api.MovePlan{App: "galerie", To: "acme", Name: "galerie", Digest: "sha256:abc"})
				})
				h.mux.HandleFunc("POST /v1/apps/galerie/move", func(w http.ResponseWriter, r *http.Request) {
					posted++
					refuse(w, tc.moveCode)
				})
				args := []string{"apps", "move", "galerie", "--to", "acme", "--yes"}
				if jsonOut {
					args = append(args, "--json")
				}
				if code := h.run(args...); code != tc.want {
					t.Fatalf("json %v: exit %d, want %d (%s)", jsonOut, code, tc.want, h.stderr)
				}
				if tc.planCode != "" && posted != 0 {
					t.Errorf("a refused plan still posted the move")
				}
				if !jsonOut {
					continue
				}
				if h.stdout.Len() != 0 {
					t.Errorf("stdout on failure: %q", h.stdout)
				}
				var e errorJSON
				if err := json.Unmarshal(h.stderr.Bytes(), &e); err != nil || e.Exit != tc.want || e.Status != tc.status {
					t.Errorf("stderr %q is not one error object of exit %d: %v", h.stderr, tc.want, err)
				}
			}
		})
	}
}

// A variable an agent set unseen is marked in `env`; `env confirm` shows
// each value, asks unless --yes, and sends the hash of each value seen.
func TestEnvUnseenMarkedAndConfirmed(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop/env", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(api.EnvResponse{Services: map[string][]api.EnvVar{
			"api": {{Name: "API_URL", Value: "https://x.example.net", Source: "dashboard", Overridden: true, Unseen: true, UnseenSHA256: "abc"},
				{Name: "MODE", Value: "web", Source: "file"}}}})
	})
	var got []api.EnvConfirmRequest
	h.mux.HandleFunc("POST /v1/apps/shop/env/confirm", func(w http.ResponseWriter, r *http.Request) {
		var req api.EnvConfirmRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("env", "shop"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, line := range strings.Split(h.stdout.String(), "\n") {
		if marked := strings.Contains(line, "not seen"); marked != strings.Contains(line, "API_URL") {
			t.Errorf("line %q: marked %v", line, marked)
		}
	}
	// Without a terminal and without --yes, nothing is sent.
	h.stdout.Reset()
	if code := h.run("env", "confirm", "shop", "api.API_URL"); code == 0 || len(got) != 0 {
		t.Errorf("without --yes: exit %d, sent %v", code, got)
	}
	if !strings.Contains(h.stdout.String(), `api.API_URL = "https://x.example.net"`) {
		t.Errorf("the value is not shown: %q", h.stdout)
	}
	if code := h.run("env", "confirm", "shop", "api.API_URL", "api.MODE", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(got) != 1 || len(got[0].Vars) != 1 || got[0].Vars[0] != (api.EnvConfirmVar{Name: "api.API_URL", ValueSHA256: "abc"}) {
		t.Errorf("sent %+v", got)
	}
	for _, bad := range [][]string{{"env", "confirm", "shop"}, {"env", "confirm", "shop", "API_URL"}} {
		if code := h.run(bad...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", bad, code, exitUsage)
		}
	}
}
