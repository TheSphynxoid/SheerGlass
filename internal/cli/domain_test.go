package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// serveDomain fakes the domain endpoints of galerie's caddy; it returns
// the hosts set and the resets done (dry runs excluded).
func serveDomain(t *testing.T, h *harness) (sets *[]string, resets *int) {
	sets, resets = new([]string), new(int)
	plan := api.DomainPlan{From: "galerie.example.net", To: "live.example.net", ZoneFrom: "example.net", ZoneTo: "example.net",
		OldRecordKept: true, OldRecordManaged: true, Gap: "App galerie is redeployed with its current images; galerie.example.net stops answering."}
	h.mux.HandleFunc("PUT /v1/apps/galerie/domains/caddy", func(w http.ResponseWriter, r *http.Request) {
		var req api.ValueRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Value != "live.example.net" {
			t.Errorf("body %+v, %v", req, err)
		}
		if r.URL.Query().Get("dry_run") == "true" {
			writeJSON(w, plan)
			return
		}
		*sets = append(*sets, req.Value)
		if r.URL.Query().Get("delete_old") == "true" {
			*sets = append(*sets, "delete_old")
			writeJSON(w, api.DomainChangeResponse{DeployResponse: api.DeployResponse{DeploymentID: "d-1"}, OldRecordDeleted: true})
			return
		}
		writeJSON(w, api.DeployResponse{DeploymentID: "d-1", Warnings: []string{"dns x: slow"}})
	})
	h.mux.HandleFunc("DELETE /v1/apps/galerie/domains/caddy", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dry_run") == "true" {
			writeJSON(w, api.DomainPlan{From: plan.To, To: plan.From, ZoneFrom: "example.net", ZoneTo: "example.net", OldRecordKept: true})
			return
		}
		*resets++
		writeJSON(w, api.DeployResponse{DeploymentID: "d-1"})
	})
	h.mux.HandleFunc("GET /v1/deployments/d-1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.DeploymentStatus{ID: "d-1", App: "galerie", State: "done"})
	})
	return sets, resets
}

func TestDomainSetPlansThenRedeploys(t *testing.T) {
	h := newHarness(t)
	sets, _ := serveDomain(t, h)

	// No terminal, no --yes: the plan, and nothing changes.
	if code := h.run("domain", "set", "galerie", "caddy", "live.example.net"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"galerie.example.net", "live.example.net", "example.net", "kept", "sheerglass dns delete",
		"current images", "--yes"} {
		if !strings.Contains(out, w) {
			t.Errorf("plan lacks %q:\n%s", w, out)
		}
	}
	if len(*sets) != 0 {
		t.Fatalf("set without --yes: %v", *sets)
	}

	// A terminal: it asks; no is no.
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return true }
	h.cli.Stdin = strings.NewReader("n\n")
	if code := h.run("domain", "set", "galerie", "caddy", "live.example.net"); code == 0 || len(*sets) != 0 {
		t.Fatalf("answer no: exit %d, sets %v", code, *sets)
	}
	h.stdout.Reset()
	h.cli.Stdin = strings.NewReader("y\n")
	if code := h.run("domain", "set", "galerie", "caddy", "live.example.net"); code != 0 {
		t.Fatalf("answer yes: exit %d: %s", code, h.stderr)
	}
	out = h.stdout.String()
	if len(*sets) != 1 || !strings.Contains(out, "deployment d-1 started") || !strings.Contains(out, "warning: dns x: slow") ||
		!strings.Contains(out, "deployment d-1 done") {
		t.Errorf("sets %v, out:\n%s", *sets, out)
	}

	// --yes applies without asking.
	stdinIsTerminal = func(io.Reader) bool { return false }
	if code := h.run("domain", "set", "galerie", "caddy", "live.example.net", "--yes", "--no-wait"); code != 0 || len(*sets) != 2 {
		t.Fatalf("--yes: exit %d, sets %v: %s", code, *sets, h.stderr)
	}
	for _, bad := range [][]string{{"domain"}, {"domain", "set", "galerie", "caddy"}, {"domain", "reset", "galerie"}, {"domain", "move"}} {
		if code := h.run(bad...); code != exitUsage && code != exitOther {
			t.Errorf("%v: exit %d, want a refusal", bad, code)
		}
	}
}

func TestDomainReset(t *testing.T) {
	h := newHarness(t)
	_, resets := serveDomain(t, h)
	if code := h.run("domain", "reset", "galerie", "caddy"); code != 0 || *resets != 0 {
		t.Fatalf("without --yes: exit %d, resets %d", code, *resets)
	}
	if out := h.stdout.String(); !strings.Contains(out, "live.example.net") || !strings.Contains(out, "--yes") {
		t.Errorf("plan:\n%s", out)
	}
	if code := h.run("domain", "reset", "galerie", "caddy", "--yes"); code != 0 || *resets != 1 {
		t.Fatalf("--yes: exit %d, resets %d: %s", code, *resets, h.stderr)
	}
}

func TestDomainSetDeleteOld(t *testing.T) {
	h := newHarness(t)
	sets, _ := serveDomain(t, h)
	if code := h.run("domain", "set", "galerie", "caddy", "live.example.net", "--delete-old"); code != 0 || len(*sets) != 0 {
		t.Fatalf("plan only: exit %d, sets %v", code, *sets)
	}
	if out := h.stdout.String(); !strings.Contains(out, "galerie.example.net is deleted once the change is applied") {
		t.Errorf("plan:\n%s", out)
	}
	h.stdout.Reset()
	if code := h.run("domain", "set", "galerie", "caddy", "live.example.net", "--delete-old", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(*sets) != 2 || (*sets)[1] != "delete_old" {
		t.Errorf("sets = %v", *sets)
	}
	if out := h.stdout.String(); !strings.Contains(out, "deleted the DNS record of galerie.example.net") {
		t.Errorf("out:\n%s", out)
	}
}
