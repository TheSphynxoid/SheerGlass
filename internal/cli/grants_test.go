package cli

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// grants shows each access's label, mode and auto entries.
func TestGrantsTableShowsMode(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.GrantView{
			{ID: "g1", Client: "Claude Code", Account: "dana", Scopes: []string{"read", "deploy"}, Label: "laptop", Mode: "auto",
				AutoActions: []string{"restart", "rollback"}, Expires: time.Now().Add(time.Hour)},
			{ID: "g2", Client: "Claude Code", Account: "dana", Scopes: []string{"read"}, Label: "ci box", Mode: "careful",
				AutoActions: []string{}, SetByUpgrade: true, Expires: time.Now().Add(time.Hour)},
		})
	})
	if code := h.run("grants"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	hdr := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	for _, col := range []string{"LABEL", "MODE", "AUTO"} {
		if !slices.Contains(hdr, col) {
			t.Errorf("header %v lacks %s", hdr, col)
		}
	}
	for _, w := range []string{"laptop", "auto", "restart,rollback", "ci box", "careful"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	h.stdout.Reset()
	if code := h.run("grants", "--json"); code != 0 {
		t.Fatalf("grants --json: exit %d: %s", code, h.stderr)
	}
	var raw []map[string]any
	if err := json.Unmarshal(h.stdout.Bytes(), &raw); err != nil || len(raw) != 2 {
		t.Fatalf("grants --json = %s, %v", h.stdout, err)
	}
	for _, k := range []string{"label", "mode", "auto_actions"} {
		if _, ok := raw[0][k]; !ok {
			t.Errorf("JSON lacks %q: %v", k, raw[0])
		}
	}
}

// grants set sends the lowering asked for, and nothing without one.
func TestGrantsSetLowers(t *testing.T) {
	h := newHarness(t)
	var got []api.GrantModeRequest
	h.mux.HandleFunc("POST /v1/grants/g1/mode", func(w http.ResponseWriter, r *http.Request) {
		var req api.GrantModeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		writeJSON(w, api.GrantView{ID: "g1", Label: "laptop", Mode: "careful", AutoActions: []string{}})
	})
	if code := h.run("grants", "set", "g1", "--mode", "careful"); code != 0 {
		t.Fatalf("grants set --mode: exit %d: %s", code, h.stderr)
	}
	if code := h.run("grants", "set", "g1", "--drop-auto", "restart", "--drop-auto", "rollback"); code != 0 {
		t.Fatalf("grants set --drop-auto: exit %d: %s", code, h.stderr)
	}
	if len(got) != 2 || got[0].Mode != "careful" || len(got[0].DropAuto) != 0 ||
		got[1].Mode != "" || strings.Join(got[1].DropAuto, ",") != "restart,rollback" {
		t.Errorf("requests = %+v", got)
	}
	if !strings.Contains(h.stdout.String(), "careful") {
		t.Errorf("stdout = %q", h.stdout)
	}
	if code := h.run("grants", "set", "g1"); code == 0 {
		t.Error("grants set with nothing to lower succeeded")
	}
	if len(got) != 2 {
		t.Errorf("grants set with nothing to lower sent a request")
	}
}

// agent status prints the calling agent's access, and --json its fields.
func TestAgentStatusJSON(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/agent", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AgentSelfView{GrantID: "g1", Label: "laptop", Client: "Claude Code", Org: "default",
			Scopes: []string{"read", "deploy"}, Mode: "auto", AutoActions: []string{"restart"}, ExpiresAt: time.Now().Add(time.Hour)})
	})
	if code := h.run("agent", "status"); code != 0 {
		t.Fatalf("agent status: exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	hdr := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if want := []string{"LABEL", "CLIENT", "ORG", "MODE", "AUTO", "SCOPES", "APPS", "EXPIRES"}; !slices.Equal(hdr, want) {
		t.Errorf("header = %v, want %v", hdr, want)
	}
	for _, w := range []string{"laptop", "Claude Code", "default", "auto", "restart", "read,deploy"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	h.stdout.Reset()
	if code := h.run("agent", "status", "--json"); code != 0 {
		t.Fatalf("agent status --json: exit %d: %s", code, h.stderr)
	}
	var v api.AgentSelfView
	if err := json.Unmarshal(h.stdout.Bytes(), &v); err != nil || v.Label != "laptop" || v.Mode != "auto" || v.GrantID != "g1" {
		t.Errorf("agent status --json = %s, %v", h.stdout, err)
	}
}

// tokens create --agent sends a consent for a pasted agent token and
// prints the token once.
func TestTokensCreateAgent(t *testing.T) {
	h := newHarness(t)
	var got []api.AgentTokenRequest
	h.mux.HandleFunc("POST /v1/agent-tokens", func(w http.ResponseWriter, r *http.Request) {
		var in api.AgentTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, in)
		writeJSON(w, api.AgentTokenCreated{Token: "sga_pasted-xyz", GrantID: "g9", ExpiresAt: time.Now().Add(7 * 24 * time.Hour)})
	})
	if code := h.run("tokens", "create", "--agent", "--name", "ci runner", "--scope", "read", "--scope", "deploy", "--app", "shop", "--expires", "7d"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if n := strings.Count(h.stdout.String(), "sga_pasted-xyz"); n != 1 {
		t.Errorf("token printed %d times: %q", n, h.stdout)
	}
	if strings.Contains(h.stderr.String(), "sga_pasted-xyz") {
		t.Error("token on stderr")
	}
	if len(got) != 1 || got[0].Label != "ci runner" || got[0].Lifetime != "168h" || strings.Join(got[0].Apps, ",") != "shop" ||
		!slices.Equal(got[0].Scopes, []api.Scope{"read", "deploy"}) {
		t.Errorf("request = %+v", got)
	}
	if code := h.run("tokens", "create", "--agent", "--name", "x", "--scope", "read"); code != 0 {
		t.Fatalf("default lifetime: exit %d: %s", code, h.stderr)
	}
	if len(got) != 2 || got[1].Lifetime != "8h" {
		t.Errorf("default lifetime = %+v", got)
	}
	for _, bad := range [][]string{
		{"tokens", "create", "--agent", "--name", "x", "--scope", "read", "--integration"},
		{"tokens", "create", "--agent", "--name", "x", "--scope", "read", "--expires", "soon"},
		{"tokens", "create", "--agent", "--scope", "read"},
	} {
		if code := h.run(bad...); code == 0 {
			t.Errorf("%v accepted", bad)
		}
	}
	if len(got) != 2 {
		t.Errorf("refused commands sent %d requests", len(got)-2)
	}
}
