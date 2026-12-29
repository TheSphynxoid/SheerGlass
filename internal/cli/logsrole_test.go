package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// logs refused for the role says so plainly: a viewer reads no app logs.
func TestLogsRefusedForTheRole(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, api.ErrorBody{Error: "forbidden: this needs the logs.read permission", Code: api.CodeForbidden})
	})
	// The exit code is the one docs/agents.md gives a refusal (4).
	if code := h.run("logs", "shop"); code != 4 {
		t.Fatalf("logs refused exits %d, want 4", code)
	}
	if got := h.stderr.String(); !strings.Contains(got, "your role can't read logs") {
		t.Errorf("stderr %q", got)
	}
}

// An agent refused the logs hears that its access lacks them, not the
// person's role: a deployer's agent signed in for db.read reads no logs.
func TestLogsRefusedForTheAgentsScope(t *testing.T) {
	h := newHarness(t)
	b, err := json.Marshal(agentFileJSON{AccessToken: ownerToken, RefreshToken: "refresh", ExpiresAt: time.Now().Add(8 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.tokenFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h.mux.HandleFunc("GET /v1/apps/shop/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, api.ErrorBody{Error: "forbidden: this needs the logs.read permission", Code: api.CodeForbidden})
	})
	if code := h.run("logs", "shop"); code != 4 {
		t.Fatalf("logs refused exits %d, want 4", code)
	}
	got := h.stderr.String()
	if strings.Contains(got, "your role") || strings.Contains(got, "viewer") || !strings.Contains(got, "this agent's access") || !strings.Contains(got, "--scope read") {
		t.Errorf("stderr %q", got)
	}
}
