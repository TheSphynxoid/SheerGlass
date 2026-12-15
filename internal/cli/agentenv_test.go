package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// TestAgentEnvWarnsOnce: an agent's environment using a person's token gets
// the warning once per command, and its requests carry the hint; an agent's
// own token file gets neither.
func TestAgentEnvWarnsOnce(t *testing.T) {
	for _, v := range agentEnvVars {
		if !agentEnvSuspected(func(k string) string {
			if k == v {
				return "1"
			}
			return ""
		}) {
			t.Errorf("%s=1 is not an agent's environment", v)
		}
	}
	if agentEnvSuspected(func(string) string { return "" }) {
		t.Error("an empty environment is an agent's")
	}
	h := newHarness(t)
	h.cli.Getenv = func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	}
	var mu sync.Mutex
	var hints []string
	h.mux.HandleFunc("GET /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hints = append(hints, r.Header.Get(api.AgentEnvHeader))
		mu.Unlock()
		writeJSON(w, []api.GrantView{})
	})
	for range 2 {
		h.stderr.Reset()
		if code := h.run("grants"); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		if n := strings.Count(h.stderr.String(), agentEnvWarning); n != 1 {
			t.Errorf("the warning was printed %d times in one command:\n%s", n, h.stderr)
		}
	}
	for _, got := range hints {
		if got != api.AgentEnvSuspected {
			t.Errorf("request hint %q, want %q", got, api.AgentEnvSuspected)
		}
	}

	// An agent's token file: no warning, no hint.
	b, err := json.Marshal(agentFileJSON{AccessToken: ownerToken, RefreshToken: "sgr_x", ExpiresAt: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.tokenFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	hints = nil
	h.stderr.Reset()
	if code := h.run("grants"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if strings.Contains(h.stderr.String(), "warning: an agent environment") {
		t.Errorf("an agent's own token got the warning:\n%s", h.stderr)
	}
	if len(hints) != 1 || hints[0] != "" {
		t.Errorf("an agent's own token sent the hint: %q", hints)
	}
	// A pasted agent token is an agent's too.
	if (tokenFile{Access: "sga_abc"}).personToken() {
		t.Error("a pasted agent token counts as a person's")
	}
}
