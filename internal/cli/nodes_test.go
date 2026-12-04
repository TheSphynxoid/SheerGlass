package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func TestJoinTokenCommand(t *testing.T) {
	h := newHarness(t)
	var got []api.JoinTokenRequest
	h.mux.HandleFunc("POST /v1/join-tokens", func(w http.ResponseWriter, r *http.Request) {
		var in api.JoinTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, in)
		writeJSON(w, api.JoinTokenResponse{Token: "join-tok-abc"})
	})
	if code := h.run("join-token"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "expires 24 hours after it is minted") {
		t.Errorf("output does not say when the token expires: %q", out)
	}
	if !strings.Contains(out, "join-tok-abc") || strings.Count(out, "join-tok-abc") != 1 {
		t.Errorf("output %q", out)
	}
	h.stdout.Reset()
	if code := h.run("join-token", "--replace", "box"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(got) != 2 || got[0].Replace != "" || got[1].Replace != "box" {
		t.Errorf("requests %+v", got)
	}
	if !strings.Contains(h.stdout.String(), "box") {
		t.Errorf("replace output %q", h.stdout)
	}
}
