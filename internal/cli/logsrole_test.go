package cli

import (
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// logs refused for the role says so plainly: a viewer reads no app logs.
func TestLogsRefusedForTheRole(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, api.ErrorBody{Error: "forbidden: this needs the logs.read permission", Code: api.CodeForbidden})
	})
	if code := h.run("logs", "shop"); code == 0 {
		t.Fatal("logs refused exits 0")
	}
	if got := h.stderr.String(); !strings.Contains(got, "your role can't read logs") {
		t.Errorf("stderr %q", got)
	}
}
