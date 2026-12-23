package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// `secret export` prints the .env file and nothing else on stdout.
func TestSecretExport(t *testing.T) {
	h := newHarness(t)
	const env = "API_KEY=\"a b\"\nTOKEN=x\n"
	h.mux.HandleFunc("POST /v1/apps/shop/secrets/export", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.ExportResponse{App: "shop", Names: []string{"API_KEY", "TOKEN"}, Env: env})
	})
	if code := h.run("secret", "export", "shop"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if h.stdout.String() != env {
		t.Errorf("stdout = %q", h.stdout)
	}
}

// `db query` sends the SQL as one text, the resource when named, and
// --write; it starts a run as `run` does.
func TestDBQuery(t *testing.T) {
	h := newHarness(t)
	var got []api.DBQueryRequest
	h.mux.HandleFunc("POST /v1/apps/shop/db/query", func(w http.ResponseWriter, r *http.Request) {
		var req api.DBQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		got = append(got, req)
		writeJSON(w, api.RunInfo{ID: "rn-0000000000000001", App: "shop", Service: "api"})
	})
	if code := h.run("db", "query", "shop", "--detach", "--", "select * from t where x = '--write'"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if code := h.run("db", "query", "shop", "main", "--write", "--detach", "--", "delete", "from", "t"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if len(got) != 2 || got[0] != (api.DBQueryRequest{SQL: "select * from t where x = '--write'"}) ||
		got[1] != (api.DBQueryRequest{Resource: "main", SQL: "delete from t", Write: true}) {
		t.Errorf("requests %+v", got)
	}
	if !strings.Contains(h.stdout.String(), "run rn-0000000000000001 started") {
		t.Errorf("stdout = %q", h.stdout)
	}
	if code := h.run("db", "query", "shop", "select 1"); code == 0 {
		t.Error("a query without -- was accepted")
	}
}
