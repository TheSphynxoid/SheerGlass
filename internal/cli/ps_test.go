package cli

import (
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func TestPSCommand(t *testing.T) {
	h := newHarness(t)
	var queries []string
	rows := []api.PSRow{{App: "shop", Service: "web", Container: "sg-shop-web", Node: "box", State: "running", Up: "1h30m0s", ReportAge: "5s"},
		{App: "shop", Service: "db", Container: "sg-shop-db", Node: "far", State: "exited"}}
	h.mux.HandleFunc("GET /v1/ps", func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, "ps?"+r.URL.RawQuery)
		writeJSON(w, rows)
	})
	h.mux.HandleFunc("GET /v1/platform/ps", func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, "all?"+r.URL.RawQuery)
		writeJSON(w, []api.PSRow{{Org: "acme", App: "shop", Container: "c", Node: "box", State: "running"}})
	})
	if code := h.run("ps"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "APP") || !strings.Contains(out, "REPORT AGE") || strings.Contains(out, "ORG") ||
		!strings.Contains(out, "sg-shop-web") || !strings.Contains(out, "1h30m0s") {
		t.Errorf("table %q", out)
	}
	h.stdout.Reset()
	if code := h.run("ps", "--app", "shop", "--node", "box", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), `"container": "sg-shop-web"`) && !strings.Contains(h.stdout.String(), `"container":"sg-shop-web"`) {
		t.Errorf("json %q", h.stdout.String())
	}
	h.stdout.Reset()
	if code := h.run("ps", "--all-orgs"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.HasPrefix(out, "ORG") || !strings.Contains(out, "acme") {
		t.Errorf("all-orgs table %q", out)
	}
	want := []string{"ps?", "ps?app=shop&node=box", "all?"}
	if strings.Join(queries, "|") != strings.Join(want, "|") {
		t.Errorf("requests %v, want %v", queries, want)
	}
	if code := h.run("ps", "extra"); code == 0 {
		t.Error("ps with an argument succeeded")
	}
}
