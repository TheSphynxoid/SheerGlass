package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func TestExitFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"plain", errors.New("boom"), exitOther},
		{"usage", usageErr{"usage: x"}, exitUsage},
		{"flag", errFlag{errors.New("flag provided but not defined: -x")}, exitUsage},
		{"wrapped usage", fmt.Errorf("deploy: %w", usageErr{"usage"}), exitUsage},
		{"not found", &api.Error{Status: 404, Code: api.CodeNotFound}, exitNotFound},
		{"unauthenticated", &api.Error{Status: 401, Code: api.CodeUnauthenticated}, exitDenied},
		{"forbidden", &api.Error{Status: 403, Code: api.CodeForbidden}, exitDenied},
		{"approval refused", &api.Error{Status: 403, Code: api.CodeApprovalRefused}, exitDenied},
		{"held", &api.Error{Status: 403, Code: api.CodeApprovalRequired}, exitHeld},
		{"conflict", &api.Error{Status: 409, Code: api.CodeConflict}, exitConflict},
		{"retry", &api.Error{Status: 409, Code: api.CodeRetry}, exitConflict},
		{"plan changed", &api.Error{Status: 409, Code: api.CodePlanChanged}, exitConflict},
		{"agent too old", &api.Error{Status: 409, Code: api.CodeAgentTooOld}, exitConflict},
		{"invalid", &api.Error{Status: 400, Code: api.CodeInvalid}, exitOther},
		{"internal", &api.Error{Status: 500, Code: api.CodeInternal}, exitOther},
		{"unknown route", &api.Error{Status: 404, Code: api.CodeUnknownRoute}, exitOther},
		// A server older than codes: the status decides.
		{"old 404", &api.Error{Status: 404}, exitNotFound},
		{"old 401", &api.Error{Status: 401}, exitDenied},
		{"old 403", &api.Error{Status: 403}, exitDenied},
		{"old 409", &api.Error{Status: 409}, exitConflict},
		{"old 400", &api.Error{Status: 400}, exitOther},
	} {
		if got := exitFor(tc.err); got != tc.want {
			t.Errorf("%s: exitFor = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestWantsJSON(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"apps", "--json"}, true},
		{[]string{"apps", "-json"}, true},
		{[]string{"apps"}, false},
		{[]string{"run", "shop", "api", "--", "jq", "--json"}, false},
		{[]string{"run", "shop", "api", "--json", "--", "x"}, true},
	} {
		if got := wantsJSON(tc.args); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestExitCodesFromServer(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/nosuch/secrets", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, api.ErrorBody{Error: `app "nosuch" not found`, Code: api.CodeNotFound})
	})
	h.mux.HandleFunc("GET /v1/apps/locked/secrets", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, api.ErrorBody{Error: "forbidden", Code: api.CodeForbidden})
	})
	if code := h.run("secret", "list", "nosuch"); code != exitNotFound {
		t.Errorf("not found: exit %d, want %d", code, exitNotFound)
	}
	if code := h.run("secret", "list", "locked"); code != exitDenied {
		t.Errorf("forbidden: exit %d, want %d", code, exitDenied)
	}
	if code := h.run("secret", "list"); code != exitUsage {
		t.Errorf("usage: exit %d, want %d", code, exitUsage)
	}
	if code := h.run("secret", "list", "--bogus", "x"); code != exitUsage {
		t.Errorf("bad flag: exit %d, want %d", code, exitUsage)
	}
	if code := h.run(); code != exitUsage {
		t.Errorf("no command: exit %d, want %d", code, exitUsage)
	}
}

func TestJSONErrorOnStderr(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/nosuch/secrets", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, api.ErrorBody{Error: `app "nosuch" not found`, Code: api.CodeNotFound})
	})
	h.mux.HandleFunc("GET /v1/apps/broken/secrets", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, api.ErrorBody{Error: "internal error", Code: api.CodeInternal, ErrorID: "abc123"})
	})
	for _, tc := range []struct {
		args []string
		want errorJSON
	}{
		{[]string{"secret", "list", "nosuch", "--json"}, errorJSON{Code: api.CodeNotFound, Status: 404, Exit: exitNotFound}},
		{[]string{"secret", "list", "broken", "--json"}, errorJSON{Code: api.CodeInternal, Status: 500, ErrorID: "abc123", Exit: exitOther}},
		{[]string{"secret", "list", "--json"}, errorJSON{Code: "usage", Exit: exitUsage}},
	} {
		h.stdout.Reset()
		h.stderr.Reset()
		code := h.run(tc.args...)
		if code != tc.want.Exit {
			t.Errorf("%q: exit %d, want %d", tc.args, code, tc.want.Exit)
		}
		if h.stdout.Len() != 0 {
			t.Errorf("%q: stdout = %q, want nothing", tc.args, h.stdout)
		}
		var got errorJSON
		if err := json.Unmarshal(h.stderr.Bytes(), &got); err != nil {
			t.Fatalf("%q: stderr is not one JSON object: %q (%v)", tc.args, h.stderr, err)
		}
		if got.Error == "" {
			t.Errorf("%q: no message in %q", tc.args, h.stderr)
		}
		got.Error = ""
		if got != tc.want {
			t.Errorf("%q: %+v, want %+v", tc.args, got, tc.want)
		}
	}
	// Without --json the error stays a line of text.
	h.stderr.Reset()
	h.run("secret", "list", "nosuch")
	if got := h.stderr.String(); !strings.HasPrefix(got, "sheerglass: ") {
		t.Errorf("text error = %q", got)
	}
}

func TestReadCommandsPrintJSON(t *testing.T) {
	h := newHarness(t)
	serveApps(h)
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditResponse{Entries: []api.AuditEntry{{Seq: 1, At: at, Actor: "owner", Action: "deploy.start", Target: "shop"}}})
	})
	h.mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditVerifyResponse{Verified: false, FirstBad: 1})
	})
	h.mux.HandleFunc("GET /v1/apps/galerie/metrics", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.MetricsSummary{Services: []api.ServiceMetrics{{Service: "api", Restarts1h: 2}}})
	})

	var secrets []api.SecretInfo
	if code := h.run("secret", "list", "galerie", "--json"); code != 0 {
		t.Fatalf("secret list: exit %d: %s", code, h.stderr)
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &secrets); err != nil || len(secrets) == 0 || secrets[0].Name != "SESSION_SECRET" {
		t.Errorf("secret list --json = %q (%v)", h.stdout, err)
	}

	h.stdout.Reset()
	var audit api.AuditResponse
	if code := h.run("audit", "--json"); code != 0 {
		t.Fatalf("audit: exit %d: %s", code, h.stderr)
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &audit); err != nil || len(audit.Entries) != 1 || audit.Verified != nil {
		t.Errorf("audit --json = %q (%v)", h.stdout, err)
	}

	// A broken chain prints the JSON with verified false, and still fails.
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.run("audit", "--verify", "--json"); code != exitOther {
		t.Fatalf("audit --verify: exit %d", code)
	}
	audit = api.AuditResponse{}
	if err := json.Unmarshal(h.stdout.Bytes(), &audit); err != nil || audit.Verified == nil || *audit.Verified || audit.FirstBad != 1 {
		t.Errorf("audit --verify --json = %q (%v)", h.stdout, err)
	}
	if strings.Contains(h.stdout.String(), "SEQ") {
		t.Errorf("table printed with --json: %q", h.stdout)
	}

	h.stdout.Reset()
	var m api.MetricsSummary
	if code := h.run("metrics", "galerie", "--json"); code != 0 {
		t.Fatalf("metrics: exit %d: %s", code, h.stderr)
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &m); err != nil || len(m.Services) != 1 || m.Services[0].Restarts1h != 2 {
		t.Errorf("metrics --json = %q (%v)", h.stdout, err)
	}
	// A CPU figure that is not known is not shown as 0.
	h.stdout.Reset()
	if code := h.run("metrics", "galerie"); code != 0 || strings.Contains(h.stdout.String(), "%") || !strings.Contains(h.stdout.String(), " - ") {
		t.Errorf("metrics: exit %d: %s", code, h.stdout)
	}
}

func TestRunsPrintJSON(t *testing.T) {
	h := newHarness(t)
	h.serveRuns(t, &fakeRun{done: true, info: finished("succeeded", intp(0))})
	var list []api.RunInfo
	if code := h.run("runs", "shop", "--json"); code != 0 {
		t.Fatalf("runs: exit %d: %s", code, h.stderr)
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &list); err != nil {
		t.Errorf("runs --json = %q (%v)", h.stdout, err)
	}
	h.stdout.Reset()
	var one api.RunInfo
	if code := h.run("runs", "show", "rn-1", "--json"); code != 0 {
		t.Fatalf("runs show: exit %d: %s", code, h.stderr)
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &one); err != nil || one.State != "succeeded" {
		t.Errorf("runs show --json = %q (%v)", h.stdout, err)
	}
}
