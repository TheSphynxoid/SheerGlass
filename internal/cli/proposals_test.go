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

// proposals approve --only converts the numbers the person reads (from 1)
// to the API's indexes (from 0); reject sends none.
func TestProposalsApproveOnly(t *testing.T) {
	h := newHarness(t)
	var got []api.DecideRequest
	h.mux.HandleFunc("POST /v1/proposals/p1/decide", func(w http.ResponseWriter, r *http.Request) {
		var req api.DecideRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		writeJSON(w, api.ProposalView{ID: "p1", State: "approved", Actions: []api.ProposalActionView{}})
	})
	if code := h.run("proposals", "approve", "p1", "--only", "1,3", "--code", "123456"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if code := h.run("proposals", "reject", "p1"); code != 0 {
		t.Fatalf("reject: exit %d: %s", code, h.stderr)
	}
	if len(got) != 2 || !slices.Equal(got[0].Approve, []int{0, 2}) || got[0].Code != "123456" ||
		got[1].Approve == nil || len(got[1].Approve) != 0 || got[1].Code != "" {
		t.Fatalf("requests = %+v", got)
	}
	if code := h.run("proposals", "approve", "p1", "--only", "0"); code == 0 {
		t.Error("--only 0 succeeded")
	}
}

// proposals approve with no --only approves every waiting action.
func TestProposalsApproveAll(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/proposals/p1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.ProposalView{ID: "p1", State: "open", Actions: []api.ProposalActionView{
			{Idx: 0, State: "waiting"}, {Idx: 1, State: "waiting"}}})
	})
	var got api.DecideRequest
	h.mux.HandleFunc("POST /v1/proposals/p1/decide", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		writeJSON(w, api.ProposalView{ID: "p1", State: "approved"})
	})
	if code := h.run("proposals", "approve", "p1"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !slices.Equal(got.Approve, []int{0, 1}) {
		t.Errorf("approve = %v", got.Approve)
	}
}

// proposals lists, filtered; show prints the actions numbered from 1.
func TestProposalsListAndShow(t *testing.T) {
	h := newHarness(t)
	var query string
	h.mux.HandleFunc("GET /v1/proposals", func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		writeJSON(w, []api.ProposalView{{ID: "p1", App: "galerie", Label: "laptop", State: "open", ExpiresAt: time.Now().Add(time.Hour),
			Actions: []api.ProposalActionView{{Idx: 0}}}})
	})
	h.mux.HandleFunc("GET /v1/proposals/p1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.ProposalView{ID: "p1", App: "galerie", Label: "laptop", State: "open", DiagnosisOmitted: "needs logs.read",
			Actions: []api.ProposalActionView{{Idx: 0, Tag: "safe", Reason: "run job nightly", State: "waiting", Why: "it failed"}}})
	})
	if code := h.run("proposals", "--app", "galerie", "--open"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if query != "app=galerie&open=true" || !strings.Contains(h.stdout.String(), "laptop") {
		t.Errorf("query %q, out %s", query, h.stdout)
	}
	h.stdout.Reset()
	if code := h.run("proposals", "show", "p1"); code != 0 {
		t.Fatalf("show: exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"1. [safe] run job nightly", "omitted (needs logs.read)", "why: it failed"} {
		if !strings.Contains(out, w) {
			t.Errorf("show lacks %q:\n%s", w, out)
		}
	}
}
