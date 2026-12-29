package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// heldQueryServer answers an agent's db query as a server that holds it:
// 403 approval_required, then pending until approved is set (or denied, when
// deny), then the run for the request sent again with its ticket.
func heldQueryServer(t *testing.T, h *harness, clk *clock.Fake, deny bool) (approved, sent *atomic.Bool) {
	t.Helper()
	approved, sent = new(atomic.Bool), new(atomic.Bool)
	b, err := json.Marshal(agentFileJSON{AccessToken: ownerToken, RefreshToken: "refresh", ExpiresAt: clk.Now().Add(8 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.tokenFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h.mux.HandleFunc("POST /v1/apps/shop/db/query", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Approval") == "" {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "approval_required", "code": api.CodeApprovalRequired,
				"approval_id": "ap-1", "approval_url": "/approvals/ap-1"})
			return
		}
		if r.Header.Get("Approval") != "ap-1" || !approved.Load() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, api.ErrorBody{Error: "forbidden"})
			return
		}
		sent.Store(true)
		writeJSON(w, api.RunInfo{ID: "rn-0000000000000001", App: "shop", Service: "api"})
	})
	h.mux.HandleFunc("GET /v1/approvals/ap-1", func(w http.ResponseWriter, r *http.Request) {
		state := "pending"
		switch {
		case approved.Load() && deny:
			state = "denied"
		case approved.Load():
			state = "approved"
		}
		writeJSON(w, api.ApprovalStateView{ID: "ap-1", State: state})
	})
	return approved, sent
}

// An agent's held db query waits for the person as long as the hold lasts:
// approved a minute later, well past the 40 s that bound one call, it is sent
// again with its ticket and runs.
func TestHeldQueryApprovedAfterAMinuteRuns(t *testing.T) {
	h := newHarness(t)
	clk := clock.NewFake(time.Now())
	h.cli.clk = clk
	approved, sent := heldQueryServer(t, h, clk, false)
	done := make(chan int, 1)
	go func() { done <- h.run("db", "query", "shop", "--detach", "--", "select 1") }()
	between := func() {
		t.Helper()
		testwait.For(t, "the wait between two looks at the approval", func() bool {
			select {
			case code := <-done:
				t.Fatalf("the command ended (exit %d) while the approval was pending: %s", code, h.stderr)
			default:
			}
			return clk.Waiting() == 1
		})
	}
	between()
	clk.Advance(time.Minute)
	between()
	approved.Store(true)
	clk.Advance(time.Minute)
	if code := <-done; code != 0 || !sent.Load() {
		t.Fatalf("exit %d, sent again %v: %s", code, sent.Load(), h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "run rn-0000000000000001 started") || strings.Contains(h.stderr.String(), "queued") {
		t.Errorf("stdout %q, stderr %q", h.stdout, h.stderr)
	}
}

// A wait that ends before the approval (here the person refused) sent
// nothing to run, and says so: never that the run may have been queued.
func TestEndedWaitSaysNothingRan(t *testing.T) {
	h := newHarness(t)
	clk := clock.NewFake(time.Now())
	h.cli.clk = clk
	decided, sent := heldQueryServer(t, h, clk, true)
	done := make(chan int, 1)
	go func() { done <- h.run("db", "query", "shop", "--detach", "--", "select 1") }()
	testwait.For(t, "the wait for the approval", func() bool {
		select {
		case code := <-done:
			t.Fatalf("the command ended (exit %d) before the person decided: %s", code, h.stderr)
		default:
		}
		return clk.Waiting() == 1
	})
	decided.Store(true)
	clk.Advance(time.Minute)
	if code := <-done; code == 0 || sent.Load() {
		t.Fatalf("a refused query: exit %d, sent %v", code, sent.Load())
	}
	if s := h.stderr.String(); strings.Contains(s, "queued") || !strings.Contains(s, "nothing ran") || !strings.Contains(s, "the person refused") {
		t.Errorf("stderr %q", s)
	}
}
