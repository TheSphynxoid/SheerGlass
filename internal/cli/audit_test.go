package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// answer serves body as JSON.
func answerBody(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// A log that can't be checked is neither intact nor called broken.
func TestAuditVerifyStates(t *testing.T) {
	for state, c := range map[string]struct {
		body, want, not string
		code            int
	}{
		"intact":  {`{"verified":true,"state":"intact","log_id":"a"}`, "audit chain intact", "broken", 0},
		"broken":  {`{"verified":false,"state":"broken","first_bad":4,"reason":"entries are missing"}`, "audit chain broken at seq 4: entries are missing", "intact", exitOther},
		"unknown": {`{"verified":false,"state":"unknown","first_bad":9,"reason":"the signing key is missing or can't be opened"}`, "can't be checked", "chain broken", exitOther},
	} {
		h := newHarness(t)
		h.mux.HandleFunc("GET /v1/audit/verify", answerBody(c.body))
		code := h.run("audit", "verify")
		if out := h.stdout.String() + h.stderr.String(); code != c.code || !strings.Contains(out, c.want) || strings.Contains(out, c.not) {
			t.Errorf("%s: exit %d: %s", state, code, out)
		}
	}
}

// platform audit accept shows what it is about, needs a reason, and sends back
// exactly what was shown.
func TestPlatformAuditAccept(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/platform/audit/verify", answerBody(`{"state":"broken","log_id":"old","problems_id":"p1","checked_at":"2026-12-16T10:00:00Z",
		"problems":[{"org":"acme","from":2,"to":3,"reason":"entries are missing"},{"reason":"the row of signing keys was changed"}],"breaks":[]}`))
	var sent map[string]any
	h.mux.HandleFunc("POST /v1/platform/audit/accept", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		answerBody(`{"state":"intact","log_id":"new","checked_at":"2026-12-16T10:00:01Z","problems":[],"breaks":[],"removed_file":"audit.removed-1.json"}`)(w, r)
	})
	if code := h.run("platform", "audit", "accept"); code == 0 || sent != nil || !strings.Contains(h.stderr.String(), "nothing was changed") {
		t.Errorf("without a reason: exit %d, sent %v: %s", code, sent, h.stderr)
	}
	for _, want := range []string{"organisation acme, entries 2 to 3: entries are missing", "all logs: the row of signing keys was changed"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("it doesn't show %q: %s", want, h.stdout)
		}
	}
	if code := h.run("platform", "audit", "accept", "--reason", "restored a backup"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if sent["log_id"] != "old" || sent["problems_id"] != "p1" || sent["reason"] != "restored a backup" {
		t.Errorf("sent %v", sent)
	}
	if out := h.stdout.String(); !strings.Contains(out, "new: new") || !strings.Contains(out, "audit.removed-1.json") {
		t.Errorf("printed %s", out)
	}
}

// Refused because something came meanwhile: the person sees the new list.
func TestPlatformAuditAcceptShowsWhatCame(t *testing.T) {
	h := newHarness(t)
	asked := 0
	h.mux.HandleFunc("GET /v1/platform/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		asked++
		id, hint := "p1", "It can't tell."
		if asked > 1 {
			id, hint = "p2", "Set the clock."
		}
		answerBody(`{"state":"broken","log_id":"old","problems_id":"`+id+`","hint":"`+hint+`","checked_at":"2026-12-16T10:00:00Z","problems":[{"reason":"`+id+` is wrong"}],"breaks":[]}`)(w, r)
	})
	var sent map[string]any
	h.mux.HandleFunc("POST /v1/platform/audit/accept", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"look at them again"}`))
	})
	code := h.run("platform", "audit", "accept", "--reason", "a backup", "--without-text")
	if code == 0 || sent["without_text"] != true || sent["problems_id"] != "p1" {
		t.Errorf("exit %d, sent %v", code, sent)
	}
	out := h.stdout.String()
	if first, then, ok := strings.Cut(out, "changed while you looked"); !ok || !strings.Contains(first, "It can't tell.") || !strings.Contains(then, "p2 is wrong") || !strings.Contains(then, "Set the clock.") {
		t.Errorf("printed %s", out)
	}
}

// A log intact since an accepted break is never said intact alone: status
// prints each break as audit verify does.
func TestStatusNamesAcceptedBreaks(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", answerBody(`{}`))
	h.mux.HandleFunc("GET /v1/audit/verify", answerBody(`{"verified":true,"state":"intact","log_id":"a","breaks":[{"at":"2026-12-16T09:30:00Z","first_bad":3}]}`))
	if code := h.run("status"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "accepted a break of this log on") || !strings.Contains(h.stdout.String(), "from entry 3 on") {
		t.Errorf("status doesn't name the break: %s", h.stdout)
	}
	h.reset()
	if code := h.run("audit", "verify"); code != 0 || !strings.Contains(h.stdout.String(), "from entry 3 on") {
		t.Errorf("audit verify: exit %d: %s", code, h.stdout)
	}
	// audit --verify --json carries them beside its verdict.
	h.mux.HandleFunc("GET /v1/audit", answerBody(`{"entries":[]}`))
	h.reset()
	if code := h.run("audit", "--verify", "--json"); code != 0 {
		t.Fatalf("audit --verify --json: exit %d: %s", code, h.stderr)
	}
	var got api.AuditResponse
	if err := json.Unmarshal(h.stdout.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, h.stdout)
	}
	if got.Verified == nil || !*got.Verified || got.State != "intact" || len(got.Breaks) != 1 || got.Breaks[0].FirstBad != 3 {
		t.Errorf("audit --verify --json = %s, want the break beside the verdict", h.stdout)
	}
}
