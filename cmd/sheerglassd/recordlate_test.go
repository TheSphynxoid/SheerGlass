package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The late record carries when it happened; a server that doesn't know
// those keys (before v0.20.0) gets the note in the error text instead.
func TestRecordLateSaysWhenToEveryServer(t *testing.T) {
	at := time.Date(2026, 12, 19, 0, 21, 0, 0, time.UTC)
	ev := upgrade.Event{Event: upgrade.EventFailed, Node: "box1", Server: upgrade.PartRolledBack, Agent: upgrade.PartUnchanged,
		Error: "server upgrade failed", At: at}
	for _, old := range []bool{false, true} {
		var got []map[string]any
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			if _, late := m["recorded_late"]; late && old {
				http.Error(w, `{"error":"json: unknown field \"recorded_late\""}`, http.StatusBadRequest)
				return
			}
			got = append(got, m)
			w.WriteHeader(http.StatusNoContent)
		}))
		chk := apiCheck{c: api.NewClient(hs.URL, "tok")}
		if err := chk.RecordLate(context.Background(), ev); err != nil {
			t.Fatalf("old %v: %v", old, err)
		}
		hs.Close()
		if len(got) != 1 {
			t.Fatalf("old %v: %d records taken", old, len(got))
		}
		if old {
			if e, _ := got[0]["error"].(string); !strings.Contains(e, "recorded late") || !strings.Contains(e, "2026-12-19T00:21:00Z") ||
				!strings.Contains(e, "server upgrade failed") {
				t.Errorf("an older server's record: %v", got[0])
			}
		} else if got[0]["recorded_late"] != true || got[0]["happened_at"] != "2026-12-19T00:21:00Z" {
			t.Errorf("record %v, want recorded_late and happened_at", got[0])
		}
	}
}

// A record the server refuses in both of its forms is refused for good
// (upgrade.ErrRecordRefused): the upgrader passes over it. One that no
// server answered is not.
func TestRecordLateRefusedForGood(t *testing.T) {
	ev := upgrade.Event{Event: upgrade.EventFailed, Node: "box1", Error: "x", At: time.Now()}
	for status, refused := range map[int]bool{http.StatusBadRequest: true, http.StatusServiceUnavailable: false} {
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"no"}`, status)
		}))
		err := apiCheck{c: api.NewClient(hs.URL, "tok")}.RecordLate(context.Background(), ev)
		hs.Close()
		if err == nil || errors.Is(err, upgrade.ErrRecordRefused) != refused {
			t.Errorf("status %d: err = %v, want refused for good %v", status, err, refused)
		}
	}
}

// A manual rollback whose server files are back is recorded (skip list,
// status), also when its server hasn't started yet; a failed one isn't.
func TestRollbackRecordedWhenTheFilesAreBack(t *testing.T) {
	notStarted := errors.New("server: the previous release is back, but it hasn't started or answered its health check yet")
	for _, c := range []struct {
		rp   upgrade.RollbackPlan
		o    upgrade.Outcome
		err  error
		want bool
	}{
		{upgrade.RollbackPlan{Server: true}, upgrade.Outcome{Server: upgrade.PartRolledBack}, nil, true},
		{upgrade.RollbackPlan{Server: true}, upgrade.Outcome{Server: upgrade.PartRolledBack}, notStarted, true},
		{upgrade.RollbackPlan{Server: true}, upgrade.Outcome{Server: upgrade.PartRollbackFailed}, errors.New("stop failed"), false},
		{upgrade.RollbackPlan{Agent: true}, upgrade.Outcome{Agent: upgrade.PartRollbackFailed}, errors.New("x"), false},
	} {
		if got := rollbackRecorded(&c.rp, c.o, c.err); got != c.want {
			t.Errorf("%+v %+v %v: recorded %v, want %v", c.rp, c.o, c.err, got, c.want)
		}
	}
}

// The update status says what a rollback left undone: an agent whose
// rollback failed, a server not started yet.
func TestRollbackStatusSaysWhatFailed(t *testing.T) {
	notStarted := errors.New("server: the previous release is back, but it hasn't started or answered its health check yet")
	for _, c := range []struct {
		rp         upgrade.RollbackPlan
		o          upgrade.Outcome
		err        error
		notStarted bool
		want       string
	}{
		{upgrade.RollbackPlan{Server: true, Agent: true}, upgrade.Outcome{Server: upgrade.PartRolledBack, Agent: upgrade.PartRolledBack}, nil, false,
			"rolled back by sheerglassd rollback"},
		{upgrade.RollbackPlan{Server: true}, upgrade.Outcome{Server: upgrade.PartRolledBack}, notStarted, true,
			"rolled back by sheerglassd rollback; the server hasn't started yet"},
		{upgrade.RollbackPlan{Server: true, Agent: true}, upgrade.Outcome{Server: upgrade.PartRolledBack, Agent: upgrade.PartRollbackFailed}, errors.New("agent: x"), false,
			"the server was rolled back by sheerglassd rollback, but the agent's rollback failed: see that command's output"},
		{upgrade.RollbackPlan{Server: true, Agent: true}, upgrade.Outcome{Server: upgrade.PartRolledBack, Agent: upgrade.PartRollbackFailed},
			errors.Join(notStarted, errors.New("agent: x")), true,
			"the server was rolled back by sheerglassd rollback but hasn't started yet, and the agent's rollback failed: see that command's output"},
	} {
		if got := rollbackMessage(&c.rp, c.o, c.err, c.notStarted); got != c.want {
			t.Errorf("%+v %+v %v: %q, want %q", c.rp, c.o, c.err, got, c.want)
		}
	}
}
