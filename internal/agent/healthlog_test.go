package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

type healthLogRuntime struct{ fakeRuntime }

func (*healthLogRuntime) Running(context.Context) ([]runtime.Observed, error) {
	end := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	return []runtime.Observed{{
		Name: "sg-a-web", State: runtime.StateRunning, Health: "unhealthy",
		HealthLog: []runtime.HealthProbe{{End: end, ExitCode: 1, Output: "connection refused\n"}},
	}}, nil
}

// A report carries each container's last health probes.
func TestReportCarriesHealthLog(t *testing.T) {
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &healthLogRuntime{})
	a.report(context.Background(), nil)
	fs.mu.Lock()
	reps := append([]api.Report(nil), fs.reports...)
	fs.mu.Unlock()
	if len(reps) != 1 || len(reps[0].Containers) != 1 {
		t.Fatalf("no report with the container arrived")
	}
	hl := reps[0].Containers[0].HealthLog
	if len(hl) != 1 || hl[0].ExitCode != 1 || hl[0].Output != "connection refused\n" {
		t.Fatalf("health log = %+v, want the one probe", hl)
	}
}

// A server older than health_log refuses it once; the agent drops the
// field, the report still arrives, and later reports leave it out.
func TestOldServerDropsHealthLog(t *testing.T) {
	var mu sync.Mutex
	var raw []string
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(b), `"health_log"`) {
			refused++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "health_log"`})
			return
		}
		raw = append(raw, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &healthLogRuntime{})
	a.report(context.Background(), nil)
	a.report(context.Background(), nil)
	mu.Lock()
	defer mu.Unlock()
	if len(raw) != 2 || refused != 1 || !a.healthLogRefused {
		t.Fatalf("%d reports arrived, %d refused, healthLogRefused %v; want 2, 1, true", len(raw), refused, a.healthLogRefused)
	}
	for _, b := range raw {
		if !strings.Contains(b, "sg-a-web") || strings.Contains(b, "connection refused") {
			t.Errorf("a report lacks the container or still carries the probe: %s", b)
		}
	}
}
