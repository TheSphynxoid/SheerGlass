package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// gatewayRuntime is a fakeRuntime that can read a network's gateway.
type gatewayRuntime struct {
	fakeRuntime
	asked []string
}

func (g *gatewayRuntime) NetworkGateway(_ context.Context, name string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, name)
	return "10.254.254.128", nil
}

// The report carries sg-edge's gateway when the runtime can tell it, and
// asks for sg-edge only; a runtime that cannot leaves the field out.
func TestReportCarriesTheEdgeGateway(t *testing.T) {
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	rt := &gatewayRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return len(fs.reports) > 0
	})
	fs.mu.Lock()
	got := fs.reports[0].EdgeGateway
	fs.mu.Unlock()
	if got != "10.254.254.128" {
		t.Errorf("edge_gateway = %q", got)
	}
	rt.mu.Lock()
	for _, n := range rt.asked {
		if n != "sg-edge" {
			t.Errorf("asked for network %q", n)
		}
	}
	rt.mu.Unlock()

	fs2 := newFakeServer(t, asg(1, "sg-a-web"))
	a2 := newTestAgent(t, fs2.srv.URL, t.TempDir(), &fakeRuntime{})
	runFor(t, a2, func() bool {
		fs2.mu.Lock()
		defer fs2.mu.Unlock()
		return len(fs2.reports) > 0
	})
	fs2.mu.Lock()
	defer fs2.mu.Unlock()
	if fs2.reports[0].EdgeGateway != "" || strings.Contains(fs2.raw[0], "edge_gateway") {
		t.Errorf("a runtime that cannot tell sent %q", fs2.raw[0])
	}
}

// A server older than edge_gateway decodes reports strictly and refuses
// the field: the report must still arrive, without it, and the field is
// not sent again (one refusal, not one per report).
func TestAnOlderServerRefusingEdgeGatewayStillGetsReports(t *testing.T) {
	var mu sync.Mutex
	var got []api.Report
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			select {
			case <-time.After(20 * time.Millisecond):
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// The strict decoding of a server whose Report has no EdgeGateway
		// (0.11.0): the same error its readJSON answers.
		b, _ := io.ReadAll(r.Body)
		var fields map[string]json.RawMessage
		json.Unmarshal(b, &fields)
		var rep api.Report
		err := json.Unmarshal(b, &rep)
		if _, ok := fields["edge_gateway"]; ok {
			err = errors.New(`json: unknown field "edge_gateway"`)
		}
		if err != nil {
			mu.Lock()
			refused++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: "bad request body: " + err.Error()})
			return
		}
		mu.Lock()
		got = append(got, rep)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &gatewayRuntime{})
	runFor(t, a, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) >= 1
	})
	mu.Lock()
	defer mu.Unlock()
	if refused != 1 {
		t.Errorf("%d reports refused, want 1 (the same report sent again without the field)", refused)
	}
	if !a.edgeRefused || a.edgeGateway(context.Background()) != "" {
		t.Error("the field would be sent to this server again")
	}
}

// failingGateway is a runtime whose sg-edge inspect fails with err.
type failingGateway struct {
	fakeRuntime
	err error
}

func (g *failingGateway) NetworkGateway(context.Context, string) (string, error) { return "", g.err }

// An inspect error is logged once per change, not at every report.
func TestEdgeGatewayErrorIsLoggedOncePerChange(t *testing.T) {
	rt := &failingGateway{err: errors.New("docker is down")}
	var lines []string
	a := &Agent{Runtime: rt, Logf: func(f string, args ...any) { lines = append(lines, f) }}
	for i := 0; i < 3; i++ {
		if gw := a.edgeGateway(context.Background()); gw != "" {
			t.Fatalf("gateway %q on an error", gw)
		}
	}
	if len(lines) != 1 {
		t.Errorf("%d log lines for one error, want 1", len(lines))
	}
	rt.err = errors.New("another failure")
	a.edgeGateway(context.Background())
	if len(lines) != 2 {
		t.Errorf("%d log lines after the error changed, want 2", len(lines))
	}
}

// askServer answers polls with nothing new, asking for a report when ask
// is set (api.ReportRequestHeader), and counts polls and reports.
type askServer struct {
	mu             sync.Mutex
	ask            bool
	polls, reports int
}

func (s *askServer) handle(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/report") {
		io.Copy(io.Discard, r.Body)
		s.mu.Lock()
		s.reports++
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mu.Lock()
	s.polls++
	ask := s.ask
	s.mu.Unlock()
	select { // a short long-poll
	case <-time.After(10 * time.Millisecond):
	case <-r.Context().Done():
	}
	if ask {
		w.Header().Set(api.ReportRequestHeader, "1")
	}
	w.WriteHeader(http.StatusNoContent)
}

// A server that has not heard from the node since it started asks for a
// report on a poll's answer, and gets one without waiting for an event (a
// new assignment, a key change). Without the ask, polls bring no reports.
func TestAgentReportsWhenAPollAsks(t *testing.T) {
	for _, ask := range []bool{true, false} {
		s := &askServer{ask: ask}
		srv := httptest.NewServer(http.HandlerFunc(s.handle))
		a := newTestAgent(t, srv.URL, t.TempDir(), &gatewayRuntime{})
		runFor(t, a, func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			if ask {
				return s.reports >= 3
			}
			return s.polls >= 10
		})
		srv.Close()
		if !ask && s.reports > 1 {
			t.Errorf("%d reports in %d polls nobody asked for (want the start's key report only)", s.reports, s.polls)
		}
	}
}
