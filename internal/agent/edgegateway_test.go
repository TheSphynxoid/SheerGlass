package agent

import (
	"context"
	"strings"
	"testing"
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
