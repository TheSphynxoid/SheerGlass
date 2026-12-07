package api

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestPublicListenNotGatewayHere(t *testing.T) {
	const edge = "10.254.254.0/24"
	if p := PublicListenNotGatewayHere("10.254.254.128:7701", edge, addrs("127.0.0.1", "10.254.254.128")); p != "" {
		t.Errorf("the gateway: %q", p)
	}
	// A new box: sg-edge's gateway is .1, and .128 is a container's.
	p := PublicListenNotGatewayHere("10.254.254.128:7701", edge, addrs("127.0.0.1", "10.254.254.1"))
	if !strings.Contains(p, "10.254.254.1:7701") {
		t.Errorf("new box: %q, want it to name 10.254.254.1:7701", p)
	}
	// .128 held by another interface is not sg-edge's gateway.
	if p := PublicListenNotGatewayHere("10.254.254.128:7701", edge, addrs("10.254.254.1", "192.168.9.9")); p == "" {
		t.Error("an address of another interface passed")
	}
	// No sg-edge yet: nothing to say.
	if p := PublicListenNotGatewayHere("10.254.254.1:7701", edge, addrs("127.0.0.1")); p != "" {
		t.Errorf("no sg-edge: %q", p)
	}
}

// gatewayFixture is publicEntryFixture whose node has reported no gateway
// (a server just started).
func gatewayFixture(t *testing.T) *fixture {
	t.Helper()
	f, _, _ := publicEntryFixture(t)
	f.srv.service.edgeGW = reportedGateways{}
	return f
}

// reportGateway sends a report from the fixture's node with gw.
func reportGateway(t *testing.T, f *fixture, gw string) {
	t.Helper()
	if err := f.node.Report(context.Background(), f.nodeID, Report{EdgeGateway: gw}); err != nil {
		t.Fatal(err)
	}
}

// routed reports whether the stored assignment routes the public entry to
// public_listen in mode.
func routed(t *testing.T, f *fixture, mode string) bool {
	t.Helper()
	a, _ := storedAssignment(t, f)
	if mode == "direct" {
		c, ok := container(a, ingress.CaddyPublicName)
		return ok && strings.Contains(string(c.Files[0].Content), publicListen)
	}
	_, conf := caddyJSON(t, a)
	return strings.Contains(conf, `"dial": "`+publicListen+`"`)
}

func warningOf(t *testing.T, f *fixture, kind string) string {
	t.Helper()
	for _, w := range statusWarnings(t, f) {
		if w.Kind == kind {
			return w.Message
		}
	}
	return ""
}

// With no gateway reported, turning the public entry on adds no route and
// Status says why; the node's report adds it, with no deploy.
func TestPublicRouteWaitsForTheReportedGateway(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f := gatewayFixture(t)
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			if routed(t, f, mode) {
				t.Fatal("routed before the gateway was known")
			}
			if msg := warningOf(t, f, WarnEdgeGatewayUnknown); !strings.Contains(msg, "box") || !strings.Contains(msg, "on and waiting") {
				t.Errorf("unknown warning = %q", msg)
			}
			reportGateway(t, f, "10.254.254.1")
			if !routed(t, f, mode) {
				t.Error("not routed after the node reported the gateway")
			}
			if w := warningOf(t, f, WarnEdgeGatewayUnknown) + warningOf(t, f, WarnPublicListenNotGateway); w != "" {
				t.Errorf("warning while routed: %s", w)
			}
		})
	}
}

// sg-edge recreated with another gateway (.128 becomes a container's): the
// node's report takes the route away at once, Status names the gateway,
// and a report of the right one brings it back.
func TestPublicRouteFollowsAChangedGateway(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f, _, _ := publicEntryFixture(t)
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			if !routed(t, f, mode) {
				t.Fatal("fixture: not routed")
			}
			reportGateway(t, f, "10.254.254.128")
			if routed(t, f, mode) {
				t.Error("still routed to a gateway the node no longer has")
			}
			if msg := warningOf(t, f, WarnPublicListenNotGateway); !strings.Contains(msg, "10.254.254.128") {
				t.Errorf("mismatch warning = %q", msg)
			}
			reportGateway(t, f, "10.254.254.1")
			if !routed(t, f, mode) {
				t.Error("not routed again")
			}
		})
	}
}

// After a restart (nothing reported yet) a deploy keeps the stored route,
// in either direction: it neither adds nor removes it.
func TestUnknownGatewayKeepsTheStoredRoute(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f, _, _ := publicEntryFixture(t)
			ctx := context.Background()
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			f.srv.service.edgeGW = reportedGateways{}
			if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
				t.Fatal(err)
			}
			if !routed(t, f, mode) {
				t.Error("a deploy with the gateway unknown removed the route")
			}
			// Not routed and unknown: a deploy does not add it.
			reportGateway(t, f, "10.254.254.128")
			f.srv.service.edgeGW = reportedGateways{}
			if _, err := f.owner.Deploy(ctx, "shop", strings.Replace(shopSpec, "nginx:1.27", "nginx:1.28", 1), nil); err != nil {
				t.Fatal(err)
			}
			if routed(t, f, mode) {
				t.Error("a deploy with the gateway unknown added the route")
			}
		})
	}
}

// Turning the public entry on is refused when the reported gateway is
// another address.
func TestPublicModeRefusedWhenPublicListenIsNotTheReportedGateway(t *testing.T) {
	f := gatewayFixture(t)
	reportGateway(t, f, "10.254.254.128")
	for _, mode := range []string{"tunnel", "direct"} {
		_, err := enablePublic(t, f, mode)
		if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "10.254.254.128:7701") {
			t.Errorf("%s: err = %v, want a refusal naming 10.254.254.128:7701", mode, err)
		}
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
}

// sg-edge recreated during a deploy: the report's recompose commits first,
// and the deploy's route, decided before it, must not be stored over it.
func TestADeployRacingAGatewayMoveStoresNoStaleRoute(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f, _, _ := publicEntryFixture(t)
			ctx := context.Background()
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			if !routed(t, f, mode) {
				t.Fatal("fixture: not routed")
			}
			once := false
			hook := func() {
				if !once {
					once = true
					reportGateway(t, f, "10.254.254.128")
				}
			}
			f.srv.Service().beforeDeployTx.Store(&hook)
			if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
				t.Fatal(err)
			}
			if routed(t, f, mode) {
				t.Error("the deploy stored a route to a gateway the node no longer has")
			}
		})
	}
}

// The other way: the gateway becomes known (and right) during a deploy
// decided while it was unknown; the route is there after the deploy.
func TestADeployRacingAGatewayReportKeepsTheNewRoute(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f := gatewayFixture(t)
			ctx := context.Background()
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			once := false
			hook := func() {
				if !once {
					once = true
					reportGateway(t, f, "10.254.254.1")
				}
			}
			f.srv.Service().beforeDeployTx.Store(&hook)
			if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
				t.Fatal(err)
			}
			if !routed(t, f, mode) {
				t.Error("the deploy stored its stale decision over the reported gateway's route")
			}
		})
	}
}
