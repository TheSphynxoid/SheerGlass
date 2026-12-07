//go:build docker

package docker

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// edgeSpec is a network pinned like sg-edge: a subnet and its upper half as
// the dynamic range.
func (e *env) edgeSpec(name string) (model.NetworkSpec, netip.Prefix) {
	v4, _ := subnet()
	p := netip.MustParsePrefix(v4)
	upper := netip.PrefixFrom(netip.MustParseAddr(strings.TrimSuffix(p.Addr().String(), ".0")+".128"), 25)
	return model.NetworkSpec{Name: e.name(name), IPv4Subnet: v4, IPv4Range: upper.String(),
		Labels: e.labels(resolve.LabelNetwork, name)}, p
}

func (e *env) gateway(name string) (string, netip.Addr) {
	e.t.Helper()
	n, err := e.d.cli.NetworkInspect(e.ctx, name, client.NetworkInspectOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	return n.Network.ID, n.Network.IPAM.Config[0].Gateway
}

// A network SheerGlass creates with a dynamic range has its gateway at the
// subnet's first host address, where the public listener binds.
func TestEdgeNetworkGatewayIsTheFirstHost(t *testing.T) {
	e := newEnv(t)
	spec, p := e.edgeSpec("edge")
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Networks: []model.NetworkSpec{spec}}); err != nil {
		t.Fatal(err)
	}
	if _, gw := e.gateway(spec.Name); gw != p.Addr().Next() {
		t.Fatalf("gateway %s, want %s", gw, p.Addr().Next())
	}
	// What the agent reports.
	if gw, err := e.d.NetworkGateway(e.ctx, spec.Name); err != nil || gw != p.Addr().Next().String() {
		t.Errorf("NetworkGateway = %q, %v", gw, err)
	}
	if gw, err := e.d.NetworkGateway(e.ctx, e.name("missing")); err != nil || gw != "" {
		t.Errorf("NetworkGateway of a missing network = %q, %v", gw, err)
	}
	// A network SheerGlass does not manage is never reported.
	plain := e.name("plain")
	if _, err := e.d.cli.NetworkCreate(e.ctx, plain, client.NetworkCreateOptions{Driver: "bridge", Labels: map[string]string{testLabel: e.id}}); err != nil {
		t.Fatal(err)
	}
	if gw, err := e.d.NetworkGateway(e.ctx, plain); err != nil || gw != "" {
		t.Errorf("NetworkGateway of an unmanaged network = %q, %v", gw, err)
	}
}

// sg-edge as a server before 0.11.1 made it (a range, no gateway): Docker
// put the gateway at the range's first address. Apply keeps that network as
// it is, gateway included.
func TestOlderEdgeNetworkIsNotRecreatedForItsGateway(t *testing.T) {
	e := newEnv(t)
	spec, p := e.edgeSpec("edge")
	rng := netip.MustParsePrefix(spec.IPv4Range)
	if _, err := e.d.cli.NetworkCreate(e.ctx, spec.Name, client.NetworkCreateOptions{
		Driver: "bridge", Labels: withLabels(spec.Labels, e.d.Selector),
		IPAM: &network.IPAM{Config: []network.IPAMConfig{{Subnet: p, IPRange: rng}}},
	}); err != nil {
		t.Fatal(err)
	}
	id, gw := e.gateway(spec.Name)
	t.Logf("Docker gave an older sg-edge the gateway %s", gw)
	// A tripwire for Docker 29 (the box's, and the WSL runner's), which
	// gives the range's first address; CheckPublicListen accepts it as the
	// older sg-edge's gateway. Another Docker that gives the first host is
	// skipped, not failed: it would need no special case.
	if gw == p.Addr().Next() {
		v, _ := e.d.cli.ServerVersion(e.ctx, client.ServerVersionOptions{})
		t.Skipf("Docker %s gives a network with a range and no gateway the first host %s; this test pins Docker 29's %s", v.Version, gw, rng.Addr())
	}
	if gw != rng.Addr() {
		t.Fatalf("gateway %s, want %s (the range's first address)", gw, rng.Addr())
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Networks: []model.NetworkSpec{spec}}); err != nil {
		t.Fatal(err)
	}
	if id2, gw2 := e.gateway(spec.Name); id2 != id || gw2 != gw {
		t.Fatalf("network recreated or its gateway moved: %s %s -> %s %s", id, gw, id2, gw2)
	}
}
