//go:build docker

package docker

import (
	"net/netip"
	"strings"
	"testing"
	"time"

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
	if !gw.IsValid() {
		t.Skip("Docker before 29 names no gateway it picked itself until it restarts (docs/follow-ups.md)")
	}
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

// The tunnel connector rolls start-first between its two pinned slots: a
// busybox httpd stands in for cloudflared, serving /ready on the metrics
// port. Each roll's new container takes the slot the running one does not
// hold, and the old one goes; being Unaddressed, the new one never leaves
// sg-edge. /ready is checked from inside the container
// (a Docker check), not by the agent's HTTP probe as on a box: under Docker
// Desktop (the WSL runner) the host cannot reach container addresses.
func TestConnectorRollsBetweenSlots(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 30 * time.Second
	spec, p := e.edgeSpec("edge")
	base := p.Addr().As4()
	addr := func(last byte) string {
		b := base
		b[3] = last
		return netip.AddrFrom4(b).String()
	}
	a, b := addr(2), addr(5)
	cfd := model.Container{
		Name: e.name("cloudflared"), Image: plainImage,
		Cmd:      []string{"sh", "-c", "mkdir -p /www && echo ok > /www/ready && exec httpd -f -p 20241 -h /www"},
		Networks: []string{spec.Name},
		IPv4:     map[string]string{spec.Name: a},
		IPv4Alt:  map[string]string{spec.Name: b},
		Health: &model.Health{Cmd: []string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1:20241/ready"},
			Interval: time.Second, Timeout: 2 * time.Second, Retries: 2},
		Labels:      e.labels(resolve.LabelService, "cloudflared"),
		StopGrace:   2 * time.Second,
		Unaddressed: true,
	}
	// The connector is never taken off sg-edge to move aliases.
	e.d.beforeReconnect = func(string) { t.Error("the connector's roll left and rejoined its network") }
	apply := func(hash, wantIP string) string {
		t.Helper()
		c := cfd
		c.ConfigHash = hash
		rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}, Networks: []model.NetworkSpec{spec}})
		if err != nil {
			t.Fatalf("apply %s: %v (events %q)", hash, err, rep.Events)
		}
		got := e.inspect(cfd.Name)
		if ep := got.NetworkSettings.Networks[spec.Name]; ep == nil || ep.IPAddress.String() != wantIP {
			t.Fatalf("%s: %s on %s, want %s (events %q)", hash, cfd.Name, spec.Name, wantIP, rep.Events)
		}
		if got.Config.Labels[resolve.LabelConfigHash] != hash || !got.State.Running {
			t.Errorf("%s: hash %q running %v", hash, got.Config.Labels[resolve.LabelConfigHash], got.State.Running)
		}
		if hash != "h1" && !hasEvent(rep.Events, "rolled container "+cfd.Name+" start-first") {
			t.Errorf("%s: not rolled start-first: %q", hash, rep.Events)
		}
		if left := e.nextLeft(); len(left) > 0 && !(len(left) == 1 && left[0] == cfd.Name) {
			t.Errorf("%s: temporary containers left: %q", hash, left)
		}
		return got.ID
	}
	first := apply("h1", a)
	second := apply("h2", b)
	if second == first || e.exists(first) {
		t.Errorf("h2: old container %s still exists (new %s)", first, second)
	}
	third := apply("h3", a)
	if third == second || e.exists(second) {
		t.Errorf("h3: old container %s still exists (new %s)", second, third)
	}
}
