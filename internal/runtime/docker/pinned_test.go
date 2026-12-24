package docker

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// node1 is a node whose second link holds 192.168.77.5/24, with a VPN route
// to 10.8.0.0/16 in a table of its own and Docker's bridge for sg-shop at
// 172.18.0.0/16.
func node1(ctx context.Context) ([]HostNet, error) {
	return []HostNet{
		{Prefix: netip.MustParsePrefix("192.168.77.0/24"), Iface: "eth1", Addr: true},
		{Prefix: netip.MustParsePrefix("192.168.77.5/32"), Iface: "eth1", Addr: true},
		{Prefix: netip.MustParsePrefix("192.168.77.0/24"), Iface: "eth1"},
		{Prefix: netip.MustParsePrefix("10.8.0.0/16"), Iface: "tun0"},
		{Prefix: netip.MustParsePrefix("172.18.0.0/16"), Iface: "br-0123456789ab"},
		{Prefix: netip.MustParsePrefix("172.18.0.1/32"), Iface: "br-0123456789ab", Addr: true},
	}, nil
}

func pinNet(name, id, subnet string, labels map[string]string) network.Summary {
	l := map[string]string{resolve.LabelManaged: "true"}
	for k, v := range labels {
		l[k] = v
	}
	n := network.Network{Name: name, ID: id, Driver: "bridge", Labels: l}
	if subnet != "" {
		n.IPAM.Config = []network.IPAMConfig{{Subnet: netip.MustParsePrefix(subnet)}}
	}
	return network.Summary{Network: n}
}

// TestPinNeverTakesWhatTheNodeUses: a network that pins a subnet is made
// only over a range the node does not use, read when it is made: not an
// address or link of the node, a route of any table, another Docker network
// (SheerGlass's or not) or the control plane's address. Docker's own bridge
// is checked as its network, so a network made again may keep its range.
func TestPinNeverTakesWhatTheNodeUses(t *testing.T) {
	f := &fakeEngine{}
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = node1
	d.ControlPlane = func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.44.0.9")}, nil
	}
	ctx := context.Background()
	shop := pinNet("sg-aa-shop-default", "0123456789abcdef", "172.18.0.0/16", map[string]string{labelPinned: ","})
	other := network.Summary{Network: network.Network{Name: "another_project", ID: "fedcba9876543210", Driver: "bridge",
		IPAM: network.IPAM{Config: []network.IPAMConfig{{Subnet: netip.MustParsePrefix("172.28.0.0/24")}}}}}
	nets := []network.Summary{shop, other}
	for _, c := range []struct{ subnet, want string }{
		{"192.168.77.0/30", "192.168.77.0/24 on eth1"},
		{"192.168.0.0/16", "192.168.77.0/24 on eth1"},
		{"10.8.4.0/24", "10.8.0.0/16 on tun0"},
		{"10.44.0.0/24", "the control plane's address 10.44.0.9"},
		{"172.28.0.0/25", "another network's range 172.28.0.0/24"},
		{"172.18.5.0/24", "another network's range 172.18.0.0/16"},
	} {
		_, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: "sg-bb-evil-default", IPv4Subnet: c.subnet}}, nets)
		if err == nil || !strings.Contains(err.Error(), "pinned range") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want a refusal naming %s", c.subnet, err, c.want)
		}
	}
	if _, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: "sg-bb-ok-default", IPv4Subnet: "172.29.0.0/24"}}, nets); err != nil {
		t.Errorf("a free range: %v", err)
	}
	// sg-shop's own range, pinned now: its bridge and route are its own.
	ps, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: "sg-aa-shop-default", IPv4Subnet: "172.18.0.0/16"}}, nets)
	if err != nil || len(ps) != 1 || ps[0].recreate {
		t.Errorf("pinning a network's own range: %+v, %v", ps, err)
	}
	// What the node uses can't be read: no pin is made.
	d.HostNets = func(context.Context) ([]HostNet, error) { return nil, errors.New("no netlink") }
	if _, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: "sg-bb-ok-default", IPv4Subnet: "172.29.0.0/24"}}, nets); err == nil ||
		!strings.Contains(err.Error(), "pinned range 172.29.0.0/24") || !strings.Contains(err.Error(), "can't be read") {
		t.Errorf("unreadable node: err = %v", err)
	}
	if len(f.changes) != 0 {
		t.Errorf("planning changed %v", f.changes)
	}
}

// TestDroppedPinMakesTheNetworkAgain: a network made with a pin carries it
// in a label, and is made again once its spec pins nothing: Docker then
// chooses its range, and the node gets back the route the pin took. One made
// before the label is kept, never made again by itself; when its range takes
// an address of the node's links or the control plane's, it is a conflict.
func TestDroppedPinMakesTheNetworkAgain(t *testing.T) {
	ctx := context.Background()
	plan := func(d *Driver, spec model.NetworkSpec, n network.Summary) netPlan {
		t.Helper()
		f := &fakeEngine{networks: []network.Inspect{{Network: n.Network}}}
		d2 := newDriver(f.client(t), t.TempDir())
		d2.HostNets, d2.ControlPlane = d.HostNets, d.ControlPlane
		ps, err := d2.planNetworks(ctx, []model.NetworkSpec{spec}, []network.Summary{n})
		if err != nil || len(ps) != 1 {
			t.Fatalf("planNetworks: %+v, %v", ps, err)
		}
		return ps[0]
	}
	d := &Driver{HostNets: node1}
	unpinned := model.NetworkSpec{Name: "sg-bb-shop-default"}
	pinnedLabelled := pinNet(unpinned.Name, "aaaaaaaaaaaa1111", "172.29.0.0/24", map[string]string{labelPinned: "172.29.0.0/24,"})
	if !plan(d, unpinned, pinnedLabelled).recreate {
		t.Error("a pin taken away: the network is kept")
	}
	if plan(d, model.NetworkSpec{Name: unpinned.Name, IPv4Subnet: "172.29.0.0/24"}, pinnedLabelled).recreate {
		t.Error("the same pin: the network is made again")
	}
	autoLabelled := pinNet(unpinned.Name, "aaaaaaaaaaaa2222", "172.20.0.0/16", map[string]string{labelPinned: ","})
	if plan(d, unpinned, autoLabelled).recreate {
		t.Error("a network Docker chose the range of: made again")
	}
	// Made before the label: never made again by itself (that would stop
	// its containers with no deploy that said so); one over what the node
	// uses is a conflict, reported, and kept.
	if p := plan(d, unpinned, pinNet(unpinned.Name, "aaaaaaaaaaaa3333", "192.168.77.0/30", nil)); p.recreate || p.conflict.String() != "192.168.77.0/30" {
		t.Errorf("an old network over the node's link: %+v, want it kept as a conflict", p)
	}
	if plan(d, unpinned, pinNet(unpinned.Name, "aaaaaaaaaaaa4444", "10.8.1.0/24", nil)).recreate {
		t.Error("an old network under a route only: made again")
	}
	if plan(d, unpinned, pinNet(unpinned.Name, "aaaaaaaaaaaa5555", "172.21.0.0/16", nil)).recreate {
		t.Error("an old network of its own range: made again")
	}
	plane := &Driver{HostNets: node1, ControlPlane: func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.22.0.7")}, nil
	}}
	if p := plan(plane, unpinned, pinNet(unpinned.Name, "aaaaaaaaaaaa6666", "172.22.0.0/24", nil)); p.recreate || p.conflict.String() != "172.22.0.0/24" {
		t.Errorf("an old network over the control plane's address: %+v, want it kept as a conflict", p)
	}
	unsure := &Driver{HostNets: func(context.Context) ([]HostNet, error) { return nil, errors.New("no") }}
	if p := plan(unsure, unpinned, pinNet(unpinned.Name, "aaaaaaaaaaaa7777", "192.168.77.0/30", nil)); p.recreate || !p.unread {
		t.Errorf("an old network, the node unreadable: %+v, want it kept and its uses unread", p)
	}
}

// TestKeptPinIsCheckedAtEveryApply: a network that pins a range and is
// kept as it is (made before the check, or before the node took the range)
// is checked against what the node uses at every apply. An overlap is a
// conflict of the plan, and the network is kept: nothing is made again or
// removed. Unreadable, the plan names no conflict and says so (unread).
func TestKeptPinIsCheckedAtEveryApply(t *testing.T) {
	ctx := context.Background()
	plane := func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.44.0.9")}, nil
	}
	other := network.Summary{Network: network.Network{Name: "another_project", ID: "fedcba9876543210", Driver: "bridge",
		IPAM: network.IPAM{Config: []network.IPAMConfig{{Subnet: netip.MustParsePrefix("172.28.0.0/24")}}}}}
	for _, c := range []struct {
		pin, label string
		hosts      func(context.Context) ([]HostNet, error)
		want       string
	}{
		{"192.168.77.0/30", "192.168.77.0/30,", node1, "192.168.77.0/30"},
		{"192.168.77.0/30", "", node1, "192.168.77.0/30"}, // made before the label
		{"10.8.4.0/24", "10.8.4.0/24,", node1, "10.8.4.0/24"},
		{"10.44.0.0/24", "10.44.0.0/24,", node1, "10.44.0.0/24"},
		{"172.28.0.0/25", "172.28.0.0/25,", node1, "172.28.0.0/25"},
		{"172.29.0.0/24", "172.29.0.0/24,", node1, ""},
		{"192.168.77.0/30", "192.168.77.0/30,", func(context.Context) ([]HostNet, error) { return nil, errors.New("no netlink") }, ""},
	} {
		labels := map[string]string{}
		if c.label != "" {
			labels[labelPinned] = c.label
		}
		n := pinNet("sg-bb-shop-default", "aaaaaaaaaaaa1111", c.pin, labels)
		f := &fakeEngine{networks: []network.Inspect{{Network: n.Network}}}
		d := newDriver(f.client(t), t.TempDir())
		d.HostNets, d.ControlPlane = c.hosts, plane
		ps, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: n.Name, IPv4Subnet: c.pin}}, []network.Summary{n, other})
		if err != nil || len(ps) != 1 {
			t.Fatalf("%s: %+v, %v", c.pin, ps, err)
		}
		if ps[0].recreate {
			t.Errorf("%s: the network is made again", c.pin)
		}
		got := ""
		if ps[0].conflict.IsValid() {
			got = ps[0].conflict.String()
		}
		if got != c.want {
			t.Errorf("%s (label %q): conflict %q, want %q", c.pin, c.label, got, c.want)
		}
		if len(f.changes) != 0 {
			t.Errorf("%s: planning changed %v", c.pin, f.changes)
		}
	}
}

// TestUnreadNodeLeavesConflictsUnknown: what an apply reports of its
// networks is nil, unknown, when what the node uses could not be read for a
// kept pinned network: a failed read never stands for "no conflict", which
// would lift the server's alert and refusal. Read, and none found, it is an
// empty list.
func TestUnreadNodeLeavesConflictsUnknown(t *testing.T) {
	ctx := context.Background()
	n := pinNet("sg-bb-shop-default", "aaaaaaaaaaaa1111", "172.29.0.0/24", map[string]string{labelPinned: "172.29.0.0/24,"})
	for _, c := range []struct {
		name    string
		hosts   func(context.Context) ([]HostNet, error)
		plane   func(context.Context) ([]netip.Addr, error)
		unknown bool
	}{
		{"read", node1, nil, false},
		{"addresses unread", func(context.Context) ([]HostNet, error) { return nil, errors.New("no netlink") }, nil, true},
		{"control plane unread", node1, func(context.Context) ([]netip.Addr, error) { return nil, errors.New("no DNS") }, true},
	} {
		f := &fakeEngine{networks: []network.Inspect{{Network: n.Network}}}
		d := newDriver(f.client(t), t.TempDir())
		d.HostNets, d.ControlPlane = c.hosts, c.plane
		ps, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: n.Name, IPv4Subnet: "172.29.0.0/24"}}, []network.Summary{n})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := planConflicts(ps)
		if (got == nil) != c.unknown || len(got) != 0 {
			t.Errorf("%s: conflicts %#v, want unknown %v", c.name, got, c.unknown)
		}
	}
	// No kept pinned network: nothing to read, and none.
	f := &fakeEngine{}
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = func(context.Context) ([]HostNet, error) { return nil, errors.New("no netlink") }
	ps, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: "sg-bb-shop-default"}}, nil)
	if err != nil || planConflicts(ps) == nil {
		t.Errorf("no pin: %#v, %v", planConflicts(ps), err)
	}
}

func TestCreatedNetworkSaysItsPin(t *testing.T) {
	for _, c := range []struct {
		spec model.NetworkSpec
		want string
	}{
		{model.NetworkSpec{}, ","},
		{model.NetworkSpec{IPv4Subnet: "172.28.0.5/24"}, "172.28.0.0/24,"},
		{model.NetworkSpec{IPv4Subnet: "172.28.0.0/24", IPv6Subnet: "fd00:28::/64"}, "172.28.0.0/24,fd00:28::/64"},
	} {
		if got := pinnedLabel(c.spec); got != c.want {
			t.Errorf("pinnedLabel(%+v) = %q, want %q", c.spec, got, c.want)
		}
	}
}

func TestParseRoutes(t *testing.T) {
	ip := []byte(`[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"},
		{"dst":"10.0.0.0/24","dev":"eth0","protocol":"kernel"},
		{"dst":"100.101.102.103","dev":"tailscale0","table":"52"},
		{"type":"local","dst":"10.0.0.5","dev":"eth0","table":"local"},
		{"dst":"fd7a:115c:a1e0::/48","dev":"tailscale0","table":"52"},
		{"dst":"::/0","dev":"eth0"}]`)
	rs, err := parseIPRoutes(ip)
	if err != nil {
		t.Fatal(err)
	}
	want := []HostNet{
		{Prefix: netip.MustParsePrefix("10.0.0.1/32"), Iface: "eth0", Gateway: true},
		{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Iface: "eth0"},
		{Prefix: netip.MustParsePrefix("100.101.102.103/32"), Iface: "tailscale0"},
		{Prefix: netip.MustParsePrefix("10.0.0.5/32"), Iface: "eth0"},
		{Prefix: netip.MustParsePrefix("fd7a:115c:a1e0::/48"), Iface: "tailscale0"},
	}
	if len(rs) != len(want) {
		t.Fatalf("routes = %+v", rs)
	}
	for i := range want {
		if rs[i] != want[i] {
			t.Errorf("route %d = %+v, want %+v", i, rs[i], want[i])
		}
	}
	if _, err := parseIPRoutes([]byte(`[{"dst":"nonsense","dev":"x"}]`)); err == nil {
		t.Error("a destination that is no range: no error")
	}

	v4 := []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth1\t004DA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
	rs, err = parseProcRoute(v4)
	if err != nil || len(rs) != 2 || rs[0] != (HostNet{Prefix: netip.MustParsePrefix("10.0.0.1/32"), Iface: "eth0", Gateway: true}) ||
		rs[1] != (HostNet{Prefix: netip.MustParsePrefix("192.168.77.0/24"), Iface: "eth1"}) {
		t.Errorf("/proc/net/route: %+v, %v", rs, err)
	}
	v6 := []byte("fd7a115ca1e000000000000000000000 30 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00000001 tailscale0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n")
	rs, err = parseProcIPv6Route(v6)
	if err != nil || len(rs) != 2 || rs[0] != (HostNet{Prefix: netip.MustParsePrefix("fd7a:115c:a1e0::/48"), Iface: "tailscale0"}) ||
		rs[1] != (HostNet{Prefix: netip.MustParsePrefix("fe80::1/128"), Iface: "eth0", Gateway: true}) {
		t.Errorf("/proc/net/ipv6_route: %+v, %v", rs, err)
	}
	// A multipath route's next hops are gateways too.
	rs, err = parseIPRoutes([]byte(`[{"dst":"default","nexthops":[{"gateway":"10.0.0.1","dev":"eth0"},{"gateway":"10.1.0.1","dev":"eth1"}]}]`))
	if err != nil || len(rs) != 2 || rs[1] != (HostNet{Prefix: netip.MustParsePrefix("10.1.0.1/32"), Iface: "eth1", Gateway: true}) {
		t.Errorf("multipath: %+v, %v", rs, err)
	}
}

func TestLookupControlPlane(t *testing.T) {
	for in, want := range map[string]string{
		"https://10.44.0.9:7700":        "10.44.0.9",
		"https://[fd00::9]:7700/v1":     "fd00::9",
		"http://192.168.1.2":            "192.168.1.2",
		"https://user@10.1.2.3:443/x?y": "10.1.2.3",
	} {
		as, err := LookupControlPlane(in)(context.Background())
		if err != nil || len(as) != 1 || as[0].String() != want {
			t.Errorf("%s: %v, %v; want %s", in, as, err, want)
		}
	}
	if _, err := LookupControlPlane("https://")(context.Background()); err == nil {
		t.Error("no host: no error")
	}
}
