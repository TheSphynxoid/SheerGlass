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

// TestPinNeverTakesWhatTheNodeReaches: a pin may not hold an address the
// node reaches through a gateway, nor the gateway itself: its DNS
// resolvers, its backup targets' hosts and its registries', resolved at the
// check. What can't be told or resolved refuses the pin.
func TestPinNeverTakesWhatTheNodeReaches(t *testing.T) {
	ctx := context.Background()
	hosts := func(context.Context) ([]HostNet, error) {
		return []HostNet{
			{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Iface: "eth0", Addr: true},
			{Prefix: netip.MustParsePrefix("10.0.1.5/32"), Iface: "eth0", Addr: true},
			{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Iface: "eth0"},
			{Prefix: netip.MustParsePrefix("10.0.9.1/32"), Iface: "eth0", Gateway: true},
		}, nil
	}
	names := map[string]string{
		"backup.lan":           "10.99.0.4",
		"registry.lan":         "172.30.5.7",
		"mirror.lan":           "192.168.50.2",
		"registry-1.docker.io": "44.205.64.79",
	}
	newDriverFor := func(t *testing.T) *Driver {
		f := &fakeEngine{}
		d := newDriver(f.client(t), t.TempDir())
		d.HostNets = hosts
		d.Resolvers = func(context.Context) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.53.0.2")}, nil
		}
		d.LookupHost = func(_ context.Context, h string) ([]netip.Addr, error) {
			if a, ok := names[h]; ok {
				return []netip.Addr{netip.MustParseAddr(a)}, nil
			}
			return nil, errors.New("no such host")
		}
		return d
	}
	assignment := func(pin string) *model.Assignment {
		return &model.Assignment{
			Networks:   []model.NetworkSpec{{Name: "sg-bb-evil-default", IPv4Subnet: pin}},
			Containers: []model.Container{{Name: "sg-bb-evil-web", Image: "registry.lan:5000/evil/web:1", Networks: []string{"sg-bb-evil-default"}}},
			Backups: []model.BackupJob{{Org: "o", App: "a", Resource: "db", Targets: []model.BackupTarget{
				{Name: "offsite", Repo: "rest:http://user:hunter2@backup.lan:8000/repo"}}}},
		}
	}
	for _, c := range []struct{ pin, want string }{
		{"10.0.9.0/29", "the gateway 10.0.9.1 on eth0"},
		{"10.53.0.0/30", "its DNS resolver, 10.53.0.2"},
		{"10.99.0.0/28", "the host of backup target offsite, 10.99.0.4"},
		{"172.30.5.0/24", "the registry registry.lan, 172.30.5.7"},
	} {
		d := newDriverFor(t)
		plans, err := d.planNetworksFor(ctx, assignment(c.pin), nil)
		if err != nil || len(plans) != 1 || plans[0].refused == nil || !strings.Contains(plans[0].refused.Error(), c.want) {
			t.Errorf("%s: %+v, %v; want a refusal naming %s", c.pin, plans, err, c.want)
			continue
		}
		if msg := plans[0].refused.Error(); strings.Contains(msg, "hunter2") || strings.Contains(msg, "user:") {
			t.Errorf("%s: the refusal holds the repository's login: %s", c.pin, msg)
		}
		if plans[0].conflict.String() != netip.MustParsePrefix(c.pin).Masked().String() {
			t.Errorf("%s: conflict %s", c.pin, plans[0].conflict)
		}
	}
	// Docker Hub's images: its registry and Docker's mirrors.
	d := newDriverFor(t)
	a := assignment("192.168.50.0/29")
	a.Containers[0].Image = "nginx:1"
	f := &fakeEngine{info: `{"RegistryConfig":{"Mirrors":["https://mirror.lan:5000/"]}}`}
	d.cli = f.client(t)
	plans, err := d.planNetworksFor(ctx, a, nil)
	if err != nil || plans[0].refused == nil || !strings.Contains(plans[0].refused.Error(), "the registry mirror mirror.lan, 192.168.50.2") {
		t.Errorf("mirror: %+v, %v", plans, err)
	}
	// A free range is made.
	d = newDriverFor(t)
	if plans, err := d.planNetworksFor(ctx, assignment("10.77.0.0/24"), nil); err != nil || plans[0].refused != nil {
		t.Errorf("a free range: %+v, %v", plans, err)
	}
	// What can't be told or resolved is not known: no pin.
	for name, change := range map[string]func(d *Driver, a *model.Assignment){
		"resolvers unread": func(d *Driver, _ *model.Assignment) {
			d.Resolvers = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("unreadable") }
		},
		"backup host unresolved": func(_ *Driver, a *model.Assignment) {
			a.Backups[0].Targets[0].Repo = "sftp:backup@gone.lan:/srv"
		},
		"backup host unknown": func(_ *Driver, a *model.Assignment) {
			a.Backups[0].Targets[0].Repo = "rclone:remote:path"
		},
		"registry unresolved": func(_ *Driver, a *model.Assignment) {
			a.Containers[0].Image = "gone.lan/x:1"
		},
	} {
		d := newDriverFor(t)
		a := assignment("10.77.0.0/24")
		change(d, a)
		plans, err := d.planNetworksFor(ctx, a, nil)
		if err != nil || plans[0].refused == nil || !strings.Contains(plans[0].refused.Error(), "the addresses the node reaches can't be told") ||
			!plans[0].unread {
			t.Errorf("%s: %+v, %v; want the pin refused as unknown", name, plans, err)
		}
	}
	// A kept network is checked the same way: one over what the node reaches
	// now is a conflict, kept as it is.
	d = newDriverFor(t)
	kept := pinNet("sg-bb-evil-default", "aaaaaaaaaaaa2222", "10.99.0.0/28", map[string]string{labelPinned: "10.99.0.0/28,"})
	a = assignment("10.99.0.0/28")
	plans, err = d.planNetworksFor(ctx, a, []network.Summary{kept})
	if err != nil || plans[0].refused != nil || plans[0].conflict.String() != "10.99.0.0/28" {
		t.Errorf("kept: %+v, %v", plans, err)
	}
	// A network made before the label whose range holds what the node
	// reaches (a dropped pin, or Docker's choice around a store on the
	// gateway): kept as it runs, never made again by itself, and reported.
	old := pinNet("sg-bb-evil-default", "aaaaaaaaaaaa3333", "10.99.0.0/28", nil)
	f = &fakeEngine{networks: []network.Inspect{{Network: old.Network}}}
	d = newDriverFor(t)
	d.cli = f.client(t)
	if plans, err = d.planNetworksFor(ctx, assignment(""), []network.Summary{old}); err != nil || plans[0].recreate || plans[0].conflict.String() != "10.99.0.0/28" {
		t.Errorf("an old network over the backup host: %+v, %v; want it kept, a conflict", plans, err)
	}
	// One clear of it: nothing.
	clear := pinNet("sg-bb-evil-default", "aaaaaaaaaaaa4444", "10.98.0.0/28", nil)
	if plans, err = d.planNetworksFor(ctx, assignment(""), []network.Summary{clear}); err != nil || plans[0].recreate || plans[0].conflict.IsValid() {
		t.Errorf("an old network clear of what the node reaches: %+v, %v; want it kept, no conflict", plans, err)
	}
}

func TestParseResolvConf(t *testing.T) {
	rs, err := parseResolvConf([]byte("# x\nnameserver 127.0.0.53\noptions edns0\nnameserver fe80::1%eth0\nsearch lan\n"))
	if err != nil || len(rs) != 2 || rs[0] != resolvedStub || rs[1].String() != "fe80::1" {
		t.Errorf("%v, %v", rs, err)
	}
	if _, err := parseResolvConf([]byte("nameserver nonsense\n")); err == nil {
		t.Error("a nameserver that is no address: no error")
	}
}

// reachDriver is a driver whose node reaches what names resolves to, with
// the managed networks nets on it.
func reachDriver(t *testing.T, names map[string]string, nets ...network.Inspect) (*Driver, *fakeEngine) {
	t.Helper()
	f := &fakeEngine{networks: nets}
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = func(context.Context) ([]HostNet, error) { return nil, nil }
	d.LookupHost = func(_ context.Context, h string) ([]netip.Addr, error) {
		if a, ok := names[h]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, errors.New("no such host")
	}
	// ssh's config as it comes: an alias is its own host name.
	d.ToolOutput = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ssh" && len(args) >= 3 && args[0] == "-G" && args[len(args)-2] == "--" {
			return []byte("hostname " + args[len(args)-1] + "\nport 22\n"), nil
		}
		return nil, errors.New("no such program")
	}
	return d, f
}

// What one organisation reaches that can't be told refuses its own pins
// alone: another's registry that doesn't resolve never stops a pin.
func TestUnknownReachRefusesOnlyItsOrgsPins(t *testing.T) {
	d, _ := reachDriver(t, map[string]string{"registry.lan": "172.30.5.7"})
	a := &model.Assignment{
		Networks: []model.NetworkSpec{
			{Name: "sg-aa-shop-default", IPv4Subnet: "10.77.0.0/24", Labels: map[string]string{resolve.LabelOrg: "aa"}},
			{Name: "sg-bb-evil-default", IPv4Subnet: "10.78.0.0/24", Labels: map[string]string{resolve.LabelOrg: "bb"}},
		},
		Containers: []model.Container{
			{Name: "sg-aa-shop-web", Image: "registry.lan/shop:1", Labels: map[string]string{resolve.LabelOrg: "aa"}, Networks: []string{"sg-aa-shop-default"}},
			{Name: "sg-bb-evil-web", Image: "nonexistent.invalid/x:1", Labels: map[string]string{resolve.LabelOrg: "bb"}, Networks: []string{"sg-bb-evil-default"}},
		},
	}
	plans, err := d.planNetworksFor(context.Background(), a, nil)
	if err != nil || len(plans) != 2 {
		t.Fatalf("%+v, %v", plans, err)
	}
	if plans[0].refused != nil {
		t.Errorf("aa's pin refused for bb's registry: %v", plans[0].refused)
	}
	if plans[1].refused == nil || !plans[1].unread {
		t.Errorf("bb's pin, its own registry unknown: %+v", plans[1])
	}
}

// What the control plane on the box reaches (its own backup target's host)
// is taken by no pin, and one that can't be told refuses every pin.
func TestPinNeverTakesWhatTheControlPlaneReaches(t *testing.T) {
	d, _ := reachDriver(t, map[string]string{"backup.lan": "10.99.0.4"})
	a := &model.Assignment{
		Networks: []model.NetworkSpec{{Name: "sg-bb-evil-default", IPv4Subnet: "10.99.0.0/28", Labels: map[string]string{resolve.LabelOrg: "bb"}}},
		Reaches:  []model.Reach{{Host: "backup.lan", What: "the control plane's backup target"}},
	}
	plans, err := d.planNetworksFor(context.Background(), a, nil)
	if err != nil || plans[0].refused == nil || !strings.Contains(plans[0].refused.Error(), "the control plane's backup target, 10.99.0.4") {
		t.Errorf("%+v, %v", plans, err)
	}
	a.Networks[0].IPv4Subnet = "10.77.0.0/24"
	a.Reaches = []model.Reach{{What: "the control plane's backup target"}}
	plans, err = d.planNetworksFor(context.Background(), a, nil)
	if err != nil || plans[0].refused == nil || !plans[0].unread {
		t.Errorf("unknown: %+v, %v", plans, err)
	}
}
