package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// nsSysctls are sg-tailnet's: no forwarding, no IPv6.
var nsSysctls = map[string]string{
	"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1",
}

// nsGateways are the fake networks' gateways: sg-egress is the holder's
// gateway network.
var nsGateways = map[string]netip.Addr{
	"sg-egress": netip.MustParseAddr("10.0.1.1"), "sg-aa-shop-default": netip.MustParseAddr("10.0.2.1"),
}

// procRoute is a namespace's /proc/net/route with its default route via gw
// (little-endian hex, as the kernel writes it).
func procRoute(gw netip.Addr) string {
	b := gw.As4()
	return "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		fmt.Sprintf("eth0\t00000000\t%02X%02X%02X%02X\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", b[3], b[2], b[1], b[0]) +
		"eth0\t0001000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
}

// procRoute6NoDefault is /proc/net/ipv6_route with IPv6 off: only the
// loopback's reject route.
const procRoute6NoDefault = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"

// nsPID is the process every running container of nsFake has: its
// namespace's routes are read from <ProcRoot>/nsPID/net.
const nsPID = 4242

// nsFake is a live fake engine whose containers run as nsPID.
func nsFake() *fakeEngine {
	return &fakeEngine{images: true, live: true, startedAt: map[string]string{}, gateways: nsGateways, pid: nsPID}
}

// nsRoutes writes the host's view of nsPID's routes under d's ProcRoot;
// "" leaves a file out (it can't be read).
func nsRoutes(t *testing.T, d *Driver, v4, v6 string) {
	t.Helper()
	dir := filepath.Join(d.ProcRoot, strconv.Itoa(nsPID), "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"route": v4, "ipv6_route": v6} {
		os.Remove(filepath.Join(dir, name))
		if text != "" {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// nsPair is a platform container holding a network namespace (on the edge
// network, its gateway, and an app network, forwarding off) and one that
// shares it, as sg-tailnet and sg-caddytailnet are.
func nsPair() *model.Assignment {
	labels := func(svc, hash string) map[string]string {
		return map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "_platform",
			resolve.LabelService: svc, resolve.LabelConfigHash: hash}
	}
	holder := model.Container{Name: "sg-holder", Image: "ts:1", ConfigHash: "h-holder", Labels: labels("holder", "h-holder"),
		Networks: []string{"sg-egress", "sg-aa-shop-default"}, GatewayNetwork: "sg-egress",
		Sysctls: maps.Clone(nsSysctls), CapDropAll: true}
	shared := model.Container{Name: "sg-shared", Image: "caddy:2", ConfigHash: "h-shared", Labels: labels("shared", "h-shared"),
		NetworkOf: "sg-holder", DependsOn: []string{"sg-holder"}, CapDropAll: true}
	return &model.Assignment{
		Containers: []model.Container{shared, holder},
		Networks:   []model.NetworkSpec{{Name: "sg-egress"}, {Name: "sg-aa-shop-default"}},
	}
}

func nsDriver(t *testing.T, f *fakeEngine) *Driver {
	t.Helper()
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	// A kernel with IPv6, whatever the test runs on.
	d.ProcRoot = t.TempDir()
	if err := os.MkdirAll(filepath.Join(d.ProcRoot, "sys", "net", "ipv6"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The holder's routes as they should be: through sg-egress, none for
	// IPv6.
	nsRoutes(t, d, procRoute(nsGateways["sg-egress"]), procRoute6NoDefault)
	// Its namespace as the host has it, which Docker's SandboxKey names.
	ns := filepath.Join(d.ProcRoot, strconv.Itoa(nsPID), "ns")
	if err := os.MkdirAll(ns, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ns, "net"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.sandboxKey = filepath.Join(ns, "net")
	return d
}

func createdNamed(f *fakeEngine, name string) []client.ContainerCreateOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []client.ContainerCreateOptions
	for _, c := range f.created {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// A container that shares another's network namespace is created in it
// (container:<holder>), on no network of its own, after the holder; the
// holder gets its sysctls, and its default route on its gateway network
// (the highest gw-priority) whatever networks it joins.
func TestNetworkOfJoinsTheHolderNamespace(t *testing.T) {
	f := nsFake()
	d := nsDriver(t, f)
	if _, err := d.Apply(context.Background(), nsPair()); err != nil {
		t.Fatal(err)
	}
	h, s := createdNamed(f, "sg-holder"), createdNamed(f, "sg-shared")
	if len(h) != 1 || len(s) != 1 {
		t.Fatalf("created %d holders and %d shared", len(h), len(s))
	}
	if got := string(s[0].HostConfig.NetworkMode); got != "container:sg-holder" {
		t.Errorf("the shared container's network mode is %q", got)
	}
	if nc := s[0].NetworkingConfig; nc != nil && len(nc.EndpointsConfig) != 0 {
		t.Errorf("the shared container joins %v", nc.EndpointsConfig)
	}
	if len(s[0].HostConfig.Sysctls) != 0 || len(s[0].HostConfig.PortBindings) != 0 {
		t.Errorf("the shared container has sysctls %v, ports %v", s[0].HostConfig.Sysctls, s[0].HostConfig.PortBindings)
	}
	if got := s[0].HostConfig.CapDrop; !slices.Equal(got, []string{"ALL"}) {
		t.Errorf("the shared container drops %v, want every capability", got)
	}
	hc := h[0].HostConfig
	if !slices.Equal(hc.CapDrop, []string{"ALL"}) || len(hc.CapAdd) != 0 || hc.Privileged {
		t.Errorf("the holder drops %v, adds %v, privileged %v", hc.CapDrop, hc.CapAdd, hc.Privileged)
	}
	if !maps.Equal(hc.Sysctls, nsSysctls) {
		t.Errorf("the holder's sysctls are %v", hc.Sysctls)
	}
	eps := h[0].NetworkingConfig.EndpointsConfig
	if eps["sg-egress"] == nil || eps["sg-egress"].GwPriority != 1 || eps["sg-aa-shop-default"] == nil || eps["sg-aa-shop-default"].GwPriority != 0 {
		t.Errorf("the holder's endpoints: %+v", eps)
	}
	// The holder is made first.
	f.mu.Lock()
	order := slices.IndexFunc(f.created, func(c client.ContainerCreateOptions) bool { return c.Name == "sg-holder" }) <
		slices.IndexFunc(f.created, func(c client.ContainerCreateOptions) bool { return c.Name == "sg-shared" })
	f.mu.Unlock()
	if !order {
		t.Error("the shared container is made before its holder")
	}
}

// What can't be done with a shared namespace, or isn't the platform's, is
// refused before anything is made.
func TestNetworkOfRefusals(t *testing.T) {
	cases := map[string]func(a *model.Assignment){
		"an app's":        func(a *model.Assignment) { a.Containers[0].Labels[resolve.LabelApp] = "shop" },
		"with a network":  func(a *model.Assignment) { a.Containers[0].Networks = []string{"sg-egress"} },
		"with an address": func(a *model.Assignment) { a.Containers[0].IPv4 = map[string]string{"sg-egress": "10.0.0.2"} },
		"with an alias":   func(a *model.Assignment) { a.Containers[0].Aliases = []string{"x"} },
		"with a port": func(a *model.Assignment) {
			a.Containers[0].Ports = []model.PortBinding{{HostPort: 1, ContainerPort: 1}}
		},
		"rolled":           func(a *model.Assignment) { a.Containers[0].Update = "start-first" },
		"not a dependency": func(a *model.Assignment) { a.Containers[0].DependsOn = nil },
		"no such holder": func(a *model.Assignment) {
			a.Containers[0].NetworkOf, a.Containers[0].DependsOn = "sg-x", []string{"sg-x"}
		},
		"a shared holder":    func(a *model.Assignment) { a.Containers[1].NetworkOf, a.Containers[1].Networks = "sg-shared", nil },
		"its own sysctls":    func(a *model.Assignment) { a.Containers[0].Sysctls = map[string]string{"net.ipv4.ip_forward": "0"} },
		"a sysctl not known": func(a *model.Assignment) { a.Containers[1].Sysctls["net.ipv4.conf.all.route_localnet"] = "0" },
		"forwarding on":      func(a *model.Assignment) { a.Containers[1].Sysctls["net.ipv4.ip_forward"] = "1" },
		"an app's sysctls":   func(a *model.Assignment) { a.Containers[1].Labels[resolve.LabelApp] = "shop" },
		"a gateway not joined": func(a *model.Assignment) {
			a.Containers[1].GatewayNetwork = "sg-other"
		},
		"IPv6 left on": func(a *model.Assignment) { a.Containers[1].Sysctls["net.ipv6.conf.all.disable_ipv6"] = "0" },
		"v6 forwarding": func(a *model.Assignment) {
			a.Containers[1].Sysctls["net.ipv6.conf.all.forwarding"] = "0"
		},
		// The holder alone: neither its sysctls nor its gateway refuse it.
		"a holder that is an app's": func(a *model.Assignment) {
			h := &a.Containers[1]
			h.Labels[resolve.LabelApp], h.Sysctls, h.GatewayNetwork = "shop", nil, ""
		},
		"a holder of another organisation": func(a *model.Assignment) { a.Containers[1].Labels[resolve.LabelOrg] = "other" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := nsFake()
			d := nsDriver(t, f)
			a := nsPair()
			change(a)
			if _, err := d.Apply(context.Background(), a); err == nil {
				t.Fatal("applied")
			}
			if c := f.changed(); len(c) != 0 {
				t.Errorf("made or changed %q before refusing", c)
			}
		})
	}
}

// Docker joins a shared namespace by the holder's id: a holder made anew
// leaves the other in a namespace that is gone. So whenever the holder is
// made or started anew the other is made anew after it; and one left in an
// old namespace (the holder restarted by Docker, or replaced) is made anew
// at the next apply, which the agent's reconcile tick runs.
func TestNetworkOfRecreatedWithItsHolder(t *testing.T) {
	ctx := context.Background()
	f := nsFake()
	d := nsDriver(t, f)
	if _, err := d.Apply(ctx, nsPair()); err != nil {
		t.Fatal(err)
	}
	made := func() (holders, shared int) {
		return len(createdNamed(f, "sg-holder")), len(createdNamed(f, "sg-shared"))
	}
	ids := func() (holder, shared container.Summary) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.containers {
			switch containerName(c) {
			case "sg-holder":
				holder = c
			case "sg-shared":
				shared = c
			}
		}
		return holder, shared
	}
	h, s := ids()
	if s.HostConfig.NetworkMode != "container:"+h.ID {
		t.Fatalf("the shared container's mode is %q, holder %s", s.HostConfig.NetworkMode, h.ID)
	}
	// Both started in order: nothing to do.
	f.mu.Lock()
	f.startedAt[h.ID], f.startedAt[s.ID] = "2026-12-28T10:00:00Z", "2026-12-28T10:00:01Z"
	f.mu.Unlock()
	if _, err := d.Apply(ctx, nsPair()); err != nil {
		t.Fatal(err)
	}
	if nh, ns := made(); nh != 1 || ns != 1 {
		t.Fatalf("an unchanged apply made %d holders and %d shared", nh, ns)
	}
	// The holder restarted by Docker since: the other is made anew.
	f.mu.Lock()
	f.startedAt[h.ID] = "2026-12-28T10:05:00Z"
	f.mu.Unlock()
	if _, err := d.Apply(ctx, nsPair()); err != nil {
		t.Fatal(err)
	}
	if nh, ns := made(); nh != 1 || ns != 2 {
		t.Fatalf("after the holder restarted: %d holders and %d shared made, want 1 and 2", nh, ns)
	}
	// The holder made anew (its config changed): the other with it.
	a := nsPair()
	a.Containers[1].ConfigHash = "h-holder-2"
	a.Containers[1].Labels[resolve.LabelConfigHash] = "h-holder-2"
	if _, err := d.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	if nh, ns := made(); nh != 2 || ns != 3 {
		t.Fatalf("after the holder was replaced: %d holders and %d shared made, want 2 and 3", nh, ns)
	}
	h, s = ids()
	if s.HostConfig.NetworkMode != "container:"+h.ID {
		t.Errorf("the shared container is in %q, the holder is %s", s.HostConfig.NetworkMode, h.ID)
	}
	// One left in a namespace that is no holder's: made anew.
	f.mu.Lock()
	for i := range f.containers {
		if containerName(f.containers[i]) == "sg-shared" {
			f.containers[i].HostConfig.NetworkMode = "container:gone"
		}
	}
	f.startedAt[h.ID], f.startedAt[s.ID] = "2026-12-28T11:00:00Z", "2026-12-28T11:00:01Z"
	f.mu.Unlock()
	if _, err := d.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	if nh, ns := made(); nh != 2 || ns != 4 {
		t.Fatalf("a shared container in another namespace: %d holders and %d shared made, want 2 and 4", nh, ns)
	}
}

// A start of a container another shares the namespace of (Docker's restart
// policy, or a hand) wakes the agent, whose apply then makes the other
// anew: it would otherwise serve nothing until the next assignment. A
// start of any other container, or a holder's die, wakes nothing.
func TestHolderStartWakes(t *testing.T) {
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		if r.Method != http.MethodGet || p != "/events" {
			return false
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		ev := func(action, name string) {
			b, _ := json.Marshal(map[string]any{"Type": "container", "Action": action,
				"Actor": map[string]any{"ID": "c-" + name, "Attributes": map[string]string{resolve.LabelManaged: "true", "name": name}}})
			w.Write(append(b, '\n'))
		}
		ev("die", "sg-holder")
		ev("start", "sg-shared")
		ev("start", "sg-other")
		ev("restart", "sg-holder")
		return true
	})
	d := newDriver(cli, t.TempDir())
	d.noteHolders(nsPair().Containers, nil)
	wakes := func() int {
		n := 0
		for {
			select {
			case <-d.Wake():
				n++
			default:
				return n
			}
		}
	}
	d.Watch(context.Background(), func() {})
	if n := wakes(); n != 1 {
		t.Errorf("%d wakes for a holder's restart, want 1", n)
	}
	d.noteHolders(nil, nil)
	d.Watch(context.Background(), func() {})
	if n := wakes(); n != 0 {
		t.Errorf("%d wakes once no container shares a namespace", n)
	}
}

// A holder is never rolled, even with a health check: its replacement
// would start under another name, and the container sharing its namespace
// would follow the old one.
func TestHolderNeverRolls(t *testing.T) {
	ctx := context.Background()
	f := nsFake()
	d := nsDriver(t, f)
	a := nsPair()
	a.Containers[1].Health = &model.Health{Cmd: []string{"CMD", "true"}, Interval: time.Second}
	if _, err := d.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	a = nsPair()
	a.Containers[1].Health = &model.Health{Cmd: []string{"CMD", "true"}, Interval: time.Second}
	a.Containers[1].ConfigHash = "h-holder-2"
	a.Containers[1].Labels[resolve.LabelConfigHash] = "h-holder-2"
	if _, err := d.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.created {
		if c.Name != "sg-holder" && c.Name != "sg-shared" {
			t.Errorf("made %s: a holder rolled", c.Name)
		}
	}
}

// A kernel without IPv6 has no /proc/sys/net/ipv6: Docker could not set an
// IPv6 sysctl there, and the container would never start. There the
// IPv6 ones are left out (no IPv6, no IPv6 route), the others kept.
func TestSysctlsWithoutIPv6(t *testing.T) {
	for _, v6 := range []bool{true, false} {
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "sys", "net", "ipv4"), 0o755)
		if v6 {
			os.MkdirAll(filepath.Join(root, "sys", "net", "ipv6"), 0o755)
		}
		f := nsFake()
		d := nsDriver(t, f)
		d.RouteRoot = d.ProcRoot
		d.ProcRoot = root
		if _, err := d.Apply(context.Background(), nsPair()); err != nil {
			t.Fatal(err)
		}
		want := maps.Clone(nsSysctls)
		if !v6 {
			want = map[string]string{"net.ipv4.ip_forward": "0"}
		}
		if got := createdNamed(f, "sg-holder")[0].HostConfig.Sysctls; !maps.Equal(got, want) {
			t.Errorf("IPv6 %v: the holder's sysctls %v, want %v", v6, got, want)
		}
	}
}

// heldWord is rep.Held's reason of name, up to its first colon: the
// fixed word the server says it by.
func heldWord(rep runtime.Report, name string) string {
	w, _, _ := strings.Cut(rep.Held[name], ":")
	return w
}

// On an engine before API 1.48 (Docker 28), which ignores gw-priority, a
// holder with a gateway network and what shares its namespace are neither
// made nor started, and are said so (tailnet-engine-too-old); an existing
// pair is taken away. Every other container of the assignment is applied:
// the platform's and the apps'.
func TestPairNeedsAnEngineThatKeepsItsGateway(t *testing.T) {
	ctx := context.Background()
	withOthers := func() *model.Assignment {
		a := nsPair()
		a.Containers = append(a.Containers,
			model.Container{Name: "sg-edgecaddy", Image: "caddy:2", ConfigHash: "h-c", Networks: []string{"sg-egress"},
				Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "_platform",
					resolve.LabelService: "caddy", resolve.LabelConfigHash: "h-c"}},
			model.Container{Name: "sg-aa-shop-web", Image: "shop:1", ConfigHash: "h-w", Networks: []string{"sg-aa-shop-default"},
				Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "shop",
					resolve.LabelService: "web", resolve.LabelConfigHash: "h-w"}})
		return a
	}
	f := nsFake()
	if _, err := nsDriver(t, f).Apply(ctx, withOthers()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.api = "1.47"
	f.mu.Unlock()
	d := nsDriver(t, f) // a client of its own: the version is negotiated anew
	rep, err := d.Apply(ctx, withOthers())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"sg-holder", "sg-shared"} {
		if w := heldWord(rep, n); w != "tailnet-engine-too-old" {
			t.Errorf("%s held as %q", n, rep.Held[n])
		}
	}
	if len(rep.Held) != 2 {
		t.Errorf("held %v", rep.Held)
	}
	f.mu.Lock()
	var names []string
	for _, c := range f.containers {
		names = append(names, containerName(c))
	}
	f.mu.Unlock()
	slices.Sort(names)
	if !slices.Equal(names, []string{"sg-aa-shop-web", "sg-edgecaddy"}) {
		t.Errorf("on the old engine: %v, want the pair taken away and the others kept", names)
	}
	// A fresh node on the old engine never makes the pair.
	g := nsFake()
	g.api = "1.47"
	if _, err := nsDriver(t, g).Apply(ctx, withOthers()); err != nil {
		t.Fatal(err)
	}
	if h, s := createdNamed(g, "sg-holder"), createdNamed(g, "sg-shared"); len(h)+len(s) != 0 {
		t.Errorf("made the pair on an engine before 1.48")
	}
}

// As its turn ends, and after the apply for one no turn applied, the
// holder's default routes are read from the host (never through the
// container): one, IPv4 or IPv6, through any network but its gateway
// network stops the pair, said so (tailnet-route-unsafe), and the pair is
// not made again until its config or its networks change, an agent restart
// included. Routes that can't be read stop it too (tailnet-route-unread),
// tried again after routeRetry.
func TestPairStoppedWhenARouteLeavesItsGateway(t *testing.T) {
	ctx := context.Background()
	appGW := nsGateways["sg-aa-shop-default"]
	cases := map[string]struct {
		v4, v6 string
		word   string
	}{
		"IPv4 through an app network": {procRoute(appGW), procRoute6NoDefault, "tailnet-route-unsafe"},
		"IPv6 through an app network": {procRoute(nsGateways["sg-egress"]),
			"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd000249000200000000000000000001 00000400 00000001 00000000 00000003     eth1\n" + procRoute6NoDefault,
			"tailnet-route-unsafe"},
		"routes that can't be read": {"", "", "tailnet-route-unread"},
		// Docker in a pid namespace of its own: the pid it names is another
		// process on the host, whose table this is (fail closed, said so).
		"another process's namespace": {procRoute(appGW), procRoute6NoDefault, "tailnet-route-foreign"},
		"a table too large to read":   {procRoute(nsGateways["sg-egress"]) + strings.Repeat("\n", maxRouteFile), procRoute6NoDefault, "tailnet-route-unread"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := nsFake()
			d := nsDriver(t, f)
			d.RecordFile = filepath.Join(t.TempDir(), "record.json")
			nsRoutes(t, d, tc.v4, tc.v6)
			if tc.word == "tailnet-route-foreign" {
				other := filepath.Join(t.TempDir(), "sandbox")
				if err := os.WriteFile(other, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				f.sandboxKey = other
			}
			rep, err := d.Apply(ctx, nsPair())
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"sg-holder", "sg-shared"} {
				if w := heldWord(rep, n); w != tc.word {
					t.Errorf("%s held as %q", n, rep.Held[n])
				}
			}
			running := func() []string {
				f.mu.Lock()
				defer f.mu.Unlock()
				var out []string
				for _, c := range f.containers {
					if c.State == container.StateRunning {
						out = append(out, containerName(c))
					}
				}
				return out
			}
			if r := running(); len(r) != 0 {
				t.Errorf("still running: %v", r)
			}
			// Applied again, as its stop wakes nothing and a tick may: the
			// pair is not started again, by this agent or (an unsafe route)
			// by one started anew on the same record.
			before := len(f.created)
			rep, err = d.Apply(ctx, nsPair())
			if err != nil {
				t.Fatal(err)
			}
			if r := running(); len(r) != 0 || len(f.created) != before || heldWord(rep, "sg-holder") != tc.word {
				t.Errorf("applied again: running %v, %d made, held %v", r, len(f.created)-before, rep.Held)
			}
			if tc.word == "tailnet-route-unsafe" {
				again := nsDriver(t, f)
				again.ProcRoot, again.RecordFile = d.ProcRoot, d.RecordFile
				if rep, err = again.Apply(ctx, nsPair()); err != nil || heldWord(rep, "sg-holder") != tc.word || len(f.created) != before {
					t.Errorf("after a restart: %v, held %v, %d made", err, rep.Held, len(f.created)-before)
				}
			}
			nsRoutes(t, d, procRoute(nsGateways["sg-egress"]), procRoute6NoDefault)
			f.mu.Lock()
			f.sandboxKey = filepath.Join(d.ProcRoot, strconv.Itoa(nsPID), "ns", "net")
			f.mu.Unlock()
			a := nsPair()
			if tc.word == "tailnet-route-unsafe" {
				// Its networks change: it is tried again.
				a.Containers[1].Networks = []string{"sg-egress"}
			} else {
				// A minute on: it is tried again.
				d.mu.Lock()
				for n := range d.routeUnread {
					d.routeUnread[n] = time.Now().Add(-time.Second)
				}
				d.mu.Unlock()
			}
			if rep, err = d.Apply(ctx, a); err != nil || len(rep.Held) != 0 {
				t.Fatalf("tried again: %v, held %v", err, rep.Held)
			}
			if r := running(); len(r) != 2 {
				t.Errorf("tried again, running %v", r)
			}
		})
	}
}

// The holder is checked as its own turn ends, while another app's turn
// still waits (here for a dependency whose state does not come): an unsafe
// route is not left up for the whole apply.
func TestPairCheckedAsItsTurnEnds(t *testing.T) {
	f := nsFake()
	d := nsDriver(t, f)
	nsRoutes(t, d, procRoute(nsGateways["sg-aa-shop-default"]), procRoute6NoDefault)
	a := nsPair()
	labels := func(svc string) map[string]string {
		return map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "shop",
			resolve.LabelService: svc, resolve.LabelConfigHash: "h-" + svc}
	}
	a.Containers = append(a.Containers,
		model.Container{Name: "sg-aa-shop-db", Image: "db:1", ConfigHash: "h-db", Labels: labels("db"), Networks: []string{"sg-aa-shop-default"}},
		model.Container{Name: "sg-aa-shop-web", Image: "web:1", ConfigHash: "h-web", Labels: labels("web"), Networks: []string{"sg-aa-shop-default"},
			DependsOn: []string{"sg-aa-shop-db"}})
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free) // a failed wait never leaves the apply waiting
	f.mu.Lock()
	f.inspectHold = map[string]chan struct{}{"sg-aa-shop-db": release}
	f.mu.Unlock()
	done := make(chan runtime.Report, 1)
	go func() {
		rep, err := d.Apply(context.Background(), a)
		if err != nil {
			t.Error(err)
		}
		done <- rep
	}()
	stopped := func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.changes {
			if strings.HasPrefix(c, "POST /containers/sg-holder/stop") {
				return true
			}
		}
		return false
	}
	testwait.For(t, "the holder stopped while the shop's turn waits", stopped)
	select {
	case <-done:
		t.Error("the apply ended before the holder was stopped")
	default:
	}
	free()
	if rep := <-done; heldWord(rep, "sg-holder") != "tailnet-route-unsafe" || heldWord(rep, "sg-shared") != "tailnet-route-unsafe" {
		t.Errorf("held %v", rep.Held)
	}
}

// The routes are never read through the container: nothing is run in it.
func TestRoutesReadFromTheHost(t *testing.T) {
	f := nsFake()
	f.execOut = func(string, []string) (string, int) {
		t.Error("a command was run in the holder")
		return "", 1
	}
	d := nsDriver(t, f)
	if rep, err := d.Apply(context.Background(), nsPair()); err != nil || len(rep.Held) != 0 {
		t.Fatalf("%v, held %v", err, rep.Held)
	}
}

// A holder put back after a failed update starts under its own id, whatever
// name it has then: that start wakes the agent too.
func TestHolderStartWakesUnderAnotherName(t *testing.T) {
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		if r.Method != http.MethodGet || p != "/events" {
			return false
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		b, _ := json.Marshal(map[string]any{"Type": "container", "Action": "start",
			"Actor": map[string]any{"ID": "h-1", "Attributes": map[string]string{resolve.LabelManaged: "true", "name": "sg-holder-old-1a2b"}}})
		w.Write(append(b, '\n'))
		return true
	})
	d := newDriver(cli, t.TempDir())
	d.noteHolders(nsPair().Containers, map[string]container.Summary{"sg-holder": {ID: "h-1"}})
	d.Watch(context.Background(), func() {})
	select {
	case <-d.Wake():
	default:
		t.Error("the holder's start under another name woke nothing")
	}
}
