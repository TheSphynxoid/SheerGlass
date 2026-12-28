package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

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
		Sysctls: map[string]string{"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"}}
	shared := model.Container{Name: "sg-shared", Image: "caddy:2", ConfigHash: "h-shared", Labels: labels("shared", "h-shared"),
		NetworkOf: "sg-holder", DependsOn: []string{"sg-holder"}}
	return &model.Assignment{
		Containers: []model.Container{shared, holder},
		Networks:   []model.NetworkSpec{{Name: "sg-egress"}, {Name: "sg-aa-shop-default"}},
	}
}

func nsDriver(t *testing.T, f *fakeEngine) *Driver {
	t.Helper()
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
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
	f := &fakeEngine{images: true, live: true}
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
	hc := h[0].HostConfig
	if hc.Sysctls["net.ipv4.ip_forward"] != "0" || hc.Sysctls["net.ipv6.conf.all.forwarding"] != "0" || len(hc.Sysctls) != 2 {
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
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeEngine{images: true, live: true}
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
	f := &fakeEngine{images: true, live: true, startedAt: map[string]string{}}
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
	d.noteHolders(nsPair().Containers)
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
	d.noteHolders(nil)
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
	f := &fakeEngine{images: true, live: true}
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
