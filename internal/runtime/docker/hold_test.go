package docker

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// holdApp is one app's container on its own network: running (and how it
// is listed) when there is one.
func holdApp(org, app, svc, image string) (model.Container, container.Summary) {
	name := "sg-" + org + "-" + app + "-" + svc
	l := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app,
		resolve.LabelService: svc, resolve.LabelConfigHash: "h-" + name, resolve.LabelBuildVersion: "1"}
	c := model.Container{Name: name, Image: image, Labels: l, ConfigHash: "h-" + name, BuildVersion: 1,
		Networks: []string{"sg-" + org + "-" + app + "-default"}}
	s := summary(name, l, container.StateRunning)
	s.ImageID = "sha256:abc"
	return c, s
}

func holdNet(org, app, pinned string) network.Inspect {
	n := pinNet("sg-"+org+"-"+app+"-default", "net-"+org+"-"+app+"-0123456789", "", map[string]string{labelPinned: pinned})
	return network.Inspect{Network: n.Network}
}

// One app whose network pins a range the node uses is left as it was, its
// running container included, and says why; the node applies every other
// app all the same: acme's new service on the same node is made.
func TestRefusedPinHoldsOnlyItsApp(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	worker, _ := holdApp("acme", "crm", "worker", "crm:1")
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, crmRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")}}
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = node1
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks: []model.NetworkSpec{
			{Name: "sg-erin-shop-default", IPv4Subnet: "192.168.77.0/30"},
			{Name: "sg-acme-crm-default"},
		},
		Containers: []model.Container{shop, crm, worker},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, "erin") || strings.Contains(c, "/networks/create") {
			t.Errorf("changed %q: the held app is left as it was", c)
		}
	}
	if !slices.Contains(createdNames(f), worker.Name) {
		t.Errorf("acme's new service was not made: created %v", createdNames(f))
	}
	why := rep.Held[shop.Name]
	if !strings.HasPrefix(why, "container sg-erin-shop-web: network sg-erin-shop-default: pinned range 192.168.77.0/30 overlaps what the node uses") || len(rep.Held) != 1 {
		t.Errorf("held %q", rep.Held)
	}
	i := slices.IndexFunc(rep.Containers, func(o runtime.Observed) bool { return o.Name == shop.Name })
	if i < 0 || rep.Containers[i].Error != why || rep.Containers[i].State != string(container.StateRunning) {
		t.Errorf("the held container is reported %+v, want running with why", rep.Containers)
	}
	if !slices.Equal(rep.NetworkConflicts, []runtime.NetworkConflict{{Network: "sg-erin-shop-default", Range: "192.168.77.0/30"}}) {
		t.Errorf("conflicts %+v", rep.NetworkConflicts)
	}
}

// An image that can't be had holds back its own app alone, and the others'
// changes are made.
func TestUnpullableImageHoldsOnlyItsApp(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Image = "registry.invalid/x:1"
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	cache, _ := holdApp("erin", "shop", "cache", "valkey:8")
	crm, _ := holdApp("acme", "crm", "web", "crm:1")
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")}}
	f.imagesExcept = map[string]bool{"registry.invalid/x:1": true}
	f.pull = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "registry.invalid") {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"manifest unknown"}`))
			return
		}
		w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
	}
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{shop, cache, crm},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := createdNames(f); !slices.Equal(got, []string{crm.Name}) {
		t.Errorf("created %v, want acme's crm alone", got)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, "erin") {
			t.Errorf("changed %q: the held app is left as it was", c)
		}
	}
	if !strings.HasPrefix(rep.Held[shop.Name], "container sg-erin-shop-web: pull image registry.invalid/x:1") ||
		rep.Held[cache.Name] != "container sg-erin-shop-cache: "+heldSibling {
		t.Errorf("held %q", rep.Held)
	}
}

func createdNames(f *fakeEngine) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.created {
		out = append(out, c.Name)
	}
	return out
}

// A network to be made again (its pin changed) that a held app's running
// container is on is kept as it is for it, though the app's new spec no
// longer joins it; what else joins it waits with it, as it runs.
func TestHeldAppKeepsTheNetworkItRunsOn(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Image = "shop:typo"
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shopRunning.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{
		"sg-edge": {}, "sg-erin-shop-default": {}}}
	edgeUser, edgeRunning := holdApp("default", "_platform", "caddy", "caddy:2")
	edgeUser.Networks = []string{"sg-edge"}
	edgeRunning.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{"sg-edge": {}}}
	edge := pinNet("sg-edge", "net-edge-0123456789", "10.0.10.0/24", map[string]string{labelPinned: "10.0.10.0/24,"})
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, edgeRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ","), {Network: edge.Network}}}
	unpullable(f, "shop:typo")
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = node1
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-edge", IPv4Subnet: "10.0.20.0/24", Labels: map[string]string{resolve.LabelApp: ingress.PlatformApp}}},
		Containers: []model.Container{shop, edgeUser},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, "/networks/") || strings.Contains(c, shopRunning.ID) || strings.Contains(c, edgeRunning.ID) {
			t.Errorf("changed %q: the network and what runs on it are kept", c)
		}
	}
	if !strings.Contains(rep.Held[edgeUser.Name], "its network sg-edge is kept as it is, as an app held back runs on it") {
		t.Errorf("held %q", rep.Held)
	}
}

// Another organisation's app whose network the node refuses holds back that
// app alone: Caddy, which joins it, is applied all the same, off the network
// that is not made, and keeps the one the app has where it has one.
func TestRefusedAppNetworkHoldsNoPlatform(t *testing.T) {
	shop, _ := holdApp("erin", "shop", "web", "shop:1")
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	caddy, caddyRunning := holdApp("default", ingress.PlatformApp, "caddy", "caddy:2")
	caddy.Name = ingress.CaddyName
	caddyRunning.Names = []string{"/" + ingress.CaddyName}
	caddyRunning.ID = "id-" + ingress.CaddyName
	caddy.Networks = []string{"sg-erin-shop-default", "sg-acme-crm-default"}
	caddyRunning.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{"sg-acme-crm-default": {}}}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{crmRunning, caddyRunning},
		networks: []network.Inspect{holdNet("acme", "crm", ",")}}
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = node1
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks: []model.NetworkSpec{
			{Name: "sg-erin-shop-default", IPv4Subnet: "192.168.77.0/30", Labels: map[string]string{resolve.LabelApp: "shop"}},
			{Name: "sg-acme-crm-default", Labels: map[string]string{resolve.LabelApp: "crm"}},
		},
		Containers: []model.Container{shop, crm, caddy},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, held := rep.Held[caddy.Name]; held || rep.Held[shop.Name] == "" {
		t.Errorf("held %q: want erin's shop alone", rep.Held)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, caddyRunning.ID) || strings.Contains(c, "sg-erin-shop-default") {
			t.Errorf("changed %q: Caddy stays as it runs, off the refused network", c)
		}
	}
}

// An apply whose app's new image the node lacks returns at once: that app
// waits for it, left as it was and reported as not applied yet, its
// sibling with it; acme's new service is made meanwhile.
func TestAppWaitsForItsImage(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:2")
	shopDB, _ := holdApp("erin", "shop", "db", "postgres:17")
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	worker, _ := holdApp("acme", "crm", "worker", "crm:1")
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, crmRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")}}
	f.imagesExcept = map[string]bool{"shop:2": true}
	f.pull = func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	d := newDriver(f.client(t), t.TempDir())
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	d.Clock = clk
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{shop, shopDB, crm, worker},
	}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if want := runtime.WaitingPrefix + "container " + shop.Name + ": the image shop:2 is being pulled"; rep.Held[shop.Name] != want {
		t.Errorf("held %q, want %q", rep.Held[shop.Name], want)
	}
	if want := runtime.WaitingPrefix + "container " + shopDB.Name + ": " + waitingSibling; rep.Held[shopDB.Name] != want {
		t.Errorf("held %q, want %q", rep.Held[shopDB.Name], want)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, "erin") {
			t.Errorf("changed %q: the waiting app is left as it was", c)
		}
	}
	if !slices.Contains(createdNames(f), worker.Name) {
		t.Errorf("acme's new service was not made: created %v", createdNames(f))
	}
	// The pull ends given up: the next apply holds the app with why, failed.
	for {
		testwait.For(t, "the pull waits or ends", func() bool { return clk.Waiting() > 0 || len(d.jobs().wake) > 0 })
		if len(d.jobs().wake) > 0 {
			<-d.Wake()
			break
		}
		clk.Advance(pullCheckEvery)
	}
	if rep, err = d.Apply(context.Background(), a); err != nil || runtime.Waits(rep.Held[shop.Name]) ||
		!strings.Contains(rep.Held[shop.Name], "the pull made no progress") || !strings.Contains(rep.Held[shopDB.Name], heldSibling) {
		t.Errorf("after the pull: %v, held %q", err, rep.Held)
	}
}

// A network that isn't there yet is made though a container of another app
// that joins it (as Caddy joins an app's) waits for its image: the app on
// it is applied at once.
func TestNewNetworkMadeWhileAJoinerWaitsForItsImage(t *testing.T) {
	web, _ := holdApp("erin", "shop", "web", "busybox:1")
	edge, _ := holdApp("acme", "edge", "proxy", "registry.lan/edge:2")
	edge.Networks = append(edge.Networks, web.Networks...)
	f := &fakeEngine{images: true, live: true, imagesExcept: map[string]bool{"registry.lan/edge:2": true}}
	release := make(chan struct{})
	f.pull = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	cli := f.client(t)
	t.Cleanup(func() { close(release) }) // before the fake engine closes
	d := newDriver(cli, t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-edge-default"}},
		Containers: []model.Container{web, edge}}
	rep, err := d.Apply(context.Background(), a)
	if err != nil || !runtime.Waits(rep.Held[edge.Name]) {
		t.Fatalf("apply: %v, held %q; want %s waiting for its image", err, rep.Held, edge.Name)
	}
	if _, held := rep.Held[web.Name]; held {
		t.Errorf("%s held: %q", web.Name, rep.Held[web.Name])
	}
	if !slices.Contains(f.changed(), "POST /networks/create") {
		t.Errorf("changes %v, want the network made", f.changed())
	}
	if id, st := f.stateOf(web.Name); id == "" || st != container.StateRunning {
		t.Errorf("%s is %q %q, want it running", web.Name, id, st)
	}
}
