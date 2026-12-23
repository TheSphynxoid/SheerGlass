package docker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// stateOf is the id and state of the container f lists under name.
func (f *fakeEngine) stateOf(name string) (id string, state container.ContainerState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.containers {
		if containerName(c) == name {
			return c.ID, c.State
		}
	}
	return "", ""
}

// Two organisations on one node: erin's new app has an entrypoint that
// isn't there, acme's deploy is applied all the same. erin's app is held
// with the reason, and keeps nothing of the container that can't start.
func TestContainerThatCannotStartHoldsOnlyItsApp(t *testing.T) {
	shop, _ := holdApp("erin", "shop", "web", "shop:1")
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	crm.Labels = mapsClone(crm.Labels)
	crm.ConfigHash, crm.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{crmRunning},
		networks:   []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")},
		startFails: map[string]bool{shop.Name: true}}
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{shop, crm},
	}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if id, st := f.stateOf(crm.Name); st != container.StateRunning || id == crmRunning.ID {
		t.Errorf("acme's crm is %q (%s), want its new container running", st, id)
	}
	if id, _ := f.stateOf(shop.Name); id != "" {
		t.Errorf("erin's container that can't start is kept (%s)", id)
	}
	if why := rep.Held[shop.Name]; !strings.HasPrefix(why, "container sg-erin-shop-web: start: ") || !strings.Contains(why, "/app/strat.sh") || len(rep.Held) != 1 {
		t.Errorf("held %q", rep.Held)
	}
}

// A stop-first replace whose new container can't start puts the old one
// back, running under its name; the node does not try it again (stopping
// it each time) until a new deploy, and holds the app at once meanwhile.
func TestStopFirstReplaceThatFailsPutsTheOldBack(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-typo", "h-typo"
	shop.Labels[resolve.LabelDeployment] = "d1"
	crm, _ := holdApp("acme", "crm", "web", "crm:1")
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks:   []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")},
		startFails: map[string]bool{shop.Name: true}}
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{shop, crm},
	}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if id, st := f.stateOf(shop.Name); id != shopRunning.ID || st != container.StateRunning {
		t.Errorf("erin's shop is %s %q, want its old container %s running", id, st, shopRunning.ID)
	}
	if why := rep.Held[shop.Name]; !strings.Contains(why, "the old container was started again") {
		t.Errorf("held %q", rep.Held)
	}
	if _, st := f.stateOf(crm.Name); st != container.StateRunning {
		t.Errorf("acme's crm is %q", st)
	}
	// Applied again (another organisation's deploy, the agent's retry):
	// the running container is not stopped again.
	n := len(f.changed())
	rep, err = d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply again: %v", err)
	}
	for _, c := range f.changed()[n:] {
		if strings.Contains(c, shopRunning.ID) || strings.Contains(c, "create") {
			t.Errorf("applied again, it changed %q", c)
		}
	}
	if _, ok := rep.Held[shop.Name]; !ok {
		t.Errorf("applied again, the app is not held: %q", rep.Held)
	}
	// A new deploy tries again.
	shop.Labels = mapsClone(shop.Labels)
	shop.Labels[resolve.LabelDeployment] = "d2"
	a.Containers = []model.Container{shop, crm}
	n = len(f.changed())
	if _, err := d.Apply(context.Background(), a); err != nil {
		t.Fatalf("apply a new deploy: %v", err)
	}
	if !slices.ContainsFunc(f.changed()[n:], func(c string) bool { return strings.Contains(c, "/containers/create") }) {
		t.Errorf("a new deploy did not try again: %v", f.changed()[n:])
	}
	if id, st := f.stateOf(shop.Name); id != shopRunning.ID || st != container.StateRunning {
		t.Errorf("erin's shop is %s %q after the new deploy, want its old container running", id, st)
	}
}

func mapsClone(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// A dependency that never gets healthy holds its app back, and the other
// app is applied while it waits: never after its wait.
func TestDependencyThatNeverGetsReadyDelaysNoOtherApp(t *testing.T) {
	db, _ := holdApp("erin", "shop", "db", "db:1")
	db.Health = &model.Health{Cmd: []string{"false"}, Interval: time.Second, Retries: 1}
	web, _ := holdApp("erin", "shop", "web", "shop:1")
	web.DependsOn = []string{db.Name}
	crm, _ := holdApp("acme", "crm", "web", "crm:1")
	f := &fakeEngine{images: true, live: true,
		networks:     []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")},
		neverHealthy: map[string]bool{db.Name: true}}
	d := newDriver(f.client(t), t.TempDir())
	fake := clock.NewFake(time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC))
	d.Clock = fake
	d.HealthWait, d.PollEvery = 2*time.Minute, time.Second
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{db, web, crm},
	}
	type result struct {
		held map[string]string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		rep, err := d.Apply(context.Background(), a)
		done <- result{rep.Held, err}
	}()
	// No time passes: acme's container runs while erin's web waits.
	testwait.For(t, "acme's crm running", func() bool {
		_, st := f.stateOf(crm.Name)
		return st == container.StateRunning
	})
	select {
	case r := <-done:
		t.Fatalf("the apply ended before erin's wait did: %+v", r)
	default:
	}
	// Its wait, by the driver's clock, then ends at HealthWait.
	var r result
	testwait.For(t, "the end of erin's wait", func() bool {
		fake.Advance(5 * time.Second)
		select {
		case r = <-done:
			return true
		default:
			return false
		}
	})
	if r.err != nil {
		t.Fatalf("apply: %v", r.err)
	}
	if why := r.held[web.Name]; !strings.Contains(why, "dependency sg-erin-shop-db not ready after 2m0s") {
		t.Errorf("held %q", r.held)
	}
	if id, _ := f.stateOf(web.Name); id != "" {
		t.Errorf("erin's web was made though its dependency never got ready")
	}
}

// An app held in its turn keeps its routes as they were before the apply:
// erin's shop moved to port 8080 and can't start, so it runs on, put back,
// on port 80, and Caddy sends it there; acme's crm gets its new route.
func TestAppHeldInItsTurnKeepsItsRoute(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	caddy, caddyRunning, m := caddyOn(t, root, "caddy:2",
		[]ingress.Route{{Domain: "shop.example.net", Upstream: shop.Name + ":8080"}, {Domain: "crm.example.net", Upstream: crm.Name + ":9000"}},
		[]ingress.Route{{Domain: "shop.example.net", Upstream: shop.Name + ":80"}, {Domain: "crm.example.net", Upstream: crm.Name + ":80"}})
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, crmRunning, caddyRunning},
		networks:   []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")},
		mounts:     map[string][]mount.Mount{caddyRunning.ID: {m}},
		startFails: map[string]bool{shop.Name: true}}
	d := newDriver(f.client(t), root)
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{shop, crm, caddy},
	}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if rep.Held[shop.Name] == "" {
		t.Fatalf("held %q", rep.Held)
	}
	if id, st := f.stateOf(shop.Name); id != shopRunning.ID || st != container.StateRunning {
		t.Errorf("erin's shop is %s %q, want its old container running", id, st)
	}
	got := routesOn(t, root)
	if got["shop.example.net"] != shop.Name+":80" || got["crm.example.net"] != crm.Name+":9000" {
		t.Errorf("routes %v: want the held shop on its old port, crm on its new one", got)
	}
}

// A stop-first update's new files go to a directory of the new
// container's own: the old container, started again when its replacement
// can't start, reads the files it ran with.
func TestPutBackContainerKeepsItsFiles(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Files = []model.File{{Path: "/etc/shop/shop.conf", Content: []byte("port 8080\n"), Mode: 0o644}}
	dir := filepath.Join(root, "platform", shop.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shop.conf"), []byte("port 80\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks:   []network.Inspect{holdNet("erin", "shop", ",")},
		mounts:     map[string][]mount.Mount{shopRunning.ID: {{Type: mount.TypeBind, Source: dir, Target: "/etc/shop"}}},
		startFails: map[string]bool{shop.Name: true}}
	d := newDriver(f.client(t), root)
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	rep, err := d.Apply(context.Background(), a)
	if err != nil || rep.Held[shop.Name] == "" {
		t.Fatalf("apply: %v, held %q", err, rep.Held)
	}
	if id, st := f.stateOf(shop.Name); id != shopRunning.ID || st != container.StateRunning {
		t.Errorf("erin's shop is %s %q, want its old container running", id, st)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "shop.conf")); err != nil || string(b) != "port 80\n" {
		t.Errorf("the old container's file is %q (%v), want what it ran with", b, err)
	}
	created := func() []client.ContainerCreateOptions {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.created)
	}()
	if len(created) != 1 || created[0].HostConfig == nil || !slices.ContainsFunc(created[0].HostConfig.Mounts, func(m mount.Mount) bool {
		return strings.HasPrefix(m.Source, dir+"@") && m.Target == "/etc/shop"
	}) {
		t.Errorf("the new container did not mount a directory of its own: %+v", created)
	}
}

// A dependency that gets ready after its dependent's wait ended: the next
// apply makes the dependent at once, without the 15 minutes a failure is
// otherwise remembered for.
func TestDependencyReadyLaterIsTriedAtOnce(t *testing.T) {
	db, _ := holdApp("erin", "shop", "db", "db:1")
	db.Health = &model.Health{Cmd: []string{"pg_isready"}, Interval: time.Second, Retries: 1}
	web, _ := holdApp("erin", "shop", "web", "shop:1")
	web.DependsOn = []string{db.Name}
	f := &fakeEngine{images: true, live: true,
		networks:     []network.Inspect{holdNet("erin", "shop", ",")},
		neverHealthy: map[string]bool{db.Name: true}}
	d := newDriver(f.client(t), t.TempDir())
	fake := clock.NewFake(time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC))
	d.Clock = fake
	d.HealthWait, d.PollEvery = 2*time.Minute, time.Second
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{db, web}}
	done := make(chan error, 1)
	go func() { _, err := d.Apply(context.Background(), a); done <- err }()
	testwait.For(t, "the end of web's wait", func() bool {
		fake.Advance(5 * time.Second)
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			return true
		default:
			return false
		}
	})
	if id, _ := f.stateOf(web.Name); id != "" {
		t.Fatal("web was made though its dependency was not ready")
	}
	// The database gets ready (a long init).
	f.mu.Lock()
	for i := range f.containers {
		if containerName(f.containers[i]) == db.Name {
			f.containers[i].Health.Status = container.Healthy
		}
	}
	f.mu.Unlock()
	rep, err := d.Apply(context.Background(), a)
	if err != nil || len(rep.Held) != 0 {
		t.Fatalf("apply once the database is ready: %v, held %q", err, rep.Held)
	}
	if _, st := f.stateOf(web.Name); st != container.StateRunning {
		t.Errorf("web is %q, want running", st)
	}
}
