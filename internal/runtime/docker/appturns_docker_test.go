//go:build docker

package docker

import (
	"maps"
	"net"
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

// On a real engine, two organisations on one node: erin's image has an
// entrypoint that isn't there, then a dependency that never gets healthy;
// acme's deploy is applied each time, while erin's app is held with the
// reason, and its running container is put back as it was.
func TestOneAppThatCannotStartHoldsOnlyItself(t *testing.T) {
	e := newEnv(t)
	// Far past testwait's ceiling: acme's deploy, seen within it, never
	// waited for erin's wait.
	e.d.HealthWait = time.Minute
	svc := func(org, app, name, hash string) model.Container {
		l := e.labels(resolve.LabelService, name)
		l[resolve.LabelOrg], l[resolve.LabelApp] = org, app+e.id
		return model.Container{Name: e.name(org + "-" + name), Image: plainImage, Cmd: []string{"sleep", "3600"},
			Labels: l, CPUs: 0.25, MemoryMB: 32, ConfigHash: hash, StopGrace: time.Second}
	}
	shop := svc("erin", "shop", "web", "s1")
	crm := svc("acme", "crm", "web", "c1")
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{shop, crm}}); err != nil {
		t.Fatal(err)
	}
	old := e.inspect(shop.Name).ID

	// A typo in erin's entrypoint: stop-first, the old one is put back.
	bad := shop
	bad.Labels = maps.Clone(shop.Labels)
	bad.Cmd, bad.ConfigHash = []string{"/app/strat.sh"}, "s2"
	crm2 := crm
	crm2.Env, crm2.ConfigHash = map[string]string{"MARK": "r1"}, "c2"
	rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{bad, crm2}})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if why := rep.Held[shop.Name]; !strings.HasPrefix(why, "container "+shop.Name+": start: ") || !strings.Contains(why, "the old container was started again") {
		t.Errorf("held %q", rep.Held)
	}
	if r := e.inspect(shop.Name); r.ID != old || !r.State.Running {
		t.Errorf("erin's shop is %s (running %v), want its old container %s running", r.ID, r.State.Running, old)
	}
	if r := e.inspect(crm.Name); !strings.Contains(strings.Join(r.Config.Env, " "), "MARK=r1") || !r.State.Running {
		t.Errorf("acme's deploy was not applied: %v", r.Config.Env)
	}

	// A dependency that never gets healthy: acme's next deploy runs while
	// erin's web waits for it.
	db := svc("erin", "shop", "db", "d1")
	db.Health = &model.Health{Cmd: []string{"false"}, Interval: time.Second, Timeout: 2 * time.Second, Retries: 1}
	web := shop
	web.DependsOn, web.ConfigHash = []string{db.Name}, "s3"
	crm3 := crm
	crm3.Env, crm3.ConfigHash = map[string]string{"MARK": "r2"}, "c3"
	type result struct {
		rep runtime.Report
		err error
	}
	done := make(chan result, 1)
	go func() {
		rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{db, web, crm3}})
		done <- result{rep, err}
	}()
	testwait.For(t, "acme's deploy applied", func() bool {
		r, err := e.d.cli.ContainerInspect(e.ctx, crm.Name, client.ContainerInspectOptions{})
		return err == nil && r.Container.State.Running && strings.Contains(strings.Join(r.Container.Config.Env, " "), "MARK=r2")
	})
	r := <-done
	if r.err != nil {
		t.Fatalf("apply: %v", r.err)
	}
	if why := r.rep.Held[web.Name]; !strings.Contains(why, "dependency "+db.Name+" not ready") {
		t.Errorf("held %q", r.rep.Held)
	}
	if c := e.inspect(web.Name); c.ID != old || c.State.Status != container.StateRunning {
		t.Errorf("erin's web is %s %s, want its old container running", c.ID, c.State.Status)
	}
}

// On a real engine: a network that isn't there yet is made at the first
// apply, though a container of another app that joins it (as Caddy joins an
// app's) waits for its image, from a registry that never answers; the app
// on it runs.
func TestNewNetworkMadeWhileAJoinerWaitsForItsImageLive(t *testing.T) {
	e := newEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // accepted, never answered
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	appNet := e.name("app")
	svc := func(org, app, name, image string, nets ...string) model.Container {
		l := e.labels(resolve.LabelService, name)
		l[resolve.LabelOrg], l[resolve.LabelApp] = org, app+e.id
		return model.Container{Name: e.name(org + "-" + name), Image: image, Cmd: []string{"sleep", "3600"},
			Labels: l, CPUs: 0.25, MemoryMB: 32, ConfigHash: "h1", StopGrace: time.Second, Networks: nets}
	}
	up := svc("erin", "shop", "up", plainImage, appNet)
	edge := svc("box", "edge", "caddy", ln.Addr().String()+"/sg-test-"+e.id+"/edge:1", appNet)
	rep, err := e.d.Apply(e.ctx, &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: appNet, Labels: e.labels(resolve.LabelNetwork, "app")}},
		Containers: []model.Container{up, edge},
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !runtime.Waits(rep.Held[edge.Name]) {
		t.Errorf("held %q, want %s waiting for its image", rep.Held, edge.Name)
	}
	if why, ok := rep.Held[up.Name]; ok {
		t.Errorf("%s held: %q", up.Name, why)
	}
	if _, err := e.d.cli.NetworkInspect(e.ctx, appNet, client.NetworkInspectOptions{}); err != nil {
		t.Errorf("network %s: %v", appNet, err)
	}
	if r := e.inspect(up.Name); !r.State.Running || r.NetworkSettings.Networks[appNet] == nil {
		t.Errorf("%s: running %v, on %s %v", up.Name, r.State.Running, appNet, r.NetworkSettings.Networks[appNet] != nil)
	}
}
