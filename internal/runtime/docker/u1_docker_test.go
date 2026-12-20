//go:build docker

package docker

import (
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// The design's rule, agent side: an upgrade (a new build version, the same
// deployments), an agent restart and a new app on its own network restart
// no other container. The box's Caddy joins the new app's network live.
func TestUpgradeRestartAndNewAppKeepContainers(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 30 * time.Second
	edge, _ := e.edgeSpec("edge")
	n1, n2 := e.name("n1"), e.name("n2")
	netSpec := func(n, kind string) model.NetworkSpec {
		return model.NetworkSpec{Name: n, Labels: e.labels(resolve.LabelNetwork, kind)}
	}
	build := func(c model.Container, v int) model.Container {
		c.Labels = maps.Clone(c.Labels)
		c.Labels[resolve.LabelBuildVersion] = strconv.Itoa(v)
		c.BuildVersion = v
		return c
	}

	// A: app1's web (health-checked) on n1, and a caddy-like platform
	// container on its edge network (listed first: the network it is
	// created on) and n1. Build 1, deployment dep1.
	web := e.web("hweb")
	web.Networks, web.Aliases = []string{n1}, []string{"web"}
	web.Health = &model.Health{Cmd: wgetHealth, Interval: time.Second, Timeout: 2 * time.Second, Retries: 2}
	web.Update = "start-first"
	caddyLabels := e.labels(resolve.LabelService, "caddy")
	caddyLabels[resolve.LabelApp] = resolve.PlatformApp
	caddy := model.Container{
		Name: e.name("caddy"), Image: nginxImage, Networks: []string{edge.Name, n1}, Aliases: []string{"caddy"},
		Labels: caddyLabels, CPUs: 0.25, MemoryMB: 32, ConfigHash: "hcaddy",
	}
	assign := func(v int, cs ...model.Container) *model.Assignment {
		a := &model.Assignment{Networks: []model.NetworkSpec{edge, netSpec(n1, "n1")}}
		for _, c := range cs {
			a.Containers = append(a.Containers, build(c, v))
		}
		return a
	}
	a := assign(1, web, caddy)
	if rep, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatalf("apply A: %v (events %q)", err, rep.Events)
	}
	ids := map[string]string{web.Name: e.inspect(web.Name).ID, caddy.Name: e.inspect(caddy.Name).ID}
	keep := func(step string) {
		t.Helper()
		for name, id := range ids {
			ci := e.inspect(name)
			if ci.ID != id || !ci.State.Running {
				t.Errorf("%s: %s recreated or stopped: id changed=%v running=%v", step, name, ci.ID != id, ci.State.Running)
			}
		}
	}
	noContainerEvent := func(step string, events []string) {
		t.Helper()
		for _, ev := range events {
			if strings.Contains(ev, "container") {
				t.Errorf("%s: event %q", step, ev)
			}
		}
	}

	// 1. An upgrade: build 2, same deployments. Nothing happens.
	a2 := assign(2, web, caddy)
	rep, err := e.d.Apply(e.ctx, a2)
	if err != nil {
		t.Fatalf("apply A2: %v (events %q)", err, rep.Events)
	}
	noContainerEvent("A2", rep.Events)
	keep("A2")

	// 2. The agent restarts (a new Driver, nothing in memory) and applies
	// A2 again. Nothing happens.
	d2, err := New(e.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d2.cli.Close() })
	d2.Selector, d2.HealthWait, d2.AuthFile = e.d.Selector, e.d.HealthWait, e.d.AuthFile
	d2.imageLabels, d2.RecordFile = nil, e.d.RecordFile
	rep, err = d2.Apply(e.ctx, a2)
	if err != nil {
		t.Fatalf("apply A2 after a restart: %v (events %q)", err, rep.Events)
	}
	noContainerEvent("restart", rep.Events)
	keep("restart")

	// 3. A new app on its own network n2: caddy gains n2 with its hash
	// unchanged and joins it live; web is untouched.
	app2 := e.web("happ2")
	app2.Name, app2.Networks, app2.Aliases = e.name("app2"), []string{n2}, []string{"app2"}
	app2.Labels = maps.Clone(app2.Labels)
	app2.Labels[resolve.LabelApp] = "t" + e.id + "-2"
	caddy3 := caddy
	caddy3.Networks = []string{edge.Name, n1, n2}
	a3 := assign(2, web, caddy3, app2)
	a3.Networks = append(a3.Networks, netSpec(n2, "n2"))
	rep, err = d2.Apply(e.ctx, a3)
	if err != nil {
		t.Fatalf("apply A3: %v (events %q)", err, rep.Events)
	}
	t.Logf("A3 events: %q", rep.Events)
	keep("A3")
	if ep := e.inspect(caddy.Name).NetworkSettings.Networks[n2]; ep == nil || !containsStr(ep.Aliases, "caddy") {
		t.Errorf("caddy's endpoint on %s: %+v", n2, ep)
	}
	if !hasEvent(rep.Events, "connected container "+caddy.Name+" to network "+n2) {
		t.Errorf("no connected event: %q", rep.Events)
	}
	for _, ev := range rep.Events {
		if strings.Contains(ev, web.Name) || (strings.Contains(ev, caddy.Name) && !strings.HasPrefix(ev, "connected container ")) {
			t.Errorf("A3: event %q", ev)
		}
	}
	if !e.inspect(app2.Name).State.Running {
		t.Error("app2 not running")
	}
}
