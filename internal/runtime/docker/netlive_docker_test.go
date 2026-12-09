//go:build docker

package docker

import (
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/moby/moby/client"
)

// A kept container (same hash) joins and leaves networks live, as the
// box's Caddy does when an app comes or goes: it is never recreated, and a
// network it leaves is removed.
func TestNetworkJoinsLive(t *testing.T) {
	e := newEnv(t)
	n1, n2 := e.name("n1"), e.name("n2")
	caddy := model.Container{
		Name: e.name("caddy"), Image: nginxImage, Networks: []string{n1}, Aliases: []string{"caddy"},
		Labels: e.labels(resolve.LabelService, "caddy"), CPUs: 0.25, MemoryMB: 32, ConfigHash: "h",
	}
	spec := func(n, kind string) model.NetworkSpec {
		return model.NetworkSpec{Name: n, Labels: e.labels(resolve.LabelNetwork, kind)}
	}
	a := &model.Assignment{Containers: []model.Container{caddy}, Networks: []model.NetworkSpec{spec(n1, "n1")}}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	id := e.inspect(caddy.Name).ID

	// Joins n2 live.
	a.Containers[0].Networks = []string{n1, n2}
	a.Networks = []model.NetworkSpec{spec(n1, "n1"), spec(n2, "n2")}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply [n1 n2]: %v (events %q)", err, rep.Events)
	}
	t.Logf("join events: %q", rep.Events)
	ci := e.inspect(caddy.Name)
	if ci.ID != id || !ci.State.Running {
		t.Fatalf("container recreated or stopped joining n2: id changed=%v running=%v", ci.ID != id, ci.State.Running)
	}
	for _, n := range []string{n1, n2} {
		if ep := ci.NetworkSettings.Networks[n]; ep == nil || !containsStr(ep.Aliases, "caddy") {
			t.Errorf("endpoint on %s: %+v", n, ep)
		}
	}
	if !hasEvent(rep.Events, "connected container "+caddy.Name+" to network "+n2) {
		t.Errorf("no connected event: %q", rep.Events)
	}

	// Applied again: nothing to do, nothing joined twice.
	if rep, err := e.d.Apply(e.ctx, a); err != nil || len(rep.Events) != 0 {
		t.Fatalf("apply again: %v (events %q)", err, rep.Events)
	}

	// Leaves n2 live, and n2, now unused, is removed.
	a.Containers[0].Networks = []string{n1}
	a.Networks = []model.NetworkSpec{spec(n1, "n1")}
	rep, err = e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply [n1]: %v (events %q)", err, rep.Events)
	}
	t.Logf("leave events: %q", rep.Events)
	ci = e.inspect(caddy.Name)
	if ci.ID != id || !ci.State.Running {
		t.Fatalf("container recreated or stopped leaving n2: id changed=%v running=%v", ci.ID != id, ci.State.Running)
	}
	if _, on := ci.NetworkSettings.Networks[n2]; on {
		t.Errorf("still on %s", n2)
	}
	if !hasEvent(rep.Events, "disconnected container "+caddy.Name+" from network "+n2) {
		t.Errorf("no disconnected event: %q", rep.Events)
	}
	if !hasEvent(rep.Events, "removed network "+n2) {
		t.Errorf("no removed network event: %q", rep.Events)
	}
	for _, ev := range rep.Events {
		if strings.Contains(ev, "was not removed") {
			t.Errorf("event %q", ev)
		}
	}
}

// A container that leaves the network it was created on (its network
// mode) is recreated rather than synced: Docker could not start it again
// once that network is removed.
func TestLeavingFirstNetworkRecreates(t *testing.T) {
	e := newEnv(t)
	n1, n2 := e.name("n1"), e.name("n2")
	web := model.Container{
		Name: e.name("web"), Image: nginxImage, Networks: []string{n1}, Aliases: []string{"web"},
		Labels: e.labels(resolve.LabelService, "web"), CPUs: 0.25, MemoryMB: 32, ConfigHash: "h",
	}
	spec := func(n, kind string) model.NetworkSpec {
		return model.NetworkSpec{Name: n, Labels: e.labels(resolve.LabelNetwork, kind)}
	}
	a := &model.Assignment{Containers: []model.Container{web}, Networks: []model.NetworkSpec{spec(n1, "n1")}}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	id := e.inspect(web.Name).ID
	a.Containers[0].Networks = []string{n2}
	a.Networks = []model.NetworkSpec{spec(n2, "n2")}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply [n2]: %v (events %q)", err, rep.Events)
	}
	t.Logf("move events: %q", rep.Events)
	if !hasEvent(rep.Events, "removed network "+n1) {
		t.Errorf("no removed network event: %q", rep.Events)
	}
	if !hasEvent(rep.Events, "recreated container "+web.Name) {
		t.Errorf("no recreated event: %q", rep.Events)
	}
	id = e.inspect(web.Name).ID
	if _, err := e.d.cli.ContainerStop(e.ctx, web.Name, client.ContainerStopOptions{}); err != nil {
		t.Fatal(err)
	}
	if rep, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatalf("apply after stop: %v (events %q)", err, rep.Events)
	}
	ci := e.inspect(web.Name)
	if ci.ID != id || !ci.State.Running {
		t.Fatalf("id changed=%v running=%v", ci.ID != id, ci.State.Running)
	}
	if ep := ci.NetworkSettings.Networks[n2]; ep == nil || !containsStr(ep.Aliases, "web") || len(ci.NetworkSettings.Networks) != 1 {
		t.Errorf("networks %+v", ci.NetworkSettings.Networks)
	}
}

// A stopped container whose config did not change (actStart) joins the
// networks it lacks before it starts, then runs on them, the same one.
func TestStoppedContainerJoinsThenStarts(t *testing.T) {
	e := newEnv(t)
	n1, n2 := e.name("n1"), e.name("n2")
	web := model.Container{
		Name: e.name("web"), Image: nginxImage, Networks: []string{n1}, Aliases: []string{"web"},
		Labels: e.labels(resolve.LabelService, "web"), CPUs: 0.25, MemoryMB: 32, ConfigHash: "h",
	}
	spec := func(n, kind string) model.NetworkSpec {
		return model.NetworkSpec{Name: n, Labels: e.labels(resolve.LabelNetwork, kind)}
	}
	a := &model.Assignment{Containers: []model.Container{web}, Networks: []model.NetworkSpec{spec(n1, "n1")}}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	id := e.inspect(web.Name).ID
	if _, err := e.d.cli.ContainerStop(e.ctx, web.Name, client.ContainerStopOptions{}); err != nil {
		t.Fatal(err)
	}
	a.Containers[0].Networks = []string{n1, n2}
	a.Networks = []model.NetworkSpec{spec(n1, "n1"), spec(n2, "n2")}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply [n1 n2] to a stopped container: %v (events %q)", err, rep.Events)
	}
	t.Logf("events: %q", rep.Events)
	if !hasEvent(rep.Events, "connected container "+web.Name+" to network "+n2) ||
		!hasEvent(rep.Events, "started container "+web.Name) {
		t.Errorf("want a join then a start: %q", rep.Events)
	}
	ci := e.inspect(web.Name)
	if ci.ID != id || !ci.State.Running {
		t.Fatalf("id changed=%v running=%v", ci.ID != id, ci.State.Running)
	}
	for _, n := range []string{n1, n2} {
		if ep := ci.NetworkSettings.Networks[n]; ep == nil || !containsStr(ep.Aliases, "web") {
			t.Errorf("endpoint on %s: %+v", n, ep)
		}
	}
}
