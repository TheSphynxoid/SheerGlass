package docker

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// running is the containers f lists whose name begins with prefix, by name,
// with whether each runs.
func (f *fakeEngine) named(prefix string) map[string]container.ContainerState {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]container.ContainerState{}
	for _, c := range f.containers {
		if n := containerName(c); strings.HasPrefix(n, prefix) {
			out[n] = c.State
		}
	}
	return out
}

// An agent that dies at any step of a stop-first update finds its old
// container again: the next apply (a new driver on the same record, as a
// restarted agent) settles it before anything else, then applies. Never
// are two of the service running, and the old one is removed only once the
// new one runs.
func TestStopFirstUpdateSurvivesACrashAtEveryStep(t *testing.T) {
	for _, step := range []string{"recorded", "stopped", "renamed", "started", "removed"} {
		t.Run(step, func(t *testing.T) {
			root := t.TempDir()
			shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
			shop.Labels = mapsClone(shop.Labels)
			shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
			f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
				networks: []network.Inspect{holdNet("erin", "shop", ",")}}
			a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
			d := newDriver(f.client(t), root)
			d.RecordFile = filepath.Join(root, "containers.json")
			d.crashHook = func(s string) bool { return s == step }
			d.Apply(context.Background(), a)

			// The agent restarts.
			d2 := newDriver(f.client(t), root)
			d2.RecordFile = d.RecordFile
			if len(d2.asides()) == 0 && step != "removed" {
				t.Fatalf("the update under way is not in the record")
			}
			if _, err := d2.Apply(context.Background(), a); err != nil {
				t.Fatalf("apply after the crash: %v", err)
			}
			got := f.named(shop.Name)
			if len(got) != 1 || got[shop.Name] != container.StateRunning {
				t.Fatalf("after the crash at %s: %v, want %s alone, running", step, got, shop.Name)
			}
			if id, _ := f.stateOf(shop.Name); id == shopRunning.ID {
				t.Errorf("the update was not made after the crash at %s", step)
			}
			if r := d2.asides(); len(r) != 0 {
				t.Errorf("record left: %+v", r)
			}
		})
	}
}

// A new container that never got ready when the agent died: it is
// removed first, then the old one takes the name back and runs, and the
// update is not tried again for that deploy.
func TestCrashedUpdateWithAnUnreadyNewOnePutsTheOldBack(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Labels[resolve.LabelDeployment] = "d1"
	shop.Health = &model.Health{Cmd: []string{"false"}, Interval: time.Second, Retries: 1}
	shop.Update = model.UpdateStopFirst
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks:     []network.Inspect{holdNet("erin", "shop", ",")},
		neverHealthy: map[string]bool{shop.Name: true}}
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	d := newDriver(f.client(t), root)
	d.RecordFile = filepath.Join(root, "containers.json")
	d.crashHook = func(s string) bool { return s == "started" }
	d.Apply(context.Background(), a)

	d2 := newDriver(f.client(t), root)
	d2.RecordFile = d.RecordFile
	n := len(f.changed())
	rep, err := d2.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply after the crash: %v", err)
	}
	if id, st := f.stateOf(shop.Name); id != shopRunning.ID || st != container.StateRunning {
		t.Fatalf("%s is %s %q, want the old container running", shop.Name, id, st)
	}
	if got := f.named(shop.Name); len(got) != 1 {
		t.Errorf("containers %v, want the old one alone", got)
	}
	changes := f.changed()[n:]
	del := slices.IndexFunc(changes, func(c string) bool { return strings.HasPrefix(c, "DELETE /containers/new-") })
	start := slices.Index(changes, "POST /containers/"+shopRunning.ID+"/start")
	if del < 0 || start < 0 || start < del {
		t.Errorf("changes %v: the new container must go before the old one starts", changes)
	}
	if slices.ContainsFunc(changes, func(c string) bool { return c == "POST /containers/create" }) {
		t.Errorf("the update was tried again for the same deploy: %v", changes)
	}
	if rep.Held[shop.Name] == "" {
		t.Errorf("the app is not held: %q", rep.Held)
	}
}
