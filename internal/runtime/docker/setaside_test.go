package docker

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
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
	fake := clock.NewFake(time.Now())
	d2.Clock = fake
	// Still within its time: left as it is, the app waiting.
	if rep, err := d2.Apply(context.Background(), a); err != nil || !runtime.Waits(rep.Held[shop.Name]) {
		t.Fatalf("apply within the new container's time: %v, held %q", err, rep.Held)
	}
	fake.Advance(d2.asideWait(shop) + time.Second)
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
	if why := rep.Held[shop.Name]; why == "" || runtime.Waits(why) {
		t.Errorf("the app is not held as failed: %q", rep.Held)
	}
}

// probeAnswers is a probe client whose answers come from status, by call.
func probeAnswers(status func(n int) int) *http.Client {
	var calls atomic.Int32
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		code := status(int(calls.Add(1)))
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// httpChecked is erin's shop updated stop-first, its check the agent's
// HTTP probe (no Docker check), on an engine that gives containers an
// address.
func httpChecked(t *testing.T) (model.Container, container.Summary, *fakeEngine, *model.Assignment) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Labels[resolve.LabelDeployment] = "d1"
	shop.Update = model.UpdateStopFirst
	shop.Health = &model.Health{HTTPPath: "/up", Port: 80}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ",")}, netIP: netip.MustParseAddr("10.0.0.5")}
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	return shop, shopRunning, f, a
}

// A stop-first update whose check is the agent's own HTTP probe waits in
// its app's turn until the probe passes: the update is done when the apply
// is, and a later apply leaves it so.
func TestStopFirstUpdateWaitsForItsHTTPCheck(t *testing.T) {
	shop, shopRunning, f, a := httpChecked(t)
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 10*time.Minute, 10*time.Millisecond
	d.probe = probeAnswers(func(n int) int {
		if n < 4 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	})
	for i := range 2 {
		rep, err := d.Apply(context.Background(), a)
		if err != nil || len(rep.Held) != 0 {
			t.Fatalf("apply %d: %v, held %q", i, err, rep.Held)
		}
		if id, st := f.stateOf(shop.Name); id == shopRunning.ID || st != container.StateRunning {
			t.Fatalf("apply %d: %s is %s %q, want the new container running", i, shop.Name, id, st)
		}
		if got := f.named(shop.Name); len(got) != 1 {
			t.Errorf("apply %d: containers %v, want the new one alone", i, got)
		}
		if r := d.asides(); len(r) != 0 {
			t.Errorf("apply %d: record left: %+v", i, r)
		}
	}
}

// One whose probe never passes is undone in the same turn, at the bound a
// roll waits: the old container runs again, and the app is held with why.
func TestStopFirstUpdateNeverReadyIsUndoneInItsTurn(t *testing.T) {
	shop, shopRunning, f, a := httpChecked(t)
	d := newDriver(f.client(t), t.TempDir())
	fake := clock.NewFake(time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC))
	d.Clock = fake
	d.HealthWait, d.PollEvery = 2*time.Minute, time.Second
	d.probe = probeAnswers(func(int) int { return http.StatusServiceUnavailable })
	type result struct {
		held map[string]string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		rep, err := d.Apply(context.Background(), a)
		done <- result{rep.Held, err}
	}()
	var r result
	testwait.For(t, "the end of the update's wait", func() bool {
		fake.Advance(5 * time.Second)
		select {
		case r = <-done:
			return true
		default:
			return false
		}
	})
	if r.err != nil || !strings.Contains(r.held[shop.Name], "not healthy after") || !strings.Contains(r.held[shop.Name], "the old container was started again") {
		t.Fatalf("apply: %v, held %q", r.err, r.held)
	}
	if id, st := f.stateOf(shop.Name); id != shopRunning.ID || st != container.StateRunning {
		t.Errorf("%s is %s %q, want the old container running", shop.Name, id, st)
	}
	if got := f.named(shop.Name); len(got) != 1 {
		t.Errorf("containers %v, want the old one alone", got)
	}
	if rec := d.asides(); len(rec) != 0 {
		t.Errorf("record left: %+v", rec)
	}
}

// An agent died mid-update, and the app is then removed: the next apply
// removes both the new container and the old one set aside, and never
// starts the old one.
func TestRemovedAppsUnfinishedUpdateLeavesNothing(t *testing.T) {
	for _, step := range []string{"stopped", "renamed", "started"} {
		t.Run(step, func(t *testing.T) {
			root := t.TempDir()
			shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
			shop.Labels = mapsClone(shop.Labels)
			shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
			crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
			f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, crmRunning},
				networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")}}
			d := newDriver(f.client(t), root)
			d.RecordFile = filepath.Join(root, "containers.json")
			d.crashHook = func(s string) bool { return s == step }
			d.Apply(context.Background(), &model.Assignment{
				Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
				Containers: []model.Container{shop, crm}})

			d2 := newDriver(f.client(t), root)
			d2.RecordFile = d.RecordFile
			n := len(f.changed())
			if _, err := d2.Apply(context.Background(), &model.Assignment{
				Networks: []model.NetworkSpec{{Name: "sg-acme-crm-default"}}, Containers: []model.Container{crm}}); err != nil {
				t.Fatalf("apply without erin's app: %v", err)
			}
			if got := f.named("sg-erin-shop-web"); len(got) != 0 {
				t.Errorf("left %v", got)
			}
			for _, c := range f.changed()[n:] {
				if c == "POST /containers/"+shopRunning.ID+"/start" {
					t.Errorf("the old container of a removed app was started")
				}
			}
			if r := d2.asides(); len(r) != 0 {
				t.Errorf("record left: %+v", r)
			}
		})
	}
}

// After a crash mid-update, a new container whose check is the agent's
// HTTP probe is given its time, as in the update itself: not ready yet, it
// is left running and the old one stays aside; once its probe passes, the
// old one goes.
func TestCrashedUpdateWaitsForTheHTTPCheck(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning, f, a := httpChecked(t)
	d := newDriver(f.client(t), root)
	d.RecordFile = filepath.Join(root, "containers.json")
	d.crashHook = func(s string) bool { return s == "started" }
	d.Apply(context.Background(), a)

	var up atomic.Bool
	d2 := newDriver(f.client(t), root)
	d2.RecordFile = d.RecordFile
	d2.probe = probeAnswers(func(int) int {
		if up.Load() {
			return http.StatusOK
		}
		return http.StatusServiceUnavailable
	})
	rep, err := d2.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if id, st := f.stateOf(shop.Name); id == shopRunning.ID || st != container.StateRunning {
		t.Fatalf("%s is %s %q, want the new container still running", shop.Name, id, st)
	}
	// Its deploy is not applied yet: the app waits.
	if why := rep.Held[shop.Name]; !runtime.Waits(why) || !strings.Contains(why, asidePending) {
		t.Errorf("held %q, want it waiting: %s", rep.Held, asidePending)
	}
	if len(d2.asides()) != 1 {
		t.Fatalf("the record was settled before the new container was ready")
	}
	up.Store(true)
	if rep, err := d2.Apply(context.Background(), a); err != nil || len(rep.Held) != 0 {
		t.Fatalf("apply: %v, held %q", err, rep.Held)
	}
	if got := f.named(shop.Name); len(got) != 1 || len(d2.asides()) != 0 {
		t.Errorf("containers %v, record %+v: want the new one alone", got, d2.asides())
	}
}

// A container renamed (its app's prefix) while an update an agent left
// mid-way is recorded under its old name: the update is settled under that
// name, its ready replacement kept, and then renamed.
func TestCrashedUpdateThenRenameKeepsTheReplacement(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Update = model.UpdateStopFirst
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ",")}}
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	d := newDriver(f.client(t), root)
	d.RecordFile = filepath.Join(root, "containers.json")
	d.crashHook = func(s string) bool { return s == "started" }
	d.Apply(context.Background(), a)
	newID, _ := f.stateOf(shop.Name)

	renamed := shop
	renamed.Name, renamed.PriorName = "sg-erin-store-web", shop.Name
	d2 := newDriver(f.client(t), root)
	d2.RecordFile = d.RecordFile
	if _, err := d2.Apply(context.Background(), &model.Assignment{Networks: a.Networks, Containers: []model.Container{renamed}}); err != nil {
		t.Fatalf("apply with the rename: %v", err)
	}
	if id, st := f.stateOf(renamed.Name); id != newID || st != container.StateRunning {
		t.Errorf("%s is %s %q, want the replacement %s, renamed and running", renamed.Name, id, st, newID)
	}
	if got := f.named("sg-erin-shop-web"); len(got) != 0 {
		t.Errorf("left under the old name: %v", got)
	}
}

// The same while the replacement is still getting ready: the app waits
// under its old name, nothing is renamed, and once its time is up the
// replacement goes and the old container is back. The two never run side
// by side, and the replacement is not left behind.
func TestCrashedUnreadyUpdateThenRenameWaits(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Update = model.UpdateStopFirst
	shop.Health = &model.Health{Cmd: []string{"check"}, Interval: time.Second, Timeout: time.Second, Retries: 1}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks:     []network.Inspect{holdNet("erin", "shop", ",")},
		neverHealthy: map[string]bool{shop.Name: true}}
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	d := newDriver(f.client(t), root)
	d.RecordFile = filepath.Join(root, "containers.json")
	d.crashHook = func(s string) bool { return s == "started" }
	d.Apply(context.Background(), a)
	newID, _ := f.stateOf(shop.Name)

	renamed := shop
	renamed.Name, renamed.PriorName = "sg-erin-store-web", shop.Name
	ra := &model.Assignment{Networks: a.Networks, Containers: []model.Container{renamed}}
	d2 := newDriver(f.client(t), root)
	d2.RecordFile = d.RecordFile
	fake := clock.NewFake(time.Now())
	d2.Clock = fake
	running := func() []string {
		var out []string
		for n, st := range f.named("sg-erin-") {
			if st == container.StateRunning {
				out = append(out, n)
			}
		}
		return out
	}
	rep, err := d2.Apply(context.Background(), ra)
	if err != nil || !runtime.Waits(rep.Held[renamed.Name]) {
		t.Fatalf("apply with the rename: %v, held %q; want it waiting", err, rep.Held)
	}
	if id, _ := f.stateOf(shop.Name); id != newID {
		t.Errorf("%s is %s, want the replacement %s still under its name", shop.Name, id, newID)
	}
	if r := running(); len(r) != 1 {
		t.Errorf("running: %v, want one", r)
	}
	fake.Advance(d2.asideWait(shop) + time.Second)
	for i := range 3 {
		rep, err := d2.Apply(context.Background(), ra)
		if err != nil || !strings.Contains(rep.Held[renamed.Name], asideUndone) {
			t.Fatalf("apply %d past its time: %v, held %q; want it undone", i, err, rep.Held)
		}
		if r := running(); len(r) > 1 {
			t.Errorf("apply %d: running side by side: %v", i, r)
		}
		for _, c := range f.containers {
			if c.ID == newID {
				t.Errorf("apply %d: the replacement %s is still there as %s", i, newID, containerName(c))
			}
		}
	}
	if r := running(); len(r) != 1 {
		t.Errorf("running at the end: %v, want the old container", r)
	}
	for _, c := range f.containers {
		if c.State == container.StateRunning && c.ID != shopRunning.ID {
			t.Errorf("%s runs %s, want the old container %s", containerName(c), c.ID, shopRunning.ID)
		}
	}
}

// After a crash, an update is given as long as its turn would have given
// it: on a Docker without a start interval, a long check's first run.
func TestCrashedUpdateHasItsFullWait(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Update = model.UpdateStopFirst
	shop.Health = &model.Health{Cmd: []string{"check"}, Interval: 2 * time.Minute, Timeout: 30 * time.Second, Retries: 1}
	f := &fakeEngine{images: true, live: true, api: "1.43", containers: []container.Summary{shopRunning},
		networks:     []network.Inspect{holdNet("erin", "shop", ",")},
		neverHealthy: map[string]bool{shop.Name: true}}
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	d := newDriver(f.client(t), root)
	d.RecordFile = filepath.Join(root, "containers.json")
	d.crashHook = func(s string) bool { return s == "started" }
	d.Apply(context.Background(), a)

	d2 := newDriver(f.client(t), root)
	d2.RecordFile = d.RecordFile
	d2.HealthWait = 2 * time.Minute
	fake := clock.NewFake(time.Now())
	d2.Clock = fake
	// Past HealthWait and its margin, within the check's first run.
	fake.Advance(d2.healthWait() + 2*asideCheck + time.Second)
	if rep, err := d2.Apply(context.Background(), a); err != nil || !runtime.Waits(rep.Held[shop.Name]) {
		t.Fatalf("apply within the check's first run: %v, held %q; want it still waiting", err, rep.Held)
	}
	fake.Advance(d2.asideWait(shop))
	if rep, err := d2.Apply(context.Background(), a); err != nil || !strings.Contains(rep.Held[shop.Name], asideUndone) {
		t.Fatalf("apply past it: %v, held %q; want it undone", err, rep.Held)
	}
	if id, _ := f.stateOf(shop.Name); id != shopRunning.ID {
		t.Errorf("%s is %s, want the old container", shop.Name, id)
	}
}

// An update an agent died in, whose old container can't be started again,
// fails its deploy with the reason rather than waiting for ever, and a new
// deploy of the app is applied: the old container no longer holds it.
func TestUnfinishedUpdateWhoseOldCantStartFailsAndANewDeployGoesOn(t *testing.T) {
	for _, step := range []string{"stopped", "renamed"} {
		t.Run(step, func(t *testing.T) {
			root := t.TempDir()
			shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
			shop.Labels = mapsClone(shop.Labels)
			shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
			shop.Labels[resolve.LabelDeployment] = "d1"
			shop.Update = model.UpdateStopFirst
			f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
				networks: []network.Inspect{holdNet("erin", "shop", ",")}}
			a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
			d := newDriver(f.client(t), root)
			d.RecordFile = filepath.Join(root, "containers.json")
			d.crashHook = func(s string) bool { return s == step }
			d.Apply(context.Background(), a)

			// The agent restarts; the old container won't start again.
			f.mu.Lock()
			f.refuseStart = map[string]bool{shopRunning.ID: true}
			f.mu.Unlock()
			d2 := newDriver(f.client(t), root)
			d2.RecordFile = d.RecordFile
			rep, err := d2.Apply(context.Background(), a)
			if err != nil {
				t.Fatalf("apply after the crash: %v", err)
			}
			if why := rep.Held[shop.Name]; why == "" || runtime.Waits(why) {
				t.Fatalf("held %q: want the deploy failed with a reason, not waiting", rep.Held)
			}

			// A new deploy of the app goes through.
			next := shop
			next.Labels = mapsClone(shop.Labels)
			next.ConfigHash, next.Labels[resolve.LabelConfigHash] = "h-fix", "h-fix"
			next.Labels[resolve.LabelDeployment] = "d2"
			a2 := &model.Assignment{Networks: a.Networks, Containers: []model.Container{next}}
			rep, err = d2.Apply(context.Background(), a2)
			if err != nil {
				t.Fatalf("apply of the new deploy: %v", err)
			}
			if why, held := rep.Held[shop.Name]; held {
				t.Fatalf("the new deploy is held: %q", why)
			}
			id, st := f.stateOf(shop.Name)
			if id == shopRunning.ID || st != container.StateRunning {
				t.Errorf("%s is %s %q, want the new deploy's container running", shop.Name, id, st)
			}
			if r := d2.asides(); len(r) != 0 {
				t.Errorf("record left: %+v", r)
			}
		})
	}
}

// A stop-first update whose new container was confirmed is never undone,
// even when removing the old container failed then and the new one is
// not ready at a later apply: the old container is removed, never started.
func TestConfirmedUpdateIsNeverUndone(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Labels = mapsClone(shop.Labels)
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Labels[resolve.LabelDeployment] = "d1"
	shop.Update = model.UpdateStopFirst
	shop.Health = &model.Health{Cmd: []string{"check"}, Interval: time.Second, Retries: 1}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks:     []network.Inspect{holdNet("erin", "shop", ",")},
		refuseDelete: map[string]bool{shopRunning.ID: true}}
	a := &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}}, Containers: []model.Container{shop}}
	d := newDriver(f.client(t), root)
	d.RecordFile = filepath.Join(root, "containers.json")
	fake := clock.NewFake(time.Now())
	d.Clock = fake
	if rep, err := d.Apply(context.Background(), a); err != nil || len(rep.Held) != 0 {
		t.Fatalf("the update: %v, held %q", err, rep.Held)
	}
	newID, _ := f.stateOf(shop.Name)
	if newID == shopRunning.ID {
		t.Fatal("the update did not make a new container")
	}

	// Days later the new container is unhealthy for a moment, and the old
	// one can be removed now.
	fake.Advance(72 * time.Hour)
	f.mu.Lock()
	f.refuseDelete = nil
	for i := range f.containers {
		if f.containers[i].ID == newID {
			f.containers[i].Health = &container.HealthSummary{Status: container.Unhealthy}
		}
	}
	f.mu.Unlock()
	n := len(f.changed())
	if _, err := d.Apply(context.Background(), a); err != nil {
		t.Fatalf("the later apply: %v", err)
	}
	if id, _ := f.stateOf(shop.Name); id != newID {
		t.Errorf("%s is %s, want the confirmed new container %s kept", shop.Name, id, newID)
	}
	changes := f.changed()[n:]
	if slices.Contains(changes, "POST /containers/"+shopRunning.ID+"/start") {
		t.Errorf("the old container was started again: %v", changes)
	}
	if !slices.Contains(changes, "DELETE /containers/"+shopRunning.ID) {
		t.Errorf("the old container was not removed: %v", changes)
	}
	if r := d.asides(); len(r) != 0 {
		t.Errorf("record left: %+v", r)
	}
}
