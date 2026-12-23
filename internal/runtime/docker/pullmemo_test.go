package docker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// silentRegistry is an engine whose registry never sends a byte of the
// images refs (any other is had at once): it counts the pulls asked of it.
func silentRegistry(t *testing.T, refs ...string) (*Driver, *clock.Fake, *atomic.Int32) {
	t.Helper()
	var pulls atomic.Int32
	f := &fakeEngine{images: true, imagesExcept: map[string]bool{}}
	for _, r := range refs {
		f.imagesExcept[r] = true
	}
	f.pull = func(w http.ResponseWriter, r *http.Request) {
		pulls.Add(1)
		q := r.URL.Query().Get("fromImage") + ":" + r.URL.Query().Get("tag")
		for _, ref := range refs {
			if q == ref {
				<-r.Context().Done()
				return
			}
		}
		w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
	}
	d := newDriver(f.client(t), t.TempDir())
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	d.Clock = clk
	return d, clk, &pulls
}

// settle runs d.imagesFor(cs) until no use waits, again each time a job
// ends (Wake), moving clk (when not nil) on by pullCheckEvery whenever a
// job waits for it, and returns the last answer, with every ref pulled on
// the way marked so, and how long it took by clk.
func settle(t *testing.T, d *Driver, clk *clock.Fake, cs []model.Container) (ensuredImages, map[string]error, time.Duration) {
	t.Helper()
	var start time.Time
	if clk != nil {
		start = clk.Now()
	}
	pulled := map[string]bool{}
	for {
		images, failed, waits := d.imagesFor(context.Background(), cs)
		for ref, f := range images.byRef {
			pulled[ref] = pulled[ref] || f.Pulled
			f.Pulled = pulled[ref]
			images.byRef[ref] = f
		}
		if len(waits) == 0 {
			var took time.Duration
			if clk != nil {
				took = clk.Now().Sub(start)
			}
			return images, failed, took
		}
		for woke := false; !woke; {
			testwait.For(t, "a job ends or waits", func() bool {
				return len(d.jobs().wake) > 0 || (clk != nil && clk.Waiting() > 0)
			})
			select {
			case <-d.Wake():
				woke = true
			default:
				clk.Advance(pullCheckEvery)
			}
		}
	}
}

// ensureImages is settle's images with real time, and the first failure in
// cs's order, named for its container.
func ensureImages(t *testing.T, d *Driver, cs []model.Container) (ensuredImages, error) {
	t.Helper()
	images, failed, _ := settle(t, d, nil, cs)
	for _, c := range cs {
		if err := failed[c.Name]; err != nil {
			return images, &containerErr{c.Name, err}
		}
	}
	return images, nil
}

// applySettled is d.Apply(a), again each time a job ends while an app
// waits for its image, until none does.
func applySettled(t *testing.T, d *Driver, a *model.Assignment) (runtime.Report, error) {
	t.Helper()
	for {
		rep, err := d.Apply(context.Background(), a)
		if err != nil || !slices.ContainsFunc(slices.Collect(maps.Values(rep.Held)), runtime.Waits) {
			return rep, err
		}
		<-d.Wake()
	}
}

func imageOf(name, org, ref, deploy string) model.Container {
	return model.Container{Name: name, Image: ref,
		Labels: map[string]string{resolve.LabelOrg: org, resolve.LabelApp: name, resolve.LabelDeployment: deploy}}
}

// An apply never waits for a pull: an app whose image the node lacks waits
// for it, held as it was, while the others are applied at once; the pull
// goes on beside it, and once it ends the app is applied or fails with why.
func TestImagesNeverWaitForAPull(t *testing.T) {
	const ref = "registry.lan/shop:1"
	d, clk, pulls := silentRegistry(t, ref)
	cs := []model.Container{imageOf("web", "erin", ref, "d1"), imageOf("crm", "acme", "crm:1", "d1")}
	images, failed, waits := d.imagesFor(context.Background(), cs)
	if waits["web"] != "the image "+ref+" is being pulled" || len(failed) != 0 || !images.ok[imageOrg{"crm:1", "acme"}] {
		t.Fatalf("waits %q, failed %v, ok %v", waits, failed, images.ok)
	}
	testwait.For(t, "the pull starts beside the apply", func() bool { return pulls.Load() == 1 })
	// Asked again meanwhile: it waits, and the pull is not made twice.
	if _, _, waits = d.imagesFor(context.Background(), cs); waits["web"] == "" {
		t.Fatalf("asked again: %q", waits)
	}
	_, failed, took := settle(t, d, clk, cs)
	if !errors.Is(failed["web"], errPullStalled) || took != DefaultPullStall || pulls.Load() != 1 {
		t.Fatalf("after the pull: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
}

// A pull given up holds back its app's pulls for its back-off, which the
// first try starts: the same deploy, a new one, or one with another image
// for the app, fail at once until it ends, also after a restart; then the
// app is tried again, and given up again, the back-off doubles. A clock
// set back stretches no back-off.
func TestGivenUpPullWaitsItsTurn(t *testing.T) {
	const ref = "registry.lan/shop:1"
	d, clk, pulls := silentRegistry(t, ref, "registry.lan/shop:2")
	d.RecordFile = filepath.Join(t.TempDir(), "containers.json")
	web := func(ref, deploy string) []model.Container {
		return []model.Container{imageOf("web", "erin", ref, deploy)}
	}

	if _, failed, _ := settle(t, d, clk, web(ref, "d1")); !errors.Is(failed["web"], errPullStalled) || pulls.Load() != 1 {
		t.Fatalf("first pull: %v, %d pulls", failed["web"], pulls.Load())
	}
	until := clk.Now().Add(pullBackoffMin).UTC().Format(time.RFC3339)
	for _, cs := range [][]model.Container{web(ref, "d1"), web(ref, "d2"), web("registry.lan/shop:2", "d3")} {
		_, failed, _ := settle(t, d, clk, cs)
		if cs[0].Labels[resolve.LabelDeployment] == "d1" {
			// The same deploy: told why the pull was given up.
			if !errors.Is(failed["web"], errPullStalled) {
				t.Errorf("the same deploy: %v", failed["web"])
			}
			continue
		}
		if !errors.Is(failed["web"], errPullBackoff) || pulls.Load() != 1 {
			t.Fatalf("%s: %v, %d pulls", cs[0].Image, failed["web"], pulls.Load())
		}
		if want := "pull image " + cs[0].Image + ": the pull was given up earlier; it is tried again after " + until; failed["web"].Error() != want {
			t.Errorf("err = %q, want %q", failed["web"], want)
		}
	}
	// The agent restarts: a new driver, the same record. Still not tried.
	d2, _, _ := silentRegistry(t)
	d2.cli, d2.Clock, d2.RecordFile = d.cli, clk, d.RecordFile
	if _, failed, _ := settle(t, d2, clk, web(ref, "d4")); !errors.Is(failed["web"], errPullBackoff) || pulls.Load() != 1 {
		t.Fatalf("after a restart: %v, %d pulls", failed["web"], pulls.Load())
	}
	// A clock set back by a day: the back-off ends 15 minutes from now, not
	// a day and 15 minutes.
	back := clock.NewFake(clk.Now().Add(-24 * time.Hour))
	d3, _, _ := silentRegistry(t)
	d3.cli, d3.Clock, d3.RecordFile = d.cli, back, d.RecordFile
	if err := d3.pullHeld([]string{pullKey(imageOf("web", "erin", ref, ""))}, back.Now()); err == nil ||
		!strings.HasSuffix(err.Error(), back.Now().Add(pullBackoffMin).UTC().Format(time.RFC3339)) {
		t.Errorf("clock set back: %v", err)
	}
	// The back-off over, the app is tried again; given up again, 30 minutes.
	clk.Advance(pullBackoffMin)
	if _, failed, _ := settle(t, d2, clk, web(ref, "d4")); !errors.Is(failed["web"], errPullStalled) || pulls.Load() != 2 {
		t.Fatalf("after the back-off: %v, %d pulls", failed["web"], pulls.Load())
	}
	clk.Advance(29 * time.Minute)
	if _, failed, _ := settle(t, d2, clk, web(ref, "d5")); !errors.Is(failed["web"], errPullBackoff) {
		t.Fatalf("29 minutes into the second back-off: %v", failed["web"])
	}
}

// One organisation's pulls never take another's turn: an organisation's
// jobs take at most its share of the slots while another's wait.
func TestOneOrgsPullsLeaveOthersTheirTurn(t *testing.T) {
	var cs []model.Container
	var stuck []string
	for i := range PullParallel {
		ref := fmt.Sprintf("registry.lan/erin%d:1", i)
		stuck = append(stuck, ref)
		cs = append(cs, imageOf(fmt.Sprintf("e%d", i), "erin", ref, "d1"))
	}
	stuck = append(stuck, "registry.lan/acme:1")
	cs = append(cs, imageOf("acme", "acme", "registry.lan/acme:1", "d1"))
	d, clk, pulls := silentRegistry(t, stuck...)
	d.imagesFor(context.Background(), cs)
	testwait.For(t, "the slots are taken", func() bool { return pulls.Load() == PullParallel })
	j := d.jobs()
	j.mu.Lock()
	running := maps.Clone(j.running)
	j.mu.Unlock()
	if running["acme"] != 1 || running["erin"] != PullParallel-1 {
		t.Errorf("running %v: want acme's pull among them", running)
	}
	// Every pull given up, the last one after the others.
	if _, failed, _ := settle(t, d, clk, cs); len(failed) != len(cs) {
		t.Errorf("failed %v", failed)
	}
}

// A registry that never answers the access check of an image already on
// the node is given up after a pull's stall, beside the apply, and its
// answer kept: the next apply of the same deploy does not ask again.
func TestAccessCheckIsBoundedAndRemembered(t *testing.T) {
	const ref = "registry.lan/shop:1"
	var checks atomic.Int32
	f := &fakeEngine{images: true}
	f.distribution = func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		<-r.Context().Done()
	}
	d := newDriver(f.client(t), t.TempDir())
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	d.Clock = clk
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return &model.RegistryAuth{Host: "registry.lan", Username: "u", Password: "p"}, false, nil
	}
	cs := []model.Container{imageOf("web", "erin", ref, "d1")}
	_, failed, took := settle(t, d, clk, cs)
	if !errors.Is(failed["web"], errNoAnswer) || took != DefaultPullStall || checks.Load() != 1 {
		t.Fatalf("first check: %v after %s, %d checks", failed["web"], took, checks.Load())
	}
	if _, failed, _ = settle(t, d, clk, cs); !errors.Is(failed["web"], errNoAnswer) || checks.Load() != 1 {
		t.Fatalf("next apply: %v, %d checks", failed["web"], checks.Load())
	}
}

// The record keeps a bounded number of apps, forgets those long done, and
// brings back what a clock set back made further.
func TestPullMemoryIsPruned(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ps := map[string]*givenUpPull{"old": {Until: now.Add(-pullBackoffMax), Tries: 1}, "ahead": {Until: now.Add(48 * time.Hour), Tries: 1}}
	for i := range pullMemoMax + 10 {
		ps[fmt.Sprintf("r%d", i)] = &givenUpPull{Until: now.Add(time.Duration(i) * time.Second), Tries: 9}
	}
	prunePulls(ps, now)
	if len(ps) != pullMemoMax || ps["old"] != nil || ps["r0"] != nil || ps[fmt.Sprintf("r%d", pullMemoMax+9)] == nil {
		t.Errorf("kept %d apps", len(ps))
	}
	if g := ps["ahead"]; g != nil && !g.Until.Equal(now.Add(pullBackoffMin)) {
		t.Errorf("ahead until %v, want %v", g.Until, now.Add(pullBackoffMin))
	}
}
