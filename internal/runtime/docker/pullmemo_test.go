package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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

// ensureEach runs d.ensureImagesEach(cs) to its end, moving clk on by
// pullCheckEvery whenever it waits, and returns its failures and how long
// it took by clk.
func ensureEach(t *testing.T, d *Driver, clk *clock.Fake, cs []model.Container) (map[string]error, time.Duration) {
	t.Helper()
	start := clk.Now()
	out := make(chan map[string]error, 1)
	go func() {
		_, failed := d.ensureImagesEach(context.Background(), cs)
		out <- failed
	}()
	for {
		testwait.For(t, "the pulls wait or end", func() bool { return clk.Waiting() > 0 || len(out) > 0 })
		if len(out) > 0 {
			return <-out, clk.Now().Sub(start)
		}
		clk.Advance(pullCheckEvery)
	}
}

func imageOf(name, org, ref, deploy string) model.Container {
	return model.Container{Name: name, Image: ref,
		Labels: map[string]string{resolve.LabelOrg: org, resolve.LabelDeployment: deploy}}
}

// A pull given up is not tried again by the next applies, which another
// organisation's change starts as well: its container fails at once, until
// the end of its back-off; a new deploy of its app has one full try in each
// back-off, and a try after it a short bound. What is remembered outlives
// the agent.
func TestGivenUpPullWaitsItsTurn(t *testing.T) {
	const ref = "registry.lan/shop:1"
	d, clk, pulls := silentRegistry(t, ref)
	d.PullStall = 10 * time.Minute
	d.RecordFile = filepath.Join(t.TempDir(), "containers.json")
	web := func(deploy string) []model.Container { return []model.Container{imageOf("web", "erin", ref, deploy)} }

	failed, took := ensureEach(t, d, clk, web("d1"))
	if !errors.Is(failed["web"], errPullStalled) || took != 10*time.Minute || pulls.Load() != 1 {
		t.Fatalf("first pull: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
	// The next apply, the same deployment: not tried.
	failed, took = ensureEach(t, d, clk, web("d1"))
	if !errors.Is(failed["web"], errPullBackoff) || took != 0 || pulls.Load() != 1 {
		t.Fatalf("next apply: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
	if !strings.HasPrefix(failed["web"].Error(), "pull image "+ref+": the pull was given up earlier") {
		t.Errorf("err = %q", failed["web"])
	}
	// The agent restarts: a new driver, the same record. Still not tried.
	d2, _, _ := silentRegistry(t, ref)
	d2.cli, d2.Clock, d2.PullStall, d2.RecordFile = d.cli, clk, d.PullStall, d.RecordFile
	if failed, _ = ensureEach(t, d2, clk, web("d1")); !errors.Is(failed["web"], errPullBackoff) || pulls.Load() != 1 {
		t.Fatalf("after a restart: %v, %d pulls", failed["web"], pulls.Load())
	}
	d = d2
	// The app's next deploy tries it at once, with its full deadlines; the
	// one after, in the same back-off, does not.
	failed, took = ensureEach(t, d, clk, web("d2"))
	if !errors.Is(failed["web"], errPullStalled) || took != 10*time.Minute || pulls.Load() != 2 {
		t.Fatalf("next deploy: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
	clk.Advance(time.Minute)
	if failed, _ = ensureEach(t, d, clk, web("d3")); !errors.Is(failed["web"], errPullBackoff) {
		t.Fatalf("a deploy after it in the back-off: %v", failed["web"])
	}
	// Given up twice: 30 minutes. Before, not tried; after, tried within
	// pullRetryMax.
	clk.Advance(29*time.Minute - time.Second)
	if failed, _ = ensureEach(t, d, clk, web("d2")); !errors.Is(failed["web"], errPullBackoff) || pulls.Load() != 2 {
		t.Fatalf("in the back-off: %v, %d pulls", failed["web"], pulls.Load())
	}
	clk.Advance(time.Second)
	failed, took = ensureEach(t, d, clk, web("d2"))
	if !errors.Is(failed["web"], errPullTooLong) || took != pullRetryMax || pulls.Load() != 3 {
		t.Fatalf("after the back-off: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
}

// One organisation's pulls never take another's turn: each pull has its own
// hour from when it starts, and another organisation's pull starts while
// they go on.
func TestOneOrgsPullsLeaveOthersTheirTurn(t *testing.T) {
	var cs []model.Container
	var stuck []string
	for i := range PullParallel {
		ref := fmt.Sprintf("registry.lan/erin%d:1", i)
		stuck = append(stuck, ref)
		cs = append(cs, imageOf(fmt.Sprintf("e%d", i), "erin", ref, "d1"))
	}
	cs = append(cs, imageOf("acme", "acme", "registry.lan/acme:1", "d1"))
	d, clk, _ := silentRegistry(t, stuck...)
	d.PullStall = 10 * time.Hour
	failed, _ := ensureEach(t, d, clk, cs)
	if err := failed["acme"]; err != nil {
		t.Errorf("acme's pull: %v", err)
	}
	for _, c := range cs[:PullParallel] {
		if err := failed[c.Name]; !errors.Is(err, errPullTooLong) || !strings.HasSuffix(err.Error(), "in 1h0m0s") {
			t.Errorf("%s: %v, want its own hour", c.Name, err)
		}
	}
}

// A registry that never answers the access check of an image already on
// the node is given up after a pull's stall, and remembered as a pull is.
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
	failed, took := ensureEach(t, d, clk, cs)
	if !errors.Is(failed["web"], errNoAnswer) || took != DefaultPullStall || checks.Load() != 1 {
		t.Fatalf("first check: %v after %s, %d checks", failed["web"], took, checks.Load())
	}
	if failed, _ = ensureEach(t, d, clk, cs); !errors.Is(failed["web"], errPullBackoff) || checks.Load() != 1 {
		t.Fatalf("next apply: %v, %d checks", failed["web"], checks.Load())
	}
}

// The record keeps a bounded number of refs, and forgets those long done.
func TestPullMemoryIsPruned(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ps := map[string]*givenUpPull{"old": {Until: now.Add(-pullBackoffMax)}}
	for i := range pullMemoMax + 10 {
		ps[fmt.Sprintf("r%d", i)] = &givenUpPull{Until: now.Add(time.Duration(i) * time.Second)}
	}
	prunePulls(ps, now)
	if len(ps) != pullMemoMax || ps["old"] != nil || ps["r0"] != nil || ps[fmt.Sprintf("r%d", pullMemoMax+9)] == nil {
		t.Errorf("kept %d refs", len(ps))
	}
}
