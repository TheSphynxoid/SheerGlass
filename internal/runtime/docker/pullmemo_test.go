package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
// images refs: it counts the pulls asked of it.
func silentRegistry(t *testing.T, refs ...string) (*Driver, *clock.Fake, *atomic.Int32) {
	t.Helper()
	var pulls atomic.Int32
	f := &fakeEngine{images: true, imagesExcept: map[string]bool{}}
	for _, r := range refs {
		f.imagesExcept[r] = true
	}
	f.pull = func(w http.ResponseWriter, r *http.Request) {
		pulls.Add(1)
		<-r.Context().Done()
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

func imageOf(name, ref, deploy string) model.Container {
	return model.Container{Name: name, Image: ref,
		Labels: map[string]string{resolve.LabelOrg: "erin", resolve.LabelDeployment: deploy}}
}

// A pull given up is not tried again by the next applies, which another
// organisation's change starts as well: its container fails at once, until
// its app's next deploy or the end of its back-off; tried again then, it
// has a short bound, and given up again, a longer back-off.
func TestGivenUpPullWaitsItsTurn(t *testing.T) {
	const ref = "registry.lan/shop:1"
	d, clk, pulls := silentRegistry(t, ref)
	d.PullStall = 10 * time.Minute

	failed, took := ensureEach(t, d, clk, []model.Container{imageOf("web", ref, "d1")})
	if !errors.Is(failed["web"], errPullStalled) || took != 10*time.Minute || pulls.Load() != 1 {
		t.Fatalf("first pull: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
	// The next apply, the same deployment: not tried.
	failed, took = ensureEach(t, d, clk, []model.Container{imageOf("web", ref, "d1")})
	if !errors.Is(failed["web"], errPullBackoff) || took != 0 || pulls.Load() != 1 {
		t.Fatalf("next apply: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
	if !strings.HasPrefix(failed["web"].Error(), "pull image "+ref+": the pull was given up earlier") {
		t.Errorf("err = %q", failed["web"])
	}
	// The app's next deploy tries it at once, with its full deadlines.
	failed, took = ensureEach(t, d, clk, []model.Container{imageOf("web", ref, "d2")})
	if !errors.Is(failed["web"], errPullStalled) || took != 10*time.Minute || pulls.Load() != 2 {
		t.Fatalf("next deploy: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
	// Given up twice: 30 minutes. Just before, not tried; after, tried
	// within pullRetryMax.
	clk.Advance(30*time.Minute - time.Second)
	if failed, _ = ensureEach(t, d, clk, []model.Container{imageOf("web", ref, "d2")}); !errors.Is(failed["web"], errPullBackoff) || pulls.Load() != 2 {
		t.Fatalf("in the back-off: %v, %d pulls", failed["web"], pulls.Load())
	}
	clk.Advance(time.Second)
	failed, took = ensureEach(t, d, clk, []model.Container{imageOf("web", ref, "d2")})
	if !errors.Is(failed["web"], errPullTooLong) || took != pullRetryMax || pulls.Load() != 3 {
		t.Fatalf("after the back-off: %v after %s, %d pulls", failed["web"], took, pulls.Load())
	}
}

// However many images a registry keeps going, one apply waits for them all
// for PullMax at most.
func TestPullsOfOneApplyShareTheirBound(t *testing.T) {
	var refs []string
	var cs []model.Container
	for i := range PullParallel + 1 {
		ref := fmt.Sprintf("registry.lan/app%d:1", i)
		refs = append(refs, ref)
		cs = append(cs, imageOf(fmt.Sprintf("c%d", i), ref, "d1"))
	}
	d, clk, _ := silentRegistry(t, refs...)
	d.PullStall = 10 * time.Hour
	failed, took := ensureEach(t, d, clk, cs)
	if took != DefaultPullMax {
		t.Errorf("the apply's pulls took %s, want %s", took, DefaultPullMax)
	}
	for _, c := range cs {
		if !errors.Is(failed[c.Name], errPullTooLong) {
			t.Errorf("%s: %v", c.Name, failed[c.Name])
		}
	}
}
