package docker

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A pull given up (pull.go), or a registry's access check that got no
// answer in time, is remembered by image ref, in the driver's own record
// (ownRecord.Pulls), so that an agent's restart forgets nothing. The app
// whose image it is stays held back (heldApps), and the next applies,
// which any organisation's change or the reconcile starts, would ask the
// registry again and wait again: so for a while they don't. Until the
// back-off ends, a container of that ref fails at once with errPullBackoff.
// A new deploy of its app (a deployment the remembered tries were not for)
// has one full try in each back-off; the next new deploys in it fail at
// once. Once the back-off ends, the next apply tries again within
// pullRetryMax, so that a retry never holds the others for long; given up
// again, the back-off doubles, to pullBackoffMax. A ref that is had is
// forgotten. The record keeps at most pullMemoMax refs, and forgets one
// whose back-off ended pullBackoffMax ago.
//
// Each pull has its own deadlines, from when it starts; the pulls of one
// organisation take at most its share of the PullParallel slots
// (Driver.ensureImagesEach), so another's pulls are never left waiting for
// all of them.

const (
	pullBackoffMin = 15 * time.Minute
	pullBackoffMax = 4 * time.Hour
	pullRetryMax   = 5 * time.Minute
	pullMemoMax    = 256
	// pullMemoDeploys is how many deployments an entry keeps.
	pullMemoDeploys = 32
)

// errPullBackoff is why a remembered pull is not tried: words of
// SheerGlass's own, which the control plane knows.
var errPullBackoff = errors.New("the pull was given up earlier")

// givenUpPull is a remembered ref.
type givenUpPull struct {
	Until time.Time `json:"until"`
	Tries int       `json:"tries"`
	// Deploys are the deployments of the containers it was tried for.
	Deploys []string `json:"deploys,omitempty"`
	// FullEnd is when a new deployment's full try last ended given up: the
	// next has to wait a back-off from then.
	FullEnd time.Time `json:"full_end,omitzero"`
}

// backoff is the back-off after tries given up.
func backoff(tries int) time.Duration {
	return min(pullBackoffMin<<min(max(tries, 1)-1, 10), pullBackoffMax)
}

// pullTry is how a ref is to be pulled in an apply: not at all (err), within
// a shorter bound (retry), or as any pull (a new deployment's full try:
// full).
type pullTry struct {
	err   error
	retry bool
	full  bool
}

// pullDecide is how ref, for containers of the deployments deploys, is
// pulled at now.
func (d *Driver) pullDecide(ref string, deploys map[string]bool, now time.Time) pullTry {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	g := d.record().Pulls[ref]
	if g == nil {
		return pullTry{}
	}
	if !now.Before(g.Until) {
		return pullTry{retry: true}
	}
	fresh := false
	for dep := range deploys {
		fresh = fresh || !slices.Contains(g.Deploys, dep)
	}
	if fresh && (g.FullEnd.IsZero() || !now.Before(g.FullEnd.Add(backoff(g.Tries)))) {
		// A new deploy of its app: its one full try in a back-off.
		return pullTry{full: true}
	}
	return pullTry{err: fmt.Errorf("%w; it is tried again after %s, or at the app's next deploy", errPullBackoff, g.Until.UTC().Format(time.RFC3339))}
}

// pullDone notes how the pull (or access check) of ref, for deploys, ended
// at now: had (err nil), given up (givenUp), or neither, which changes
// nothing.
func (d *Driver) pullDone(ref string, deploys map[string]bool, try pullTry, err error, now time.Time) {
	if err != nil && !givenUp(err) {
		return
	}
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	if err == nil {
		if _, ok := r.Pulls[ref]; ok {
			delete(r.Pulls, ref)
			d.saveRecord()
		}
		return
	}
	if r.Pulls == nil {
		r.Pulls = map[string]*givenUpPull{}
	}
	g := r.Pulls[ref]
	if g == nil {
		g = &givenUpPull{}
		r.Pulls[ref] = g
	}
	g.Tries++
	g.Until = now.Add(backoff(g.Tries))
	if try.full {
		g.FullEnd = now
	}
	for _, dep := range slices.Sorted(maps.Keys(deploys)) {
		if !slices.Contains(g.Deploys, dep) {
			g.Deploys = append(g.Deploys, dep)
		}
	}
	if n := len(g.Deploys); n > pullMemoDeploys {
		g.Deploys = g.Deploys[n-pullMemoDeploys:]
	}
	prunePulls(r.Pulls, now)
	d.saveRecord()
}

// prunePulls forgets the refs whose back-off ended pullBackoffMax before
// now, and then the oldest, down to pullMemoMax.
func prunePulls(ps map[string]*givenUpPull, now time.Time) {
	for ref, g := range ps {
		if now.Sub(g.Until) >= pullBackoffMax {
			delete(ps, ref)
		}
	}
	if len(ps) <= pullMemoMax {
		return
	}
	refs := slices.SortedFunc(maps.Keys(ps), func(a, b string) int { return ps[a].Until.Compare(ps[b].Until) })
	for _, ref := range refs[:len(refs)-pullMemoMax] {
		delete(ps, ref)
	}
}

// deploysOf is the deployments of cs's containers that run ref.
func deploysOf(cs []model.Container, ref string) map[string]bool {
	out := map[string]bool{}
	for _, c := range cs {
		if c.Image == ref {
			out[c.Labels[resolve.LabelDeployment]] = true
		}
	}
	return out
}

// pullSlotsOf is the PullParallel slots of one apply's pulls, and each
// organisation's share of them.
type pullSlotsOf struct {
	all chan struct{}
	org map[string]chan struct{}
}

// pullSlots shares the slots among the organisations of refs (owner gives
// each ref's): each holds at most PullParallel divided among them (at least
// one), so that none waits for all of another's pulls.
func pullSlots(refs []string, owner map[string]string) *pullSlotsOf {
	orgs := map[string]bool{}
	for _, ref := range refs {
		orgs[owner[ref]] = true
	}
	share := max(1, (PullParallel+len(orgs)-1)/max(len(orgs), 1))
	if len(orgs) > 1 {
		share = max(1, min(share, PullParallel-1))
	}
	s := &pullSlotsOf{all: make(chan struct{}, PullParallel), org: map[string]chan struct{}{}}
	for o := range orgs {
		s.org[o] = make(chan struct{}, share)
	}
	return s
}

// take waits for a slot of org's share, then one of all, and returns what
// gives both back.
func (s *pullSlotsOf) take(org string) func() {
	s.org[org] <- struct{}{}
	s.all <- struct{}{}
	return func() { <-s.all; <-s.org[org] }
}
