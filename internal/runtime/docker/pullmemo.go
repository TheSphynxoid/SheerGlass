package docker

import (
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A pull given up (pull.go) is remembered, by image ref. The app whose
// image it is stays held back (heldApps), and the next applies, which any
// organisation's change or the reconcile starts, would pull it again and
// wait again: so for a while they don't. Until the back-off ends, a
// container of that ref fails at once with pullBackoffErr; a new deploy
// of its app (a deployment the given-up pull was not for) tries it again
// at once, with the full deadlines. Once the back-off ends, the next apply
// tries it again within pullRetryMax, so that a retry never holds the
// others for long; given up again, the back-off doubles, to
// pullBackoffMax. A pull that succeeds is forgotten.
//
// The pulls of one apply share one bound as well, the driver's PullMax:
// however many images a registry keeps going, one apply waits for them
// for no longer than that (Driver.ensureImagesEach).

const (
	pullBackoffMin = 15 * time.Minute
	pullBackoffMax = 4 * time.Hour
	pullRetryMax   = 5 * time.Minute
)

// errPullBackoff is why a remembered pull is not tried: words of
// SheerGlass's own, which the control plane knows.
var errPullBackoff = errors.New("the pull was given up earlier")

// givenUpPull is a remembered pull.
type givenUpPull struct {
	until time.Time
	tries int
	// deploys are the deployments of the containers the pull was for.
	deploys map[string]bool
}

// pullMemo is the pulls given up, by ref.
type pullMemo struct {
	mu   sync.Mutex
	refs map[string]*givenUpPull
}

// pullTry is how a ref is to be pulled in an apply: not at all (err), within
// a shorter bound (retry), or as any pull.
type pullTry struct {
	err   error
	retry bool
}

// decide is how ref, for containers of the deployments deploys, is pulled
// at now.
func (m *pullMemo) decide(ref string, deploys map[string]bool, now time.Time) pullTry {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.refs[ref]
	if g == nil {
		return pullTry{}
	}
	for dep := range deploys {
		if !g.deploys[dep] {
			return pullTry{} // a new deploy of its app tries it as any
		}
	}
	if now.Before(g.until) {
		return pullTry{err: fmt.Errorf("%w; it is tried again after %s, or at the app's next deploy", errPullBackoff, g.until.UTC().Format(time.RFC3339))}
	}
	return pullTry{retry: true}
}

// done notes how a pull of ref, for deploys, ended at now.
func (m *pullMemo) done(ref string, deploys map[string]bool, err error, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		delete(m.refs, ref)
		return
	}
	if !givenUp(err) {
		return
	}
	if m.refs == nil {
		m.refs = map[string]*givenUpPull{}
	}
	g := m.refs[ref]
	if g == nil {
		g = &givenUpPull{deploys: map[string]bool{}}
		m.refs[ref] = g
	}
	g.tries++
	wait := pullBackoffMin << min(g.tries-1, 10)
	g.until = now.Add(min(wait, pullBackoffMax))
	maps.Copy(g.deploys, deploys)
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
