package docker

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A pull given up (pull.go), or a registry's access check that got no
// answer in time, holds back its app's pulls for a while: the back-off,
// 15 minutes after the first, then 30, doubling up to pullBackoffMax. It is
// kept by app, never by image, so that a deploy of the app with another
// image waits for it too, and in the driver's own record
// (ownRecord.Pulls), so that an agent's restart forgets nothing. While it
// lasts, an image the app's containers need and the node lacks is not
// pulled: they fail at once with errPullBackoff, which says when it ends.
// The agent applies a held app again on its own (agent.heldRetry), so the
// pull is tried again then.
//
// A back-off is not ended by an image had: it ends with its time, and is
// forgotten pullBackoffMax after.
//
// The time kept is never further than its back-off from the clock: one
// set back (a clock ahead at boot, then put right) does not stretch it.
// The record keeps at most pullMemoMax apps, and forgets one whose
// back-off ended pullBackoffMax ago.

const (
	pullBackoffMin = 15 * time.Minute
	pullBackoffMax = 4 * time.Hour
	pullMemoMax    = 256
)

// errPullBackoff is why a pull is not made: words of SheerGlass's own,
// which the control plane knows.
var errPullBackoff = errors.New("the pull was given up earlier")

// givenUpPull is an app's back-off.
type givenUpPull struct {
	Until time.Time `json:"until"`
	Tries int       `json:"tries"`
}

// backoff is the back-off after tries given up.
func backoff(tries int) time.Duration {
	return min(pullBackoffMin<<min(max(tries, 1)-1, 10), pullBackoffMax)
}

// pullKey is the key of c's app in the record.
func pullKey(c model.Container) string {
	id := identityOf(c)
	if id.ID != "" {
		return "id:" + id.ID
	}
	return "app:" + id.Org + "/" + id.App
}

// bounded is g's end, at most its back-off after now: what a clock set
// back made further is brought back, and kept so (changed).
func (g *givenUpPull) bounded(now time.Time) (until time.Time, changed bool) {
	if limit := now.Add(backoff(g.Tries)); g.Until.After(limit) {
		g.Until = limit
		return limit, true
	}
	return g.Until, false
}

// pullHeld is, when one of apps is in its back-off at now, the error its
// containers fail with: it says when the back-off ends.
func (d *Driver) pullHeld(apps []string, now time.Time) error {
	_, err := d.pullHeldUntil(apps, now)
	return err
}

// pullHeldUntil is pullHeld, with when the back-off ends.
func (d *Driver) pullHeldUntil(apps []string, now time.Time) (time.Time, error) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	var end time.Time
	changed := false
	for _, k := range apps {
		g := r.Pulls[k]
		if g == nil {
			continue
		}
		until, c := g.bounded(now)
		changed = changed || c
		if now.Before(until) && until.After(end) {
			end = until
		}
	}
	if changed {
		d.saveRecord()
	}
	if end.IsZero() {
		return time.Time{}, nil
	}
	return end, fmt.Errorf("%w; it is tried again after %s", errPullBackoff, end.UTC().Format(time.RFC3339))
}

// pullGaveUp starts, or doubles, the back-off of apps at now, and returns
// when it ends (the latest of theirs).
func (d *Driver) pullGaveUp(apps []string, now time.Time) time.Time {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	if r.Pulls == nil {
		r.Pulls = map[string]*givenUpPull{}
	}
	var end time.Time
	for _, k := range apps {
		g := r.Pulls[k]
		if g == nil {
			g = &givenUpPull{}
			r.Pulls[k] = g
		}
		g.Tries++
		g.Until = now.Add(backoff(g.Tries))
		if g.Until.After(end) {
			end = g.Until
		}
	}
	prunePulls(r.Pulls, now)
	d.saveRecord()
	return end
}

// prunePulls brings back what a clock set back made further, forgets the
// apps whose back-off ended pullBackoffMax before now, and then the
// oldest, down to pullMemoMax.
func prunePulls(ps map[string]*givenUpPull, now time.Time) {
	for k, g := range ps {
		g.bounded(now)
		if now.Sub(g.Until) >= pullBackoffMax {
			delete(ps, k)
		}
	}
	if len(ps) <= pullMemoMax {
		return
	}
	keys := slices.SortedFunc(maps.Keys(ps), func(a, b string) int { return ps[a].Until.Compare(ps[b].Until) })
	for _, k := range keys[:len(keys)-pullMemoMax] {
		delete(ps, k)
	}
}
