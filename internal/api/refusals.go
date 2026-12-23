package api

import (
	"sync"
	"time"
)

// What a refusalTally keeps for one window: maxRefusalKeys keys of its
// own, then maxRefusalCoarse coarser ones; past both, only counts. A group
// (one caller) has at most groupKeys keys of its own a window, then its
// coarse ones.
const (
	maxRefusalKeys   = 20000
	maxRefusalCoarse = 2000
)

// refusalTally keeps a kind of refusal in an audit log once per key and
// window (loginWindow): the first is written, the rest are counted. The
// next window's first entry of a key carries the key's count (counted),
// and the next refusal into the same log after a window is told every
// refusal counted there and never written (summary), to be written as an
// entry of its own: no count is lost unless the server stops. A restart
// forgets the counts of the window it cuts, and writes each key once more:
// at most maxRefusalKeys+maxRefusalCoarse entries a window. Nothing is kept
// for good but the entries.
type refusalTally struct {
	groupKeys int // 0: no bound per group

	mu      sync.Mutex
	window  time.Time
	now     map[refusalKey]int // this window's counts, the first included
	before  map[refusalKey]int // the window before's, those not written
	groups  map[string]int     // this window's keys of each group
	unsent  map[string]int     // this window's refusals counted, not written, by log
	pending map[string]int     // those of windows before, by log, not yet told
}

// refusalKey is what a refusal is counted under: the log it goes to, the
// caller's group, and what it was.
type refusalKey struct{ log, group, addr, name, reason string }

// take counts a refusal at t under key; under coarse once the window holds
// maxRefusalKeys keys, or key's group its groupKeys. It reports whether to
// write it, how many refusals of its key the window before counted without
// writing, and how many refusals into its log windows before counted and
// never wrote (0: none, or told already).
func (r *refusalTally) take(t time.Time, key, coarse refusalKey) (write bool, counted, summary int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll(t)
	summary = r.pending[key.log]
	delete(r.pending, key.log)
	k := key
	if _, ok := r.now[k]; !ok && (len(r.now) >= maxRefusalKeys || r.groupKeys > 0 && r.groups[k.group] >= r.groupKeys) {
		k = coarse
	}
	if n, ok := r.now[k]; ok {
		r.now[k] = n + 1
		r.unsent[k.log]++
		return false, 0, summary
	}
	if len(r.now) >= maxRefusalKeys+maxRefusalCoarse {
		r.unsent[k.log]++
		return false, 0, summary
	}
	r.now[k] = 1
	if k == key {
		r.groups[k.group]++
	}
	counted = r.before[k]
	delete(r.before, k)
	return true, counted, summary
}

// roll moves to t's window, if it is a new one: what the window it leaves
// counted and never wrote waits to be told, by log.
func (r *refusalTally) roll(t time.Time) {
	w := t.Truncate(loginWindow)
	if w.Equal(r.window) && r.now != nil {
		return
	}
	r.before = map[refusalKey]int{}
	if w.Sub(r.window) == loginWindow {
		for key, n := range r.now {
			if n > 1 {
				r.before[key] = n - 1
			}
		}
	}
	if r.pending == nil {
		r.pending = map[string]int{}
	}
	for log, n := range r.unsent {
		r.pending[log] += n
	}
	r.window, r.now, r.groups, r.unsent = w, map[refusalKey]int{}, map[string]int{}, map[string]int{}
}
