package api

import (
	"log"
	"sync"
	"time"
)

// maxRefusalKeys bounds the refusal tally: past it, a refusal of a key it
// does not hold is counted only in the box's total for the window.
const maxRefusalKeys = 20000

// refusalTally keeps a refused sign-in in the platform log once per
// address, name and window (loginWindow): the first is written, the rest
// are counted, and the next window's first entry of the key carries the
// count (counted). Only the counts of this window and the one before are
// kept: nothing is kept for good but those first entries, so a refusal is
// never a way to grow the signed log without a bound.
type refusalTally struct {
	mu       sync.Mutex
	window   time.Time
	now      map[refusalKey]int // this window's counts, the first included
	before   map[refusalKey]int // the window before's, those not written
	overflow int
}

type refusalKey struct{ addr, name, reason string }

// take counts a refusal at t and reports whether it is to be written, and
// how many refusals of its key the window before counted without writing.
func (r *refusalTally) take(t time.Time, k refusalKey) (write bool, counted int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w := t.Truncate(loginWindow)
	if !w.Equal(r.window) {
		r.before = map[refusalKey]int{}
		if w.Sub(r.window) == loginWindow {
			for key, n := range r.now {
				if n > 1 {
					r.before[key] = n - 1
				}
			}
		}
		if r.overflow > 0 {
			log.Printf("sheerglassd: api: %d refused sign-ins in a window were counted, not written: too many addresses at once", r.overflow)
		}
		r.window, r.now, r.overflow = w, map[refusalKey]int{}, 0
	}
	if n, ok := r.now[k]; ok {
		r.now[k] = n + 1
		return false, 0
	}
	if len(r.now) >= maxRefusalKeys {
		r.overflow++
		return false, 0
	}
	r.now[k] = 1
	counted = r.before[k]
	delete(r.before, k)
	return true, counted
}
