package agent

import (
	"sync"
	"sync/atomic"
)

// workLock is the node's work lock. The work that uses images and
// containers holds it shared, all of it at once: an apply (Runtime.Apply),
// a run (from before its image pull until its container is removed) and
// the backup scheduler's work (each backup, check, import, restore and
// prune). Image cleanup only ever tries for it exclusively
// (tryExclusive), so it runs only while no work does, and no work ever
// queues behind it.
//
// Why it never deadlocks, and work waits on cleanup only briefly:
//
//   - Nothing calls Lock: the exclusive side is TryLock, which never
//     waits and never marks a writer pending. A pending writer is what
//     makes sync.RWMutex's RLock wait for other readers; without one, a
//     shared hold never waits on another shared hold, nested or not.
//   - So a shared hold waits only while the exclusive hold is held. Its
//     holder (cleanup) does local, bounded engine work under it (list
//     images, plan, untag) and nothing else: no network call, no other
//     lock. It stops between two removals once work waits (awaited).
//
// Lock order: a.mu (Run's loop) before the work lock. Run's loop takes a
// shared hold with a.mu held (apply). A run's goroutine and the backup
// scheduler take theirs holding no other lock, and may take runWorker.mu
// or the scheduler's mu under it (shared holds never wait on each other,
// so that is safe). The exclusive holder takes no other lock at all:
// neither a.mu, runWorker.mu, the scheduler's mu nor a shared hold. So no
// cycle can form: the only hold anyone waits for is the exclusive one, and
// its holder waits for nothing.
//
// The image record's locks (imageBook's saveMu and mu, images.go) are
// leaves: taken under any of these, holding none. Work notes its images
// under its shared hold; cleanup may read the record (mu only) under the
// exclusive one.
type workLock struct {
	mu      sync.RWMutex
	waiting atomic.Int64 // shared calls not yet given their hold
}

// shared takes a shared hold and returns its release. Release is
// idempotent, so a deferred release after an explicit one (the panic path)
// is safe. It waits only while cleanup holds the lock exclusively.
func (l *workLock) shared() (release func()) {
	l.waiting.Add(1)
	l.mu.RLock()
	l.waiting.Add(-1)
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			l.mu.RUnlock()
		}
	}
}

// awaited says whether work waits for a shared hold now. The exclusive
// holder asks between two removals and lets go when it does, so work waits
// for one removal at most.
func (l *workLock) awaited() bool { return l.waiting.Load() > 0 }

// tryExclusive takes the exclusive hold if no work holds the lock, and
// never waits: ok is false while any shared hold is held. Release is
// idempotent.
func (l *workLock) tryExclusive() (release func(), ok bool) {
	if !l.mu.TryLock() {
		return func() {}, false
	}
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			l.mu.Unlock()
		}
	}, true
}
