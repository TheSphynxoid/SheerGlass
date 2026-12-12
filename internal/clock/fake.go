package clock

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Fake is a Clock that moves only when a test calls Advance or Step. It is
// safe for concurrent use and does not depend on the scheduler: Advance and
// Step hold the lock for their whole run and never yield.
//
// One Advance is one step. It fires the timers that were waiting when it
// was called; code those fires wake runs afterwards, sees Now() at the end
// of the step, and a timer it arms fires only on a later Advance. A chain
// of timers (a loop that waits, wakes and waits again) needs BlockUntil
// (or BlockUntilNew) plus Advance for each link.
type Fake struct {
	mu      sync.Mutex
	changed *sync.Cond // broadcast when the set of waiting timers changes
	now     time.Time
	seq     uint64       // arming order, to fire timers with equal deadlines in order
	waiting []*fakeTimer // armed timers, sleepers' included
}

// blockCeiling is how long BlockUntil and BlockUntilNew wait in real time
// before they panic; shortened by this package's own tests only.
var blockCeiling = 15 * time.Second

// NewFake returns a Fake whose time is start.
func NewFake(start time.Time) *Fake {
	f := &Fake{now: start}
	f.changed = sync.NewCond(&f.mu)
	return f
}

// Now returns the fake time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// NewTimer returns a timer that fires once the fake time reaches Now()+d.
// A timer with d <= 0 fires at once.
func (f *Fake) NewTimer(d time.Duration) Timer {
	t := &fakeTimer{f: f, c: make(chan time.Time, 1)}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.arm(t, d)
	return t
}

// After is NewTimer(d).C().
func (f *Fake) After(d time.Duration) <-chan time.Time { return f.NewTimer(d).C() }

// Sleep waits until the fake time has moved d on, or returns ctx.Err() if
// ctx is cancelled first. A ctx already cancelled returns at once, and so
// does d <= 0. If the timer fires and ctx is cancelled before Sleep looks,
// which one wins is random, as with Real. A sleeper counts as waiting for
// BlockUntil.
func (f *Fake) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	t := f.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Advance moves the fake time on by d. It fires exactly the timers that
// are waiting when it is called and due by Now()+d, in deadline order (and
// arming order among equal deadlines); each receives its own deadline.
// Then Now() becomes Now()+d. See Fake for what code woken by it sees.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	end := f.now.Add(d)
	for _, t := range f.due(end) {
		f.remove(t)
		t.fire(t.when)
	}
	if end.After(f.now) {
		f.now = end
	}
}

// Step moves the fake time to the earliest waiting deadline and fires every
// timer due at that instant, in arming order. With nothing waiting it does
// nothing.
func (f *Fake) Step() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.waiting) == 0 {
		return
	}
	first := slices.MinFunc(f.waiting, func(a, b *fakeTimer) int { return a.when.Compare(b.when) })
	when := first.when
	for _, t := range f.due(when) {
		f.remove(t)
		t.fire(t.when)
	}
	if when.After(f.now) {
		f.now = when
	}
}

// due returns the waiting timers due by end, in (deadline, seq) order;
// f.mu is held.
func (f *Fake) due(end time.Time) []*fakeTimer {
	var due []*fakeTimer
	for _, t := range f.waiting {
		if !t.when.After(end) {
			due = append(due, t)
		}
	}
	slices.SortFunc(due, func(a, b *fakeTimer) int {
		if c := a.when.Compare(b.when); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})
	return due
}

// Mark returns a mark for BlockUntilNew: timers armed (or re-armed by
// Reset) after it count as new.
func (f *Fake) Mark() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seq
}

// BlockUntil returns once at least n timers or sleepers are waiting on f:
// the code under test has reached its wait. A timer left armed by a select
// that took another case counts too; use BlockUntilNew where that matters.
// If the count is not reached within 15 s of real time, it panics with
// "clock: BlockUntil(n): k waiting". A panic rather than a testing.TB, so
// it can be called from any goroutine and the signature stays small. On
// the test's goroutine the panic fails that test; on any other it crashes
// the whole test binary, with the same message.
func (f *Fake) BlockUntil(n int) {
	f.block(fmt.Sprintf("BlockUntil(%d)", n), n, func(*fakeTimer) bool { return true })
}

// BlockUntilNew is BlockUntil counting only the timers armed after mark
// (see Mark). It panics with "clock: BlockUntilNew(n): k waiting" after
// 15 s of real time.
func (f *Fake) BlockUntilNew(mark uint64, n int) {
	f.block(fmt.Sprintf("BlockUntilNew(%d)", n), n, func(t *fakeTimer) bool { return t.seq > mark })
}

func (f *Fake) block(name string, n int, counts func(*fakeTimer) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := func() int {
		k := 0
		for _, t := range f.waiting {
			if counts(t) {
				k++
			}
		}
		return k
	}
	expired := false
	ceiling := time.AfterFunc(blockCeiling, func() {
		f.mu.Lock()
		expired = true
		f.changed.Broadcast()
		f.mu.Unlock()
	})
	defer ceiling.Stop()
	for {
		k := count()
		if k >= n {
			return
		}
		if expired {
			panic(fmt.Sprintf("clock: %s: %d waiting", name, k))
		}
		f.changed.Wait()
	}
}

// Waiting returns how many timers and sleepers are waiting on f.
func (f *Fake) Waiting() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waiting)
}

// arm sets t to fire d after now; f.mu is held.
func (f *Fake) arm(t *fakeTimer, d time.Duration) {
	t.when = f.now.Add(d)
	f.seq++
	t.seq = f.seq
	if d <= 0 {
		t.fire(f.now)
		return
	}
	f.waiting = append(f.waiting, t)
	f.changed.Broadcast()
}

// remove takes t off the waiting list and reports whether it was on it;
// f.mu is held.
func (f *Fake) remove(t *fakeTimer) bool {
	for i, w := range f.waiting {
		if w == t {
			f.waiting = slices.Delete(f.waiting, i, i+1)
			f.changed.Broadcast()
			return true
		}
	}
	return false
}

type fakeTimer struct {
	f    *Fake
	c    chan time.Time
	when time.Time
	seq  uint64
}

func (t *fakeTimer) C() <-chan time.Time { return t.c }

// fire delivers v on c; c has room, as Stop and Reset drain it.
func (t *fakeTimer) fire(v time.Time) {
	select {
	case t.c <- v:
	default:
	}
}

// drain drops a fired value not yet received and reports whether there
// was one; t.f.mu is held.
func (t *fakeTimer) drain() bool {
	select {
	case <-t.c:
		return true
	default:
		return false
	}
}

// Stop stops t. As time.Timer since Go 1.23, it reports true if t was
// waiting or had fired with a value not yet received (now dropped).
func (t *fakeTimer) Stop() bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	drained := t.drain()
	removed := t.f.remove(t)
	return removed || drained
}

// Reset re-arms t to fire d from now. As time.Timer since Go 1.23, it
// drops a value not yet received and reports true if t was waiting or had
// such a value.
func (t *fakeTimer) Reset(d time.Duration) bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	drained := t.drain()
	removed := t.f.remove(t)
	t.f.arm(t, d)
	return removed || drained
}
