package clock

import (
	"context"
	"runtime"
	"sync"
	"time"
)

// Fake is a Clock that moves only when a test calls Advance. It is safe for
// concurrent use.
type Fake struct {
	mu      sync.Mutex
	changed *sync.Cond // signalled when the set of waiting timers changes
	now     time.Time
	seq     uint64       // creation order, to fire timers with equal deadlines in order
	waiting []*fakeTimer // active timers, sleepers' included
}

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
// ctx is cancelled first. A sleeper counts as waiting for BlockUntil.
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

// Advance moves the fake time on by d, firing every timer whose deadline
// falls within it in deadline order (creation order among equals). While a
// timer fires, Now returns its deadline. Timers created or reset while
// Advance runs (by the code it wakes) are honoured if they fall due
// before it ends.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	end := f.now.Add(d)
	for {
		next := -1
		for i, t := range f.waiting {
			if t.when.After(end) {
				continue
			}
			if next < 0 || t.when.Before(f.waiting[next].when) ||
				(t.when.Equal(f.waiting[next].when) && t.seq < f.waiting[next].seq) {
				next = i
			}
		}
		if next < 0 {
			break
		}
		t := f.waiting[next]
		if t.when.After(f.now) {
			f.now = t.when
		}
		f.remove(t)
		t.fire(f.now)
		// Give goroutines woken by the fire a chance to run, and rescan:
		// a timer they create meanwhile is seen by this Advance. A test
		// that needs such a timer for certain calls BlockUntil and
		// Advances again.
		f.mu.Unlock()
		runtime.Gosched()
		f.mu.Lock()
	}
	if end.After(f.now) {
		f.now = end
	}
}

// BlockUntil returns once at least n timers or sleepers are waiting on f:
// the code under test has reached its wait. It does not time out; the
// test's own deadline catches a wait that never comes.
func (f *Fake) BlockUntil(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(f.waiting) < n {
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
			f.waiting = append(f.waiting[:i], f.waiting[i+1:]...)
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

// fire delivers now on c; c has room, as Stop and Reset drain it.
func (t *fakeTimer) fire(now time.Time) {
	select {
	case t.c <- now:
	default:
	}
}

// drain drops a fired value not yet received, as time.Timer does since Go
// 1.23; t.f.mu is held.
func (t *fakeTimer) drain() {
	select {
	case <-t.c:
	default:
	}
}

// Stop stops t and reports whether it was waiting.
func (t *fakeTimer) Stop() bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	t.drain()
	return t.f.remove(t)
}

// Reset re-arms t to fire d from now and reports whether it was waiting.
func (t *fakeTimer) Reset(d time.Duration) bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	t.drain()
	was := t.f.remove(t)
	t.f.arm(t, d)
	return was
}
