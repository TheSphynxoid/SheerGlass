package clock

import (
	"context"
	"errors"
	"testing"
	"time"
)

// These tests must never call t.Parallel: some shorten blockCeiling, a
// package variable.

var start = time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)

// fired reports the value on c, or false if none is there yet. Fake timers
// fire synchronously in Advance, so a non-blocking receive is exact.
func fired(c <-chan time.Time) (time.Time, bool) {
	select {
	case v := <-c:
		return v, true
	default:
		return time.Time{}, false
	}
}

func TestAdvanceFiresInDeadlineOrder(t *testing.T) {
	f := NewFake(start)
	t3 := f.NewTimer(3 * time.Second)
	t1 := f.NewTimer(time.Second)
	t2 := f.NewTimer(2 * time.Second)
	later := f.NewTimer(10 * time.Second)

	f.Advance(5 * time.Second)

	// Each timer fired with the fake time at its own deadline, which the
	// clock reaches only by moving forward through them in order.
	for i, tm := range []Timer{t1, t2, t3} {
		want := start.Add(time.Duration(i+1) * time.Second)
		got, ok := fired(tm.C())
		if !ok || !got.Equal(want) {
			t.Errorf("timer %ds: fired=%v at %v, want %v", i+1, ok, got, want)
		}
	}
	if _, ok := fired(later.C()); ok {
		t.Error("a timer due after the advance fired")
	}
	if got := f.Now(); !got.Equal(start.Add(5 * time.Second)) {
		t.Errorf("Now = %v, want start+5s", got)
	}
	if n := f.Waiting(); n != 1 {
		t.Errorf("Waiting = %d, want 1", n)
	}
}

func TestChainedTimersStepOneLinkPerAdvance(t *testing.T) {
	f := NewFake(start)
	var seen []time.Time
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 3 {
			<-f.After(time.Second)
			seen = append(seen, f.Now())
		}
	}()
	for range 3 {
		f.BlockUntil(1)
		f.Advance(time.Second)
	}
	<-done
	for i, got := range seen {
		if want := start.Add(time.Duration(i+1) * time.Second); !got.Equal(want) {
			t.Errorf("wake %d at %v, want %v", i, got, want)
		}
	}
}

func TestWokenCodeSeesTheEndAndArmsFromIt(t *testing.T) {
	f := NewFake(start)
	woke := make(chan time.Time, 1)
	second := make(chan (<-chan time.Time), 1)
	go func() {
		<-f.After(time.Second)
		woke <- f.Now()
		second <- f.After(time.Second)
	}()
	f.BlockUntil(1)
	mark := f.Mark()
	f.Advance(3 * time.Second) // fires the first timer only

	if got := <-woke; !got.Equal(start.Add(3 * time.Second)) {
		t.Errorf("woken code saw Now = %v, want start+3s (the end of the step)", got)
	}
	f.BlockUntilNew(mark, 1)
	c := <-second
	f.Advance(999 * time.Millisecond)
	if _, ok := fired(c); ok {
		t.Fatal("a timer armed by woken code was not armed from the end of the step")
	}
	f.Advance(time.Millisecond)
	if got, ok := fired(c); !ok || !got.Equal(start.Add(4*time.Second)) {
		t.Errorf("second timer: fired=%v at %v, want start+4s", ok, got)
	}
}

func TestEqualDeadlinesFireInArmingOrder(t *testing.T) {
	f := NewFake(start)
	b := f.NewTimer(2 * time.Second)
	a := f.NewTimer(time.Second)
	c := f.NewTimer(2 * time.Second)
	f.NewTimer(time.Hour)
	f.mu.Lock()
	due := f.due(start.Add(2 * time.Second))
	f.mu.Unlock()
	want := []Timer{a, b, c}
	if len(due) != len(want) {
		t.Fatalf("%d timers due, want %d", len(due), len(want))
	}
	for i := range want {
		if due[i] != want[i] {
			t.Errorf("due[%d] is not the timer armed for that place", i)
		}
	}
}

func TestStep(t *testing.T) {
	f := NewFake(start)
	f.Step() // nothing waiting: nothing happens
	if !f.Now().Equal(start) {
		t.Fatal("Step with nothing waiting moved the time")
	}
	a := f.NewTimer(2 * time.Second)
	b := f.NewTimer(2 * time.Second)
	c := f.NewTimer(5 * time.Second)

	f.Step()
	if got := f.Now(); !got.Equal(start.Add(2 * time.Second)) {
		t.Errorf("Now after first Step = %v, want start+2s", got)
	}
	for i, tm := range []Timer{a, b} {
		if got, ok := fired(tm.C()); !ok || !got.Equal(start.Add(2*time.Second)) {
			t.Errorf("timer %d: fired=%v at %v, want start+2s", i, ok, got)
		}
	}
	if _, ok := fired(c.C()); ok {
		t.Error("Step fired a later timer")
	}
	f.Step()
	if got, ok := fired(c.C()); !ok || !got.Equal(start.Add(5*time.Second)) {
		t.Errorf("third timer: fired=%v at %v, want start+5s", ok, got)
	}
	if got := f.Now(); !got.Equal(start.Add(5 * time.Second)) {
		t.Errorf("Now after second Step = %v, want start+5s", got)
	}
}

func TestZeroDurationFiresAtOnce(t *testing.T) {
	f := NewFake(start)
	if got, ok := fired(f.After(0)); !ok || !got.Equal(start) {
		t.Errorf("After(0): fired=%v at %v", ok, got)
	}
	if f.Waiting() != 0 {
		t.Error("a fired timer is still waiting")
	}
}

func TestStop(t *testing.T) {
	f := NewFake(start)
	tm := f.NewTimer(time.Second)
	if !tm.Stop() {
		t.Error("Stop on a waiting timer returned false")
	}
	if tm.Stop() {
		t.Error("Stop on a stopped timer returned true")
	}
	f.Advance(time.Hour)
	if _, ok := fired(tm.C()); ok {
		t.Error("a stopped timer fired")
	}

	// Stop after a fire nobody received drops the stale value.
	tm = f.NewTimer(time.Second)
	f.Advance(time.Second)
	if !tm.Stop() {
		t.Error("Stop on a fired, unreceived timer returned false (Go 1.23+ returns true)")
	}
	if _, ok := fired(tm.C()); ok {
		t.Error("a stale value survived Stop")
	}

	// Stop after a fire that was received reports false.
	tm = f.NewTimer(time.Second)
	f.Advance(time.Second)
	<-tm.C()
	if tm.Stop() {
		t.Error("Stop on a fired, received timer returned true")
	}

	// The drain idiom does not block.
	tm = f.NewTimer(time.Second)
	f.Advance(time.Second)
	if !tm.Stop() {
		<-tm.C()
	}
}

func TestReset(t *testing.T) {
	f := NewFake(start)
	tm := f.NewTimer(time.Second)
	if !tm.Reset(3 * time.Second) {
		t.Error("Reset on a waiting timer returned false")
	}
	f.Advance(2 * time.Second)
	if _, ok := fired(tm.C()); ok {
		t.Error("a reset timer fired at its old deadline")
	}
	f.Advance(time.Second)
	if got, ok := fired(tm.C()); !ok || !got.Equal(start.Add(3*time.Second)) {
		t.Errorf("reset timer: fired=%v at %v, want start+3s", ok, got)
	}

	// Reset after a fire nobody received drops the stale value and re-arms.
	tm = f.NewTimer(time.Second)
	f.Advance(time.Second)
	if !tm.Reset(time.Second) {
		t.Error("Reset on a fired, unreceived timer returned false (Go 1.23+ returns true)")
	}
	if _, ok := fired(tm.C()); ok {
		t.Error("a stale value survived Reset")
	}
	f.Advance(time.Second)
	if got, ok := fired(tm.C()); !ok || !got.Equal(start.Add(5*time.Second)) {
		t.Errorf("re-armed timer: fired=%v at %v, want start+5s", ok, got)
	}

	// Reset on a stopped timer arms it again.
	tm.Stop()
	if tm.Reset(time.Second) {
		t.Error("Reset on a stopped timer returned true")
	}
	f.Advance(time.Second)
	if _, ok := fired(tm.C()); !ok {
		t.Error("a timer reset after Stop did not fire")
	}
}

func TestSleepReturnsOnAdvance(t *testing.T) {
	f := NewFake(start)
	errc := make(chan error, 1)
	go func() { errc <- f.Sleep(context.Background(), 5*time.Second) }()

	f.BlockUntil(1)
	f.Advance(4 * time.Second)
	select {
	case err := <-errc:
		// The sleeper's timer had not fired, so it cannot have returned.
		t.Fatalf("Sleep returned %v before its time", err)
	default:
	}
	f.Advance(time.Second)
	if err := <-errc; err != nil {
		t.Errorf("Sleep = %v, want nil", err)
	}
}

func TestSleepReturnsOnCancel(t *testing.T) {
	f := NewFake(start)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- f.Sleep(ctx, time.Hour) }()

	f.BlockUntil(1)
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Errorf("Sleep = %v, want context.Canceled", err)
	}
	if n := f.Waiting(); n != 0 {
		t.Errorf("a cancelled sleeper is still waiting: Waiting = %d", n)
	}
	if err := f.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("Sleep on a cancelled ctx = %v, want context.Canceled", err)
	}
}

func TestBlockUntilReturnsOnceTheCodeWaits(t *testing.T) {
	f := NewFake(start)
	reached := make(chan struct{})
	go func() {
		f.BlockUntil(2)
		close(reached)
	}()

	// The code under test: two waits, started one after the other.
	f.NewTimer(time.Minute)
	select {
	case <-reached:
		t.Fatal("BlockUntil(2) returned with one timer waiting")
	default:
	}
	errc := make(chan error, 1)
	go func() { errc <- f.Sleep(context.Background(), time.Minute) }()
	<-reached

	f.Advance(time.Minute)
	if err := <-errc; err != nil {
		t.Errorf("Sleep = %v", err)
	}
	f.BlockUntil(0) // already true: returns at once
}

func TestBlockUntilNewIgnoresStaleTimers(t *testing.T) {
	f := NewFake(start)
	f.After(time.Hour) // left armed, as by a select that took another case
	mark := f.Mark()
	reached := make(chan struct{})
	go func() {
		f.BlockUntilNew(mark, 1)
		close(reached)
	}()
	f.BlockUntil(1) // satisfied by the stale timer alone
	select {
	case <-reached:
		t.Fatal("BlockUntilNew counted a timer armed before the mark")
	default:
	}
	tm := f.NewTimer(time.Minute)
	<-reached

	// A Reset re-arms, so the timer counts as new after a later mark.
	mark = f.Mark()
	tm.Reset(time.Minute)
	f.BlockUntilNew(mark, 1)
}

// panicOf runs fn and returns what it panicked with, or nil.
func panicOf(fn func()) (v any) {
	defer func() { v = recover() }()
	fn()
	return nil
}

func TestBlockUntilPanicsAtTheCeiling(t *testing.T) {
	blockCeiling = 50 * time.Millisecond
	t.Cleanup(func() { blockCeiling = 15 * time.Second })
	f := NewFake(start)
	f.NewTimer(time.Hour)
	if got, want := panicOf(func() { f.BlockUntil(2) }), "clock: BlockUntil(2): 1 waiting"; got != want {
		t.Errorf("panic = %v, want %q", got, want)
	}
	mark := f.Mark()
	if got, want := panicOf(func() { f.BlockUntilNew(mark, 1) }), "clock: BlockUntilNew(1): 0 waiting"; got != want {
		t.Errorf("panic = %v, want %q", got, want)
	}
}

func TestReal(t *testing.T) {
	if Real.Now().IsZero() {
		t.Error("Real.Now is zero")
	}
	<-Real.NewTimer(0).C()
	<-Real.After(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Real.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("Real.Sleep on a cancelled ctx = %v", err)
	}
	if err := Real.Sleep(ctx, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("Real.Sleep(0) on a cancelled ctx = %v", err)
	}
	if err := Real.Sleep(context.Background(), 0); err != nil {
		t.Errorf("Real.Sleep(0) = %v", err)
	}
	tm := Real.NewTimer(time.Hour)
	if !tm.Stop() {
		t.Error("Real timer Stop returned false")
	}
	if tm.Reset(time.Hour) {
		t.Error("Real timer Reset after Stop returned true")
	}
	tm.Stop()
}
