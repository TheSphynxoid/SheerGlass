package testwait

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests must never call t.Parallel: shortCeiling changes ceiling, a
// package variable.

// recorder is a testing.TB that records a Fatalf and stops its goroutine,
// as the real one does, without failing the test that runs it.
type recorder struct {
	testing.TB
	msg string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatalf(format string, args ...any) {
	r.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// run calls wait with a recorder on its own goroutine and returns the
// failure message, or "" if wait returned.
func run(wait func(testing.TB)) string {
	r := &recorder{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait(r)
	}()
	<-done
	return r.msg
}

// shortCeiling sets the test-only ceiling for the rest of the test.
func shortCeiling(t *testing.T) {
	ceiling = 50 * time.Millisecond
	t.Cleanup(func() { ceiling = Ceiling })
}

func TestForReturnsAtOnceOnATrueCondition(t *testing.T) {
	var calls atomic.Int32
	msg := run(func(tb testing.TB) {
		For(tb, "the thing", func() bool { calls.Add(1); return true })
	})
	if msg != "" {
		t.Fatalf("For failed: %s", msg)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("cond called %d times, want 1", n)
	}
}

func TestForReturnsOnceTheConditionHolds(t *testing.T) {
	var calls atomic.Int32
	msg := run(func(tb testing.TB) {
		For(tb, "the third check", func() bool { return calls.Add(1) >= 3 })
	})
	if msg != "" {
		t.Fatalf("For failed: %s", msg)
	}
}

func TestForFailsWithTheMessage(t *testing.T) {
	shortCeiling(t)
	msg := run(func(tb testing.TB) {
		For(tb, "the run", func() bool { return false })
	})
	if want := "the run did not happen within 50ms"; msg != want {
		t.Errorf("message = %q, want %q", msg, want)
	}
}

func TestForErrReturnsOnNil(t *testing.T) {
	msg := run(func(tb testing.TB) {
		ForErr(tb, "the run", func() error { return nil })
	})
	if msg != "" {
		t.Fatalf("ForErr failed: %s", msg)
	}
}

func TestForErrFailsWithTheLastError(t *testing.T) {
	shortCeiling(t)
	var calls atomic.Int32
	msg := run(func(tb testing.TB) {
		ForErr(tb, "the run", func() error {
			return fmt.Errorf("check %d: %w", calls.Add(1), errors.New("still pending"))
		})
	})
	last := fmt.Sprintf("check %d: still pending", calls.Load())
	if want := "the run did not happen within 50ms: " + last; msg != want {
		t.Errorf("message = %q, want %q", msg, want)
	}
	if !strings.Contains(msg, "still pending") {
		t.Errorf("message %q lacks the last error", msg)
	}
}

func TestCeilingIsGenerous(t *testing.T) {
	if Ceiling != 15*time.Second {
		t.Errorf("Ceiling = %v, want 15s", Ceiling)
	}
}
