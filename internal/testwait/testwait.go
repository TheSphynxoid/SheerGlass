// Package testwait lets a test wait for an event rather than for a span of
// time. The ceiling is generous and is reached only when something is
// broken, so a slow machine makes a test slower, never failed.
package testwait

import (
	"testing"
	"time"
)

// Ceiling is how long For and ForErr wait before failing the test.
const Ceiling = 15 * time.Second

// poll is how often the condition is checked.
const poll = 10 * time.Millisecond

// ceiling is Ceiling, shortened by this package's own tests only.
var ceiling = Ceiling

// For returns once cond is true, checking it at once and then every 10 ms.
// If cond is still false after Ceiling, it fails the test with
// "<what> did not happen within <Ceiling>".
func For(t testing.TB, what string, cond func() bool) {
	t.Helper()
	ForErr(t, what, func() error {
		if cond() {
			return nil
		}
		return errNotYet
	})
}

// ForErr is For with a condition that says why it is not met: it returns
// once cond returns nil, and the failure message carries the last error.
func ForErr(t testing.TB, what string, cond func() error) {
	t.Helper()
	limit := ceiling
	deadline := time.Now().Add(limit)
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		err := cond()
		if err == nil {
			return
		}
		if !time.Now().Before(deadline) {
			if err == errNotYet {
				t.Fatalf("%s did not happen within %v", what, limit)
			}
			t.Fatalf("%s did not happen within %v: %v", what, limit, err)
			return
		}
		<-tick.C
	}
}

type notYet struct{}

func (notYet) Error() string { return "not yet" }

var errNotYet error = notYet{}
