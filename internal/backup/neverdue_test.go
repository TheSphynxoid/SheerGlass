package backup

import (
	"context"
	"testing"
	"time"
)

// A schedule that never fires (the 30th of February) is never due: no
// backup at every tick.
func TestScheduleThatNeverFiresIsNeverDue(t *testing.T) {
	s := NewScheduler(&Restic{Runner: newFakeRunner()}, nil, t.TempDir(), t.TempDir(), func(context.Context, Result) error { return nil })
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	for i := range 10 {
		if s.isDue("wiki/files", "0 0 30 2 *", now.Add(time.Duration(i)*30*time.Second)) {
			t.Fatalf("due on tick %d", i)
		}
	}
}
