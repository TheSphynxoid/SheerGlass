package upgrade

import "testing"

func TestUpgradeRuns(t *testing.T) {
	for s, want := range map[LockState]bool{LockUnreadable: true, LockNoFile: false, LockFree: false, LockUnsure: false, LockIsHeld: true} {
		if s.UpgradeRuns() != want {
			t.Errorf("%v: %v", s, !want)
		}
	}
}
