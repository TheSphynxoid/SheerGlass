package api

import (
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The Updates page shows the last check, the security answer and when the
// releases were read, each from its own file. After the clock was set back
// they say the same of one check: up to 2 minutes ahead is now, more is a
// wrong clock.
func TestTheUpdatesPageAgreesWithItself(t *testing.T) {
	s := newSecFixture(t, "v0.5.1", nil)
	s.paths.Check = strings.TrimSuffix(s.paths.Security, "security.json") + "check.json"
	s.svc.updatePaths = s.paths
	s.svc.readLock = func(string) upgrade.LockState { return upgrade.LockFree }
	right := time.Now().UTC().Truncate(time.Second)
	for _, c := range []struct {
		ahead time.Duration
		fine  bool
	}{{-time.Minute, true}, {time.Minute, true}, {110 * time.Second, true}, {time.Hour, false}} {
		at := right.Add(c.ahead)
		s.now = at.Add(time.Minute) // write puts the check a minute before
		s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.5.1")
		if err := upgrade.WriteCheckRun(s.paths.Check, upgrade.CheckRun{StartedAt: at.Add(-time.Second), EndedAt: at}); err != nil {
			t.Fatal(err)
		}
		s.now = right
		i, err := s.svc.UpdateInfo(t.Context(), Actor{Org: org, Name: "owner", Operator: true})
		if err != nil {
			t.Fatal(err)
		}
		done := i.Check.State == UpdateCheckDone
		if done != c.fine || i.Security.CheckFailed == c.fine || i.CheckedAt.IsZero() == c.fine {
			t.Errorf("%v ahead: check %+v, security %+v, releases read at %v", c.ahead, i.Check, i.Security, i.CheckedAt)
		}
		if !c.fine && (!strings.Contains(i.Check.Message, "dated in the future") || !strings.Contains(i.Security.Reason, i.Check.Message)) {
			t.Errorf("%v ahead: two reasons: %q and %q", c.ahead, i.Check.Message, i.Security.Reason)
		}
	}
}
