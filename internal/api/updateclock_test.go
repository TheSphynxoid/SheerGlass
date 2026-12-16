package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// An upgrade whose stored date lies in the future, or is long past, says
// nothing by itself: whether one runs is told by the box's upgrade lock.

const aMonth = 30 * 24 * time.Hour

var runningStates = []string{upgrade.StateFetching, upgrade.StateVerified, upgrade.StateUpgrading}

// patchFixture is a v0.4.0 with a problem that the patch v0.4.5 fixes, and
// automatic patches on.
func patchFixture(t *testing.T, locked *bool) *secFixture {
	t.Helper()
	s := newSecFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	s.svc.readLock = func(string) upgrade.LockState {
		if *locked {
			return upgrade.LockIsHeld
		}
		return upgrade.LockFree
	}
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5", "v0.4.0")
	return s
}

func (s *secFixture) last(t *testing.T, state string, at time.Time) {
	t.Helper()
	if err := upgrade.WriteStatus(s.paths.Status, upgrade.Status{State: state, From: "v0.4.0", To: "v0.4.5", At: at}); err != nil {
		t.Fatal(err)
	}
}

func (s *secFixture) info(t *testing.T) *UpdateInfo {
	t.Helper()
	i, err := s.svc.UpdateInfo(context.Background(), Actor{Org: org, Name: "owner", Operator: true})
	if err != nil || i.Last == nil || i.Security == nil || len(i.Security.Fixes) != 1 {
		t.Fatalf("UpdateInfo = %+v, %v", i, err)
	}
	return i
}

func (s *secFixture) ask(version string) error {
	return s.svc.RequestUpdate(context.Background(), Actor{Org: org, Name: "owner", Operator: true}, version)
}

func TestAnUpgradeCutOffWhileTheClockWasAhead(t *testing.T) {
	for _, state := range runningStates {
		t.Run(state, func(t *testing.T) {
			locked := false
			s := patchFixture(t, &locked)
			right := s.now
			s.now = right.Add(aMonth)
			s.last(t, state, s.now)
			// While the clock is ahead it may run: one process hands over to
			// the next.
			if i := s.info(t); i.Last.State != state {
				t.Fatalf("with the clock ahead: %+v", i.Last)
			}
			wantKind(t, "asked by hand", s.ask("v0.4.5"), KindConflict)
			// The clock is right again.
			s.now = right
			i := s.info(t)
			if i.Last.State != upgrade.StateFailed || !strings.Contains(i.Last.Message, "interrupted") || !strings.Contains(i.Last.Message, "clock") {
				t.Fatalf("with the clock right: %+v", i.Last)
			}
			// Cut off while it changed the box, the patch itself may be the
			// reason, so automatic updates wait a day. The promise is one
			// that is kept.
			s.autoInstalls(t, state != upgrade.StateUpgrading)
			if state == upgrade.StateUpgrading {
				s.now = right.Add(autoRetryAfter - time.Second)
				s.autoInstalls(t, false)
				s.now = right.Add(autoRetryAfter)
				s.autoInstalls(t, true)
				s.now = right
			}
			if err := s.ask("v0.4.5"); err != nil {
				t.Fatalf("by hand: %v", err)
			}
		})
	}
}

// autoInstalls checks that automatic updates ask for the patch now, and that
// the server says so, or neither.
func (s *secFixture) autoInstalls(t *testing.T, want bool) {
	t.Helper()
	if f := s.info(t).Security.Fixes[0]; f.Automatic != want {
		t.Fatalf("automatic = %v, want %v: %+v", f.Automatic, want, f)
	}
	v, err := s.svc.AutoUpdate(context.Background(), org)
	if err != nil || (v == "v0.4.5") != want {
		t.Fatalf("AutoUpdate = %q, %v", v, err)
	}
	if want {
		if err := os.Remove(s.paths.Request); err != nil {
			t.Fatal(err)
		}
	}
}

// With the clock right all along.
func TestAnUpgradeCutOffLongAgo(t *testing.T) {
	for _, state := range runningStates {
		locked := false
		s := patchFixture(t, &locked)
		at := s.now.Add(-76 * time.Minute)
		s.last(t, state, at)
		changing := state == upgrade.StateUpgrading
		s.autoInstalls(t, !changing)
		if err := s.ask("v0.4.5"); err != nil {
			t.Fatalf("%s, by hand: %v", state, err)
		}
		if err := os.Remove(s.paths.Request); err != nil {
			t.Fatal(err)
		}
		if changing {
			s.now = at.Add(autoRetryAfter)
			s.autoInstalls(t, true)
		}
	}
}

// The outcome could not be written, and the server runs the release.
func TestAnUpgradeThatArrivedIsNotInterrupted(t *testing.T) {
	s := newSecFixture(t, "v0.4.5", nil)
	s.last(t, upgrade.StateUpgrading, s.now.Add(-2*time.Hour))
	if l := s.svc.lastUpgrade(s.now); l.State != upgrade.StateCompleted || !strings.Contains(l.Message, "could not be recorded") {
		t.Fatalf("%+v", l)
	}
}

func TestAClockThatMovesWhileAnUpgradeRuns(t *testing.T) {
	for _, moved := range []time.Duration{-aMonth, -3 * time.Minute, -time.Minute, aMonth} { // back, or ahead
		for _, state := range runningStates {
			locked := true
			s := patchFixture(t, &locked)
			s.last(t, state, s.now)
			s.now = s.now.Add(moved)
			if i := s.info(t); i.Last.State != state {
				t.Errorf("%s, moved by %s: %+v", state, moved, i.Last)
			}
			wantKind(t, "asked by hand", s.ask("v0.4.5"), KindConflict)
			if v, err := s.svc.AutoUpdate(context.Background(), org); err != nil || v != "" {
				t.Errorf("%s, moved by %s: AutoUpdate = %q, %v", state, moved, v, err)
			}
			if _, err := os.Stat(s.paths.Request); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s, moved by %s: a request was written", state, moved)
			}
		}
	}
}

// With automatic patches off nothing is promised, and the person can ask.
func TestNoPromiseAfterACutOffUpgradeWithPatchesOff(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5", "v0.4.0")
	s.last(t, upgrade.StateFetching, s.now.Add(aMonth))
	if f := s.info(t).Security.Fixes[0]; f.Automatic || f.InstallVersion != "v0.4.5" {
		t.Fatalf("fix = %+v", f)
	}
	if err := s.ask("v0.4.5"); err != nil {
		t.Fatal(err)
	}
}

// A failure dated in the future is not a day old for a month.
func TestAFailureFromTheFutureIsTriedAgain(t *testing.T) {
	now := time.Now()
	last := &upgrade.Status{State: upgrade.StateFailed, From: "v0.4.0", To: "v0.4.2", At: now.Add(aMonth)}
	if v, ok := autoPatchDecision("v0.4.0", []string{"v0.4.2"}, last, false, true, now, nil); !ok || v != "v0.4.2" {
		t.Fatalf("%q, %v", v, ok)
	}
	// A little ahead is now.
	last.At = now.Add(time.Second)
	if v, ok := autoPatchDecision("v0.4.0", []string{"v0.4.2"}, last, false, true, now, nil); ok {
		t.Fatalf("a second ahead: %q", v)
	}
	last.At = now.Add(aMonth)
	// But not one that began to change the box.
	last.Backup = "/b"
	if v, ok := autoPatchDecision("v0.4.0", []string{"v0.4.2"}, last, false, true, now, nil); ok {
		t.Fatalf("with a backup: %q", v)
	}
}

// A request that nothing picks up is stuck after 2 minutes, also when its
// file is dated in the future.
func TestARequestFromTheFutureGetsStuck(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	s := u.srv.Service()
	if err := upgrade.WriteRequest(u.paths.Request, upgrade.Request{Version: "v0.4.1"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ahead := now.Add(aMonth)
	if err := os.Chtimes(u.paths.Request, ahead, ahead); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after time.Duration
		stuck bool
	}{{0, false}, {UpdateStuckAfter, false}, {UpdateStuckAfter + time.Second, true}} {
		if pending, stuck, err := s.requestState(now.Add(c.after)); err != nil || !pending || stuck != c.stuck {
			t.Errorf("after %s: pending %v, stuck %v, %v", c.after, pending, stuck, err)
		}
	}
	// Another request starts anew.
	ahead = ahead.Add(time.Hour)
	if err := os.Chtimes(u.paths.Request, ahead, ahead); err != nil {
		t.Fatal(err)
	}
	if _, stuck, _ := s.requestState(now.Add(time.Hour)); stuck {
		t.Error("a new request is stuck at once")
	}
}

func TestAFullDiskIsNamed(t *testing.T) {
	err := requestNotWritten(fmt.Errorf("write: %w", syscall.ENOSPC))
	wantKind(t, "a full disk", err, KindUnavailable)
	if !strings.Contains(err.Error(), "full") || !strings.Contains(err.Error(), "df -h /var/lib/sheerglassd") {
		t.Errorf("%v", err)
	}
	if code, msg := ErrorStatus(err); code != http.StatusBadGateway || !strings.Contains(msg, "full") {
		t.Errorf("%d %q", code, msg)
	}
	other := errors.New("something else")
	if err := requestNotWritten(other); err != other {
		t.Errorf("%v", err)
	}
}
