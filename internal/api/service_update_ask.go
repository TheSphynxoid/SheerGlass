package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// A release check on request. The check is the root side's, the one its
// timer starts: this server asks for it by writing a file that
// sheerglass-update-check.path watches, and reads in check.json how it goes.

// UpdateCheck is the last release check, or the one asked for or running.
type UpdateCheck struct {
	// State is "asked", "running", "done", "failed" or "not_started" (asked
	// for, and the box did not begin); "" when nothing is known of any, or
	// Message says why that can't be told.
	State     string    `json:"state"`
	AskedAt   time.Time `json:"asked_at"`   // the last request of this server; zero for none
	StartedAt time.Time `json:"started_at"` // zero when it did not begin, or its time is not known
	EndedAt   time.Time `json:"ended_at"`   // zero until it ends
	// Message says why it failed or did not start, and what to run.
	Message string `json:"message"`
	// ByHand is set when this box can't be asked: why, and what to run
	// there instead.
	ByHand string `json:"by_hand"`
}

// The states of an UpdateCheck.
const (
	UpdateCheckAsked      = "asked"
	UpdateCheckRunning    = "running"
	UpdateCheckDone       = "done"
	UpdateCheckFailed     = "failed"
	UpdateCheckNotStarted = "not_started"
)

const (
	// updateCheckEvery is the least time between two checks on request.
	updateCheckEvery = time.Minute
	// updateCheckPickup is how long the box may take to begin one; it takes
	// a second.
	updateCheckPickup = time.Minute
	// updateCheckLimit is how long one can run, where the lock can't tell: the service's
	// TimeoutStartSec, and the time systemd gives it to stop.
	updateCheckLimit = 17 * time.Minute
)

const (
	updateCheckRun     = "To check now, run `sudo systemctl start " + units.CheckService + "` on the box"
	updateCheckJournal = "`journalctl -u " + units.CheckService + "` on the box says what went wrong."
	updateCheckNoState = "Checking on request needs state_dir /var/lib/sheerglassd; set it in sheerglassd.yaml and run sheerglassd install-units."
	updateCheckNoUnit  = "This box can't be asked to check: its unit " + units.CheckPath + " is missing (an older release's units), or was changed by hand. " +
		updateCheckRun + ". To be able to ask, write the units anew: `sudo sheerglassd install-units && sudo systemctl enable --now " + units.CheckPath + "`."
	updateCheckOff = "This box can't be asked to check: its unit " + units.CheckPath + " is off. " +
		updateCheckRun + ". To be able to ask, turn it on: `sudo systemctl enable --now " + units.CheckPath + "`."
	updateCheckNotStarted = "The box did not say within a minute that it began: " + units.CheckPath + " has stopped, or the check can't write what it does (the disk is full, say). " +
		updateCheckRun + "; `journalctl -u " + units.CheckService + "` says what went wrong. If the unit has stopped: `sudo systemctl enable --now " + units.CheckPath + "`."
)

// updateCheckAt tells from the files how the last check stands at now: req
// is this server's request, run and sec what the root side wrote; nil for
// none. lock must have been read before run, or a check that ended in between
// looks killed. A time that upgrade.Age refuses, in the future, says nothing:
// the clock was wrong then, or is.
func updateCheckAt(now time.Time, req *upgrade.CheckRequest, run *upgrade.CheckRun, sec *upgrade.SecurityFile, lock upgrade.LockState) *UpdateCheck {
	out := &UpdateCheck{}
	since := func(at time.Time) time.Duration { age, _ := upgrade.Age(at, now); return age }
	if req != nil && inFuture(req.AskedAt, now) {
		req = nil
	}
	wrongClock := false
	if run != nil && (inFuture(run.StartedAt, now) || inFuture(run.EndedAt, now)) {
		run, wrongClock = nil, true
	}
	if sec != nil && inFuture(sec.CheckedAt, now) {
		sec, wrongClock = nil, true
	}
	if sec != nil && sec.CheckedAt.IsZero() {
		sec = nil
	}
	if req != nil {
		out.AskedAt = req.AskedAt
	}
	running := run != nil && run.EndedAt.IsZero() && lock != upgrade.LockFree && since(run.StartedAt) < updateCheckLimit
	// One that was about to end when it was asked for counts too: the box
	// doesn't begin a second one meanwhile.
	answered := req == nil || run != nil && (!run.StartedAt.Before(req.AskedAt) || !run.EndedAt.Before(req.AskedAt))
	if !running && lock == upgrade.LockIsHeld {
		// It has not written that it began, or can't, or with a wrong clock.
		out.State = UpdateCheckRunning
		return out
	}
	// What a check found is written even if its beginning or its end was not.
	if sec != nil && !running && (!answered && !sec.CheckedAt.Before(req.AskedAt) ||
		run != nil && run.EndedAt.IsZero() && !sec.CheckedAt.Before(run.StartedAt)) {
		run, answered = nil, true
	}
	if !running && !answered {
		out.State = UpdateCheckAsked
		if since(req.AskedAt) >= updateCheckPickup {
			out.State, out.Message = UpdateCheckNotStarted, updateCheckNotStarted
		}
		return out
	}
	problem := ""
	switch {
	case run == nil && sec == nil:
		if wrongClock {
			out.Message = wrongClockText
		}
		return out
	case run == nil: // the last check was an older release's, or could not write check.json
		out.EndedAt, problem = sec.CheckedAt, sec.Problem
		if problem == "" {
			out.State = UpdateCheckDone
			return out
		}
	default:
		out.StartedAt, out.EndedAt = run.StartedAt, run.EndedAt
		switch {
		case running:
			out.State = UpdateCheckRunning
			return out
		case run.EndedAt.IsZero():
			out.State, out.Message = UpdateCheckFailed, "The check did not finish. "+updateCheckJournal
			return out
		case !run.Failed:
			out.State = UpdateCheckDone
			return out
		}
		if sec != nil && !sec.CheckedAt.Before(run.StartedAt) {
			problem = sec.Problem
		}
	}
	out.State = UpdateCheckFailed
	switch problem {
	case "":
		out.Message = "The check failed."
	case upgrade.SecurityUnreachable:
		out.Message = "GitHub gave no usable answer, or release.yaml or its token could not be read."
	default:
		out.Message = problemText(problem)
	}
	out.Message += " " + updateCheckJournal
	return out
}

// updateCheckByHand says why the box can't be asked for a check and what to
// run instead; "" when it can. It reads the unit that takes the request:
// one of an older release is not there, and one that is masked or changed
// may not name the file.
func (s *Service) updateCheckByHand() string {
	if s.updatePaths.CheckRequest == "" {
		return updateCheckNoState
	}
	b, err := os.ReadFile(s.updatePaths.CheckUnit)
	if err != nil {
		return updateCheckNoUnit
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	const target = "multi-user.target"
	for _, l := range []string{"PathChanged=" + s.updatePaths.CheckRequest, "Unit=" + units.CheckService, "WantedBy=" + target} {
		if !slices.Contains(lines, l) {
			return updateCheckNoUnit
		}
	}
	// What `systemctl enable` makes and `disable` takes away.
	dir, name := filepath.Split(s.updatePaths.CheckUnit)
	if _, err := os.Lstat(filepath.Join(dir, target+".wants", name)); errors.Is(err, os.ErrNotExist) {
		return updateCheckOff
	}
	return ""
}

// updateCheck is how the last check stands, for the default org.
func (s *Service) updateCheck(now time.Time) *UpdateCheck {
	p := s.updatePaths
	// The lock before check.json, so that a check which ends in between does
	// not look killed. One that begins in between would: then both again.
	var run *upgrade.CheckRun
	var lock upgrade.LockState
	for range 3 {
		before := run
		lock = s.lockState(p.CheckLock)
		run = readOptional(p.Check, upgrade.ReadCheckRun)
		if lock != upgrade.LockFree || run == nil || !run.EndedAt.IsZero() ||
			before != nil && before.StartedAt.Equal(run.StartedAt) {
			break
		}
	}
	out := updateCheckAt(now, readOptional(p.CheckRequest, upgrade.ReadCheckRequest), run, readOptional(p.Security, upgrade.ReadSecurity), lock)
	out.ByHand = s.updateCheckByHand()
	return out
}

// RequestUpdateCheck asks the box to look for releases now, and answers how
// the check stands. One that was asked for or runs is not asked for again;
// within a minute of the last one, however it was started, it refuses.
func (s *Service) RequestUpdateCheck(ctx context.Context, a Actor) (*UpdateCheck, error) {
	if a.Org != s.settings.DefaultOrg() {
		return nil, serviceErr(KindForbidden, "updates belong to the default org")
	}
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	now := s.now().UTC()
	c := s.updateCheck(now)
	if c.ByHand != "" {
		if s.updatePaths.CheckRequest == "" {
			return nil, serviceErr(KindUnavailable, "%s", c.ByHand)
		}
		return nil, serviceErr(KindConflict, "%s", c.ByHand)
	}
	if c.State == UpdateCheckAsked || c.State == UpdateCheckRunning {
		return c, nil
	}
	last := c.AskedAt
	if c.StartedAt.After(last) {
		last = c.StartedAt
	}
	age, _ := upgrade.Age(last, now)
	if wait := updateCheckEvery - age; !last.IsZero() && wait > 0 {
		return nil, serviceErr(KindRateLimited, "The box checked less than a minute ago. Ask again in %d seconds.", int(wait/time.Second)+1)
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "upgrade.check_requested", Target: "sheerglass"}); err != nil {
		return nil, requestNotWritten(err)
	}
	if err := upgrade.WriteCheckRequest(s.updatePaths.CheckRequest, upgrade.CheckRequest{AskedAt: now}); err != nil {
		return nil, requestNotWritten(err)
	}
	return s.updateCheck(now), nil
}

func (s *Server) handleRequestUpdateCheck(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.RequestUpdateCheck(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, out)
}

// RequestUpdateCheck asks the box to look for releases now
// (POST /v1/update/check).
func (c *Client) RequestUpdateCheck(ctx context.Context) (*UpdateCheck, error) {
	var out UpdateCheck
	if _, err := c.do(ctx, http.MethodPost, "/v1/update/check", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
