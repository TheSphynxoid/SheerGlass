package agent

import (
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// scrubber takes the secret values the agent gave an assignment's containers
// out of text from Docker or another tool, in every form a tool may write
// them in (redact.Secrets), before the agent logs, stores or sends it: Docker
// may quote an env value in an error. A plain env value stays. The forms are
// computed once, for every text of one apply or one report.
type scrubber struct {
	set *redact.Set
	// withhold: the values could not be told (the held assignment did not
	// open), so no text goes on at all.
	withhold bool
}

// newScrubber is the scrubber of an opened assignment's secret values: its
// containers' secret env values, its backup targets' passwords, and more
// (the registry passwords opened for its pulls).
func newScrubber(opened *model.Assignment, more ...string) scrubber {
	values := append(slices.Clone(more), secretEnvValues(opened)...)
	if opened != nil {
		for _, j := range opened.Backups {
			for _, t := range j.Targets {
				values = append(values, t.Password)
			}
		}
	}
	return scrubber{set: redact.New(values...)}
}

// secretEnvValues are the secret env values of an opened assignment's
// containers.
func secretEnvValues(opened *model.Assignment) []string {
	var values []string
	if opened == nil {
		return nil
	}
	for _, c := range opened.Containers {
		for _, name := range c.SecretEnv {
			if v := c.Env[name]; v != "" {
				values = append(values, v)
			}
		}
	}
	return values
}

// scrubKeep is the longest the agent keeps a held assignment's opened secret
// values (scrubHeld) and the registry passwords of pulls (pullPWs) in memory.
// The assignment stays sealed; its values are opened for an apply, or for a
// report that has a container's error to scrub, and are dropped once no
// container has one, once the held assignment changes, or after scrubKeep,
// whichever comes first. A report after that opens them again if it needs
// them.
const scrubKeep = 5 * time.Minute

// heldScrub is the scrubber of one held assignment, made at at.
type heldScrub struct {
	as *model.Assignment
	s  scrubber
	at time.Time
}

func (a *Agent) scrubNow() time.Time {
	if a.scrubClock != nil {
		return a.scrubClock.Now()
	}
	return time.Now()
}

// heldScrubber is the scrubber of the assignment the node holds, for the
// containers' errors in a report between applies: the one its apply made,
// or one made from it, opening it (toStates asks only when an error is
// there to scrub). It is kept for scrubKeep at most. One that does not open
// withholds every text. Callers hold a.mu (a.scrubHeld).
func (a *Agent) heldScrubber() scrubber {
	held := a.heldAssignment()
	now := a.scrubNow()
	if held != nil && a.scrubHeld.as == held && now.Sub(a.scrubHeld.at) < scrubKeep {
		return a.scrubHeld.s
	}
	opened, err := a.openAssignment(held)
	s := scrubber{withhold: true}
	if err == nil {
		s = newScrubber(opened)
	}
	a.scrubHeld = heldScrub{as: held, s: s, at: now}
	return s
}

// keepScrubber keeps s, the scrubber of as, while a container's error may
// need it again: only when states has an error and as is held. Otherwise
// the values it holds are dropped. Callers hold a.mu.
func (a *Agent) keepScrubber(as *model.Assignment, s scrubber, states []api.ContainerState) {
	if as != nil && as == a.heldAssignment() && hasError(states) {
		a.scrubHeld = heldScrub{as: as, s: s, at: a.scrubNow()}
		return
	}
	a.forgetScrubber()
}

// statesOf is toStates with the held assignment's scrubber, which is
// dropped when no container has an error. Callers hold a.mu.
func (a *Agent) statesOf(obs []runtime.Observed) []api.ContainerState {
	states := toStates(obs, a.heldScrubber)
	if !hasError(states) {
		a.forgetScrubber()
	}
	return states
}

func hasError(states []api.ContainerState) bool {
	for _, st := range states {
		if st.Error != "" {
			return true
		}
	}
	return false
}

// forgetScrubber drops the held assignment's opened secret values. Go cannot
// clear the strings: they go with the next collection.
func (a *Agent) forgetScrubber() { a.scrubHeld = heldScrub{} }

// expireScrub drops what is older than scrubKeep: the held scrubber and the
// registry passwords no apply took. Run at every report. Callers hold a.mu.
func (a *Agent) expireScrub() {
	now := a.scrubNow()
	if a.scrubHeld.as != nil && now.Sub(a.scrubHeld.at) >= scrubKeep {
		a.forgetScrubber()
	}
	a.pullMu.Lock()
	defer a.pullMu.Unlock()
	kept := a.pullPWs[:0]
	for _, p := range a.pullPWs {
		if now.Sub(p.at) < scrubKeep {
			kept = append(kept, p)
		}
	}
	clear(a.pullPWs[len(kept):])
	a.pullPWs = kept
}

// notePullPassword records a registry password opened for a pull, for the
// scrubber of the apply it serves (takePullPasswords), for scrubKeep at
// most. Safe from any goroutine.
func (a *Agent) notePullPassword(pw string) {
	if pw == "" {
		return
	}
	now := a.scrubNow()
	a.pullMu.Lock()
	defer a.pullMu.Unlock()
	for i := range a.pullPWs {
		if a.pullPWs[i].pw == pw {
			a.pullPWs[i].at = now
			return
		}
	}
	a.pullPWs = append(a.pullPWs, pullPW{pw: pw, at: now})
}

// pullPW is a registry password opened for a pull, and when.
type pullPW struct {
	pw string
	at time.Time
}

// takePullPasswords returns the registry passwords opened within scrubKeep,
// and forgets them all.
func (a *Agent) takePullPasswords() []string {
	now := a.scrubNow()
	a.pullMu.Lock()
	defer a.pullMu.Unlock()
	var out []string
	for _, p := range a.pullPWs {
		if now.Sub(p.at) < scrubKeep {
			out = append(out, p.pw)
		}
	}
	a.pullPWs = nil
	return out
}

// noScrub is for states whose errors are never sent (the watcher's shape).
func noScrub() scrubber { return scrubber{} }

func (s scrubber) text(t string) string {
	if s.withhold && t != "" {
		return redact.Marker
	}
	return s.set.Text(t)
}

// scrubbedError is an error whose text is scrubbed, and which unwraps to the
// original for errors.Is.
type scrubbedError struct {
	msg string
	err error
}

func (e scrubbedError) Error() string { return e.msg }
func (e scrubbedError) Unwrap() error { return e.err }

func (s scrubber) err(err error) error {
	if err == nil {
		return nil
	}
	return scrubbedError{msg: s.text(err.Error()), err: err}
}
