package agent

import (
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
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

// heldScrub is the scrubber of one held assignment, made once for it.
type heldScrub struct {
	as *model.Assignment
	s  scrubber
}

// heldScrubber is the scrubber of the assignment the node holds, for the
// containers' errors in a report between applies: the one its apply made,
// or one made from it once, opening it (toStates asks only when an error is
// there to scrub). One that does not open withholds every text. Callers
// hold a.mu (the key ring, a.scrubHeld).
func (a *Agent) heldScrubber() scrubber {
	held := a.heldAssignment()
	if held != nil && a.scrubHeld.as == held {
		return a.scrubHeld.s
	}
	opened, err := a.openAssignment(held)
	s := scrubber{withhold: true}
	if err == nil {
		s = newScrubber(opened)
	}
	a.scrubHeld = heldScrub{as: held, s: s}
	return s
}

// notePullPassword records a registry password opened for a pull, for the
// scrubber of the apply it serves (takePullPasswords). Safe from any
// goroutine.
func (a *Agent) notePullPassword(pw string) {
	if pw == "" {
		return
	}
	a.pullMu.Lock()
	defer a.pullMu.Unlock()
	if !slices.Contains(a.pullPWs, pw) {
		a.pullPWs = append(a.pullPWs, pw)
	}
}

// takePullPasswords returns the registry passwords opened since it last ran,
// and forgets them.
func (a *Agent) takePullPasswords() []string {
	a.pullMu.Lock()
	defer a.pullMu.Unlock()
	out := a.pullPWs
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
