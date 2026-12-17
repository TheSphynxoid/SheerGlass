package agent

import (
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

// newScrubber is the scrubber of an opened assignment's secret values.
func newScrubber(opened *model.Assignment) scrubber {
	var values []string
	if opened != nil {
		for _, c := range opened.Containers {
			for _, name := range c.SecretEnv {
				if v := c.Env[name]; v != "" {
					values = append(values, v)
				}
			}
		}
	}
	return scrubber{set: redact.New(values...)}
}

// heldScrubber is the scrubber of the assignment the node holds, for the
// containers' errors in a report between applies. It opens the assignment,
// so toStates asks for it only when an error is there to scrub; one that
// does not open withholds every text. Callers hold a.mu (the key ring).
func (a *Agent) heldScrubber() scrubber {
	opened, err := a.openAssignment(a.heldAssignment())
	if err != nil {
		return scrubber{withhold: true}
	}
	return newScrubber(opened)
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
