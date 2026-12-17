package agent

import (
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
)

// scrubber takes the secret values the agent gave an assignment's containers
// out of text from Docker or another tool, in every form a tool may write
// them in (redact.Secrets), before the agent logs, stores or sends it: Docker
// may quote an env value in an error. A plain env value stays.
type scrubber struct{ values []string }

// newScrubber is the scrubber of an opened assignment's secret values.
func newScrubber(opened *model.Assignment) scrubber {
	var s scrubber
	if opened == nil {
		return s
	}
	for _, c := range opened.Containers {
		for _, name := range c.SecretEnv {
			if v := c.Env[name]; v != "" {
				s.values = append(s.values, v)
			}
		}
	}
	return s
}

func (s scrubber) text(t string) string { return redact.Secrets(t, s.values...) }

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

func (s scrubber) states(states []api.ContainerState) []api.ContainerState {
	for i := range states {
		states[i].Error = s.text(states[i].Error)
	}
	return states
}
