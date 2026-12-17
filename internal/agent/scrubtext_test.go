package agent

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Text from Docker that quotes a secret value the agent gave a container, in
// any form, carries none of it into the log, the events or the report; a
// plain env value is left, and the error stays what it was for errors.Is.
func TestDockerTextLosesSecretValues(t *testing.T) {
	const secret, plain = "s3cr3t-api-key-value", "plain-setting"
	opened := &model.Assignment{Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": secret, "MODE": plain}, SecretEnv: []string{"API_KEY"}}}}
	s := newScrubber(opened)
	err := s.err(errors.Join(runtime.ErrRunHoldsNetwork, errors.New("invalid env API_KEY="+secret+" ("+base64.StdEncoding.EncodeToString([]byte(secret))+") MODE="+plain)))
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString([]byte(secret))[:8]) {
		t.Errorf("the error keeps the secret: %v", err)
	}
	if !strings.Contains(err.Error(), plain) {
		t.Errorf("a plain value is taken out too: %v", err)
	}
	if !errors.Is(err, runtime.ErrRunHoldsNetwork) {
		t.Error("errors.Is no longer sees through it")
	}
	if got := s.text("event: " + secret); strings.Contains(got, secret) {
		t.Errorf("an event keeps it: %q", got)
	}
	states := s.states([]api.ContainerState{{Name: "web", Error: "exited: " + secret}})
	if strings.Contains(states[0].Error, secret) {
		t.Errorf("a state keeps it: %q", states[0].Error)
	}
}
