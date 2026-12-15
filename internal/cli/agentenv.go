package cli

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// agentEnvVars are the variables an agent's environment sets (Q-B): any one
// non-empty marks the environment as an agent's.
var agentEnvVars = []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "GEMINI_CLI", "CURSOR_AGENT"}

// agentEnvSuspected reports whether getenv describes an agent's environment.
func agentEnvSuspected(getenv func(string) string) bool {
	for _, v := range agentEnvVars {
		if getenv(v) != "" {
			return true
		}
	}
	return false
}

// agentEnvWarning is printed once per command when an agent's environment
// uses a person's token.
const agentEnvWarning = "warning: an agent environment is using your own token: to SheerGlass this agent is you (no modes, no approvals). Give it its own access: sheerglass login --agent, or tokens create --agent."

// personToken is whether a token file holds a person's token: not an
// agent's (a login --agent file, or a pasted agent token). The CLI cannot
// tell a personal token from an integration's; the server ignores the hint
// on an integration's request.
func (t tokenFile) personToken() bool {
	return !t.agent() && !strings.HasPrefix(t.Access, "sga_")
}

// hintAgentEnv warns (once per command) and marks cl's requests when an
// agent's environment uses a person's token.
func (c *CLI) hintAgentEnv(cl *api.Client, tf tokenFile) {
	getenv := c.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if !tf.personToken() || !agentEnvSuspected(getenv) {
		return
	}
	if !c.agentEnvWarned {
		c.agentEnvWarned = true
		fmt.Fprintln(c.Stderr, agentEnvWarning)
	}
	if cl.Header == nil {
		cl.Header = http.Header{}
	}
	cl.Header.Set(api.AgentEnvHeader, api.AgentEnvSuspected)
}
