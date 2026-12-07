package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// serverPins is every pin the agent trusts for the control plane: agent.yaml's
// server_pins, the ones in state_dir/server-pin (written by join from its
// token) and tokenPin (the token being joined with). A malformed one is an
// error naming where it came from, never its use.
func serverPins(cfg *config.Agent, tokenPin string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(raw, where string) error {
		p, err := api.NormalizePin(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
		return nil
	}
	for _, p := range cfg.ServerPins {
		if err := add(p, "server_pins in the agent config"); err != nil {
			return nil, err
		}
	}
	file := filepath.Join(cfg.StateDir, agent.ServerPinFile)
	if b, err := os.ReadFile(file); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				if err := add(line, file); err != nil {
					return nil, err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	if tokenPin != "" {
		if err := add(tokenPin, "the join token"); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// newClient is the agent's API client for cfg.Server, with token. An https://
// server is spoken to only through its pinned key (serverPins; none is an
// error: the private listener's certificate is self-signed and the system
// roots are never consulted), with no fallback to plain http whatever goes
// wrong. An http:// server is plain as before; pins that exist then cannot
// apply, which is said once to notice.
func newClient(cfg *config.Agent, token, tokenPin string, notice io.Writer) (*api.Client, error) {
	pins, err := serverPins(cfg, tokenPin)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("server %q is not a URL such as https://100.64.0.1:7700", cfg.Server)
	}
	c := api.NewClient(cfg.Server, token)
	switch u.Scheme {
	case "https":
		if len(pins) == 0 {
			return nil, errors.New("server is https:// but no pin is set: join with a token minted by this release (it carries the pin), " +
				"or put the server's pin (`sheerglassd tls fingerprint` on the box) under server_pins in the agent config")
		}
		c.HTTP = agent.HTTPClient(pins...)
	case "http":
		if len(pins) > 0 && notice != nil {
			fmt.Fprintf(notice, "notice: the control plane speaks TLS and this agent holds its pin, but the server URL is http://, "+
				"so nothing is pinned or encrypted; point `server` at https://%s (agent.yaml, or --server on join) to use it\n", u.Host)
		}
		c.HTTP = agent.HTTPClient()
	default:
		return nil, fmt.Errorf("server %q must start with https:// or http://", cfg.Server)
	}
	return c, nil
}
