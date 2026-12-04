// Package units holds the systemd units SheerGlass installs on a box:
// sheerglassd.service and sheerglass-agent.service, plus sheerglassd.socket,
// which holds the control plane's listen address so a restart makes
// requests wait instead of refusing them, and the update units: a path unit
// that runs a requested upgrade as root, and a daily timer that checks for
// the latest release.
package units

import (
	_ "embed"
	"fmt"
	"net"
	"strings"
)

// Dir is where the units are installed.
const Dir = "/etc/systemd/system"

// Unit names.
const (
	Server = "sheerglassd.service"
	Socket = "sheerglassd.socket"
	Agent  = "sheerglass-agent.service"

	// The update units belong to the server tier. The path unit and the
	// timer are enabled; the services are started by them.
	UpdateService = "sheerglass-update.service"
	UpdatePath    = "sheerglass-update.path"
	CheckService  = "sheerglass-update-check.service"
	CheckTimer    = "sheerglass-update-check.timer"
)

// UpdateNames are the update units, in the order they are written.
var UpdateNames = []string{UpdateService, UpdatePath, CheckService, CheckTimer}

// Names are all the units SheerGlass installs, in All's order.
var Names = append([]string{Socket, Server, Agent}, UpdateNames...)

//go:embed sheerglassd.service
var serverUnit string

//go:embed sheerglass-agent.service
var agentUnit string

//go:embed sheerglass-update.service
var updateServiceUnit string

//go:embed sheerglass-update.path
var updatePathUnit string

//go:embed sheerglass-update-check.service
var checkServiceUnit string

//go:embed sheerglass-update-check.timer
var checkTimerUnit string

// Unit is one unit file: its name in Dir and its content.
type Unit struct {
	Name    string
	Content string
}

// All returns the units for a server listening on listen (host:port, the
// Tailscale IP): the server's socket and service, the agent's service, and
// the update units, in the order of Names.
func All(listen string) ([]Unit, error) {
	sock, err := SocketUnit(listen)
	if err != nil {
		return nil, err
	}
	return []Unit{{Socket, sock}, {Server, serverUnit}, {Agent, agentUnit},
		{UpdateService, updateServiceUnit}, {UpdatePath, updatePathUnit},
		{CheckService, checkServiceUnit}, {CheckTimer, checkTimerUnit}}, nil
}

// AgentUnit is sheerglass-agent.service, the one unit of a node without the
// server.
func AgentUnit() Unit { return Unit{Agent, agentUnit} }

// SocketUnit is sheerglassd.socket for listen, which must be an IP literal
// and a port (systemd's ListenStream takes no host names).
//
// FreeBind lets the socket bind the Tailscale address before tailscaled has
// brought it up, so the socket is not ordered after tailscaled.service:
// sockets start before basic.target, which every normal service follows, so
// that ordering would be a cycle at boot.
func SocketUnit(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("listen %q: %w", listen, err)
	}
	if net.ParseIP(host) == nil || strings.ContainsAny(listen, "\n\r") {
		return "", fmt.Errorf("listen %q: the socket needs an IP address (the Tailscale IP), not a host name", listen)
	}
	return fmt.Sprintf(`# SheerGlass control plane socket. Installed by `+"`sheerglassd install-units`"+`
# from listen in sheerglassd.yaml; re-run it after changing listen.
# It holds the address while sheerglassd restarts or is upgraded, so
# requests wait instead of being refused.
[Unit]
Description=SheerGlass control plane socket (%[1]s)

[Socket]
ListenStream=%[1]s
FreeBind=yes
NoDelay=yes

[Install]
WantedBy=sockets.target
`, net.JoinHostPort(host, port)), nil
}

// ListenStream returns the address a socket unit's content listens on, or
// "" if it names none.
func ListenStream(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ListenStream="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
