// Package units holds the systemd units SheerGlass installs on a box:
// sheerglassd.service and sheerglass-agent.service, plus sheerglassd.socket,
// which holds the control plane's listen address so a restart makes
// requests wait instead of refusing them, and the update units: a path unit
// that runs a requested upgrade as root, a timer that checks for the latest
// release and the security notice every 6 hours, and a path unit that starts
// the same check on request.
package units

import (
	_ "embed"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Dir is where the units are installed.
const Dir = "/etc/systemd/system"

// Unit names.
const (
	Server = "sheerglassd.service"
	Socket = "sheerglassd.socket"
	// PublicSocket holds the public listener's address (the edge network's
	// gateway). It exists only when public_listen is set.
	PublicSocket = "sheerglassd-public.socket"
	Agent        = "sheerglass-agent.service"

	// The update units belong to the server tier. The path units and the
	// timer are enabled; the services are started by them.
	UpdateService = "sheerglass-update.service"
	UpdatePath    = "sheerglass-update.path"
	CheckService  = "sheerglass-update-check.service"
	CheckTimer    = "sheerglass-update-check.timer"
	CheckPath     = "sheerglass-update-check.path"
)

// UpdateNames are the update units, in the order they are written.
var UpdateNames = []string{UpdateService, UpdatePath, CheckService, CheckTimer, CheckPath}

// Names are all the units SheerGlass installs, in All's order.
var Names = append([]string{Socket, PublicSocket, Server, Agent}, UpdateNames...)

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

//go:embed sheerglass-update-check.path
var checkPathUnit string

// Unit is one unit file: its name in Dir and its content.
type Unit struct {
	Name    string
	Content string
}

// All returns the units for a server listening on listen (host:port, a
// private address you choose, such as your Tailscale IP): the server's
// socket and service, the agent's service, and the update units, in the
// order of Names. A non-empty publicListen (the edge network's gateway and
// a port) adds the public socket after the server's; without it a box gets
// exactly the units it had before.
func All(listen, publicListen string) ([]Unit, error) {
	sock, err := SocketUnit(listen)
	if err != nil {
		return nil, err
	}
	out := []Unit{{Socket, sock}}
	if publicListen != "" {
		pub, err := PublicSocketUnit(publicListen)
		if err != nil {
			return nil, err
		}
		out = append(out, Unit{PublicSocket, pub})
	}
	return append(out, Unit{Server, serverUnit}, Unit{Agent, agentUnit},
		Unit{UpdateService, updateServiceUnit}, Unit{UpdatePath, updatePathUnit},
		Unit{CheckService, checkServiceUnit}, Unit{CheckTimer, checkTimerUnit},
		Unit{CheckPath, checkPathUnit}), nil
}

// AgentUnit is sheerglass-agent.service, the one unit of a node without the
// server.
func AgentUnit() Unit { return Unit{Agent, agentUnit} }

// SocketUnit is sheerglassd.socket for listen, which must be an IP literal
// and a port (systemd's ListenStream takes no host names).
//
// FreeBind lets the socket bind a private address that is not up yet (a
// Tailscale IP before tailscaled has brought it up, say; it is harmless for
// any other address), so the socket is not ordered after tailscaled.service:
// sockets start before basic.target, which every normal service follows, so
// that ordering would be a cycle at boot.
func SocketUnit(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("listen %q: %w", listen, err)
	}
	if net.ParseIP(host) == nil || strings.ContainsAny(listen, "\n\r") {
		return "", fmt.Errorf("listen %q: the socket needs an IP address (a private address you choose, such as your Tailscale IP), not a host name", listen)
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

// PublicSocketUnit is sheerglassd-public.socket for publicListen: an IPv4
// literal and a port, never a wildcard. It is the edge network's gateway
// address, so the public listener is on no other interface. The network does
// not decide who may connect (any container or local process can reach the
// gateway); sheerglassd accepts only the ingress proxies' pinned addresses.
//
// FreeBind lets the socket bind the gateway before Docker has created the
// edge network (sockets start early at boot); it is harmless once the
// address exists. Service= names the one service so systemd passes this
// socket to sheerglassd along with sheerglassd.socket, told apart by
// FileDescriptorName.
func PublicSocketUnit(publicListen string) (string, error) {
	host, port, err := net.SplitHostPort(publicListen)
	if err != nil {
		return "", fmt.Errorf("public_listen %q: %w", publicListen, err)
	}
	ip := net.ParseIP(host)
	n, perr := strconv.Atoi(port)
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || strings.ContainsAny(publicListen, "\n\r \t") ||
		perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", fmt.Errorf("public_listen %q: the socket needs the edge network's gateway address (a private IPv4 literal, never all interfaces) and a port", publicListen)
	}
	return fmt.Sprintf(`# SheerGlass public listener socket. Installed by `+"`sheerglassd install-units`"+`
# from public_listen in sheerglassd.yaml; re-run it after changing it.
# %[1]s is the edge network's gateway address, never all interfaces.
# Any local process or container can connect to it; sheerglassd answers only
# the ingress proxies' pinned addresses (403 to anyone else).
[Unit]
Description=SheerGlass public listener socket (%[1]s)

[Socket]
ListenStream=%[1]s
FreeBind=yes
NoDelay=yes
FileDescriptorName=%[2]s
Service=%[3]s

[Install]
WantedBy=sockets.target
`, net.JoinHostPort(host, port), PublicSocket, Server), nil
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
