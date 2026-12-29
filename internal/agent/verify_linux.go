package agent

import (
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindDevice is the interface the verifier's socket is bound to: the one
// that holds gw, sg-edge's gateway (its bridge).
func bindDevice(gw netip.Addr) (string, error) {
	ifs, err := hostInterfaces()
	if err != nil {
		return "", err
	}
	return gatewayInterface(gw, ifs)
}

// verifyControl sets SO_REUSEADDR on the verifier's socket before it is
// bound (Go sets it too; this says so where it matters): a restarted agent
// binds the port again at once, past the old one's connections in
// TIME_WAIT. It lets no other socket share a port that is listened on.
// With dev, the socket is bound to that interface (SO_BINDTODEVICE, which
// needs root): only a packet that came in on it reaches the socket.
func verifyControl(dev string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if serr == nil && dev != "" {
				serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
			}
		}); err != nil {
			return err
		}
		return serr
	}
}
