//go:build !windows && !linux

package agent

import (
	"net/netip"
	"syscall"
)

// bindDevice binds to no interface off Linux, which has no SO_BINDTODEVICE;
// the agent runs on Linux.
func bindDevice(netip.Addr) (string, error) { return "", nil }

// verifyControl sets SO_REUSEADDR on the verifier's socket before it is
// bound (Go sets it too on these systems; this says so where it matters):
// a restarted agent binds the port again at once, past the old one's
// connections in TIME_WAIT. It lets no other socket share a port that is
// listened on.
func verifyControl(string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}
}
