package agent

import (
	"net/netip"
	"syscall"
)

// bindDevice binds to no interface on Windows; the agent runs on Linux.
func bindDevice(netip.Addr) (string, error) { return "", nil }

// verifyControl sets nothing on Windows, whose SO_REUSEADDR would let
// another socket take the port; a closed listener's port binds again there
// without it.
func verifyControl(string) func(_, _ string, _ syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error { return nil }
}
