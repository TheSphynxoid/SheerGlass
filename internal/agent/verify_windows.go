package agent

import "syscall"

// verifyControl sets nothing on Windows, whose SO_REUSEADDR would let
// another socket take the port; a closed listener's port binds again there
// without it.
func verifyControl(_, _ string, _ syscall.RawConn) error { return nil }
