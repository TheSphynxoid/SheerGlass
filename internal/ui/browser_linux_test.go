//go:build browser

package ui

import (
	"os/exec"
	"syscall"
	"testing"
)

// endWithTheRun makes the system end a browser when the test binary ends,
// however that comes about: at its time limit nothing is cleaned up.
func endWithTheRun(_ *testing.T, cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
