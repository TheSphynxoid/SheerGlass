//go:build browser && !windows && !linux

package ui

import (
	"os/exec"
	"testing"
)

// endWithTheRun does nothing here: a browser ends with its test, which gives
// up before the test binary's time limit.
func endWithTheRun(*testing.T, *exec.Cmd) {}
