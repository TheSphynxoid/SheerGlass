//go:build unix

package backup

import (
	"os"
	"syscall"
)

// interrupt asks p to stop as Ctrl-C does.
func interrupt(p *os.Process) error { return p.Signal(syscall.SIGINT) }
