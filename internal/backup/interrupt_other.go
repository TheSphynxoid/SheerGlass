//go:build !unix

package backup

import "os"

// interrupt ends p (no SIGINT to send here).
func interrupt(p *os.Process) error { return p.Kill() }
