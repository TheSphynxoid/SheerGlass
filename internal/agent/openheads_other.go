//go:build !unix

package agent

import "os"

// openHeads opens the heads file for reading. Off Unix (tests only) there is no
// FIFO or link to fear.
func openHeads(path string) (*os.File, error) { return os.Open(path) }
