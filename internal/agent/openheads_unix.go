//go:build unix

package agent

import (
	"os"
	"syscall"
)

// openHeads opens the heads file for reading: never through a link, and never
// waiting on a FIFO put there (the caller refuses anything but a regular file).
func openHeads(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
