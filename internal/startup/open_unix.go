//go:build unix

package startup

import (
	"os"
	"syscall"
)

// openNoFollow opens path for reading, refusing a link at its end, and without
// waiting should it be a FIFO.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
