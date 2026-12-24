//go:build unix

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openNoFollow opens path for reading without following a final symbolic
// link, and without blocking should path be a FIFO (the caller refuses
// anything but a regular file before it reads).
func openNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		// Linux and macOS say ELOOP for a link; FreeBSD says EMLINK.
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%s %w", path, errSymlink)
		}
		return nil, err
	}
	return f, nil
}

// openNoBlock opens path for reading, following links, without blocking should
// it be a FIFO.
func openNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
