//go:build unix && !linux

package volumeread

import (
	"os"
	"syscall"
)

// readFlag opens files for reading without blocking on a FIFO and without
// taking a terminal as the controlling one.
const readFlag = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY
