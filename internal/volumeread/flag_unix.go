//go:build unix

package volumeread

import (
	"os"
	"syscall"
)

// readFlag opens files for reading without blocking: a FIFO swapped in
// after the type check opens at once instead of waiting for a writer (and
// is then refused as not regular).
const readFlag = os.O_RDONLY | syscall.O_NONBLOCK
