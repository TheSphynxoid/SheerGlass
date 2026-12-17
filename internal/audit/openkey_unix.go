//go:build unix

package audit

import (
	"os"
	"syscall"
)

// openKeyFile opens path for reading. It follows no link and waits for no pipe.
func openKeyFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
