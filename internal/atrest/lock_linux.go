package atrest

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockFolder takes the exclusive lock (flock) on the folder dir without
// waiting. The returned func releases it; so does the process's end.
func lockFolder(dir string) (func(), error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another rewrap is running")
		}
		return nil, fmt.Errorf("lock the folder: %w", err)
	}
	return func() { d.Close() }, nil
}
