package atrest

import (
	"errors"
	"os"
	"syscall"
)

// lockFolder waits for the exclusive lock (flock) on the folder dir. The
// returned func releases it; so does the process's end.
func lockFolder(dir string) (func(), error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return func() { d.Close() }, nil
}
