package upgrade

import (
	"errors"
	"os"
	"syscall"
)

// LockFile is held while an upgrade runs, so two cannot run together:
// sheerglassd's upgrades and an agent following its server alike.
const LockFile = "/run/sheerglass-upgrade.lock"

// Lock takes the box's upgrade lock without waiting; it fails at once when
// another upgrade holds it. The returned func releases it. The file is
// close-on-exec, so an exec'd process does not inherit it.
func Lock() (func(), error) {
	unlock, err := TryLock(LockFile)
	if errors.Is(err, ErrLocked) {
		return nil, errors.New("another upgrade is already running on this box")
	}
	return unlock, err
}

// TryLock takes the lock file at path without waiting: ErrLocked if another
// process holds it. The file is root's alone, so that no one else can hold it,
// and is never opened through a symbolic link.
func TryLock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
