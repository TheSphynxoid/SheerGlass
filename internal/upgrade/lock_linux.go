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
	f, err := os.OpenFile(LockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another upgrade is already running on this box")
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
