package upgrade

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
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

// LockHeld reports whether a process holds the lock file at path, without
// taking it and without the right to open it: sheerglassd, which is not root,
// asks this of LockFile. The kernel lists every lock in /proc/locks. What
// can't be told counts as held.
func LockHeld(path string) bool {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	// A list longer than one read can miss a line when locks come and go
	// meanwhile, so "free" is only believed the third time.
	for range 3 {
		locks, err := os.ReadFile("/proc/locks")
		if err != nil || holdsFlock(locks, unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino) {
			return true
		}
	}
	return false
}

// holdsFlock reports whether locks, the text of /proc/locks, has an flock on
// the file. A line is "1: FLOCK  ADVISORY  WRITE 4242 00:1a:1234 0 EOF", with
// the process and then the file's device, in hex, and inode. One that waits
// for a lock has "->" after the number.
func holdsFlock(locks []byte, major, minor uint32, ino uint64) bool {
	for line := range bytes.Lines(locks) {
		f := strings.Fields(string(line))
		if len(f) < 6 || f[1] != "FLOCK" {
			continue
		}
		id := strings.Split(f[5], ":")
		if len(id) != 3 {
			continue
		}
		a, err1 := strconv.ParseUint(id[0], 16, 32)
		b, err2 := strconv.ParseUint(id[1], 16, 32)
		c, err3 := strconv.ParseUint(id[2], 10, 64)
		if errors.Join(err1, err2, err3) == nil && uint32(a) == major && uint32(b) == minor && c == ino {
			return true
		}
	}
	return false
}
