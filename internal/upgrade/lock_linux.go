package upgrade

import (
	"bytes"
	"errors"
	"fmt"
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
func Lock() (func(), error) { return lockUpgrade(LockFile) }

// lockUpgrade is Lock with the file at path. The error of a held lock is
// ErrLocked underneath: an upgrade request waits a moment for that one only.
func lockUpgrade(path string) (func(), error) {
	unlock, err := TryLock(path)
	if errors.Is(err, ErrLocked) {
		return nil, fmt.Errorf("another upgrade is already running on this box: %w", ErrLocked)
	}
	return unlock, err
}

// TryLock takes the lock file at path without waiting: ErrLocked if another
// process holds it. The file is root's alone, so that no one else can hold it,
// and is never opened through a symbolic link.
func TryLock(path string) (func(), error) {
	return tryLock(path, os.O_CREATE|os.O_RDWR)
}

// TryLockExisting is TryLock for a process that sees path read-only, as the
// release check's unit sees /run: it opens the file for reading and never
// makes it. No file means that nobody has held the lock since the box
// started, and is no error; nothing then keeps an upgrade from beginning.
func TryLockExisting(path string) (func(), error) {
	unlock, err := tryLock(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	return unlock, err
}

func tryLock(path string, flags int) (func(), error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW, 0o600)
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

// ReadLock tells whether a process holds the lock file at path, without
// taking it and without the right to open it: sheerglassd, which is not root,
// asks this of LockFile and of the release check's lock. The kernel lists the
// locks in /proc/locks. The list lacks locks of processes that the reader
// can't see: in a process namespace of its own (PrivatePIDs= in a unit; the
// shipped ones don't set it) it looks free when it is held. So this is for
// what is shown and for refusing early; only taking the lock keeps two
// processes apart.
func ReadLock(path string) LockState {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); errors.Is(err, os.ErrNotExist) {
		return LockNoFile
	} else if err != nil {
		return LockUnreadable
	}
	// A list longer than one read can miss a line when locks come and go
	// meanwhile, so "free" is only believed the third time.
	best := LockFree
	for range 3 {
		locks, err := os.ReadFile("/proc/locks")
		if err != nil {
			return LockUnreadable
		}
		if best = max(best, lockIn(locks, unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino)); best == LockIsHeld {
			break
		}
	}
	return best
}

// lockIn is what locks, the text of /proc/locks, tells of the file: held,
// free, or unsure. A line is "1: FLOCK  ADVISORY  WRITE 4242 00:1a:1234 0 EOF",
// with the process and then the file's device, in hex, and inode. One that
// waits for a lock has "->" after the number.
func lockIn(locks []byte, major, minor uint32, ino uint64) LockState {
	out := LockFree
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
		if errors.Join(err1, err2, err3) != nil || c != ino {
			continue
		}
		if uint32(a) == major && uint32(b) == minor {
			return LockIsHeld
		}
		out = LockUnsure
	}
	return out
}
