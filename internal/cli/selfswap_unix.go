//go:build !windows

package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// realSwap are the file operations of swapAside, which only Windows needs.
var realSwap = swapOps{
	link: os.Link,
	move: func(from, to string) error {
		if _, err := os.Lstat(to); err == nil {
			return fs.ErrExist
		}
		return os.Rename(from, to)
	},
	replace: os.Rename,
	remove:  os.Remove,
	busy:    func(error) bool { return false },
	wait:    func() {},
}

// replaceProgram puts next in the place of prog in one step. A running prog
// keeps its file until it ends.
func (c *CLI) replaceProgram(next, prog string) error {
	if err := os.Rename(next, prog); err != nil {
		return err
	}
	// Best effort: the new name reaches the disk now, not a little later.
	if d, err := os.Open(filepath.Dir(prog)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// mayReplace is nil unless the person may not replace prog. It changes
// nothing.
func mayReplace(prog string) error {
	if err := unix.Access(filepath.Dir(prog), unix.W_OK|unix.X_OK); err != nil && noRight(err) {
		return err
	}
	return nil
}

// noRight reports whether err says that the person may not write there.
func noRight(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS)
}

// ownedByMe reports whether the file is this user's own.
func ownedByMe(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid())
}

// tryLock takes the lock on f, or reports that another process has it.
func tryLock(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}
