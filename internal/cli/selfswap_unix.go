//go:build !windows

package cli

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	oneStep: func(string) bool { return true },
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
	dir := filepath.Dir(prog)
	if err := unix.Access(dir, unix.W_OK|unix.X_OK); err != nil && noRight(err) {
		return err
	}
	// In a folder such as /tmp, only the owner of a file or of the folder
	// may give the file's name to another.
	var d, p unix.Stat_t
	me := uint32(os.Geteuid())
	if unix.Stat(dir, &d) == nil && unix.Stat(prog, &p) == nil && uint32(d.Mode)&unix.S_ISVTX != 0 && me != 0 && d.Uid != me && p.Uid != me {
		return fs.ErrPermission
	}
	return nil
}

// Only Windows sets a program aside.
func mayRemove(string) error { return nil }
func isRunning(string) bool  { return false }

// makePrivate makes a folder that only this user may use.
func makePrivate(dir string) error { return os.Mkdir(dir, 0o700) }

// closeToOthers takes every right of others on the folder away. On macOS a
// folder can give its own list of rights to what is made in it, whatever the
// mode says.
func closeToOthers(dir string) error {
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "darwin" {
		return nil
	}
	return dropAccessList(func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Dir, cmd.Env = dir, []string{"LC_ALL=C"}
		out, err := cmd.Output()
		return string(out), err
	})
}

// ownGroup keeps the terminal's Ctrl-C from a program that is started: this
// one gets it, and ends the other.
func ownGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// stageIsMine reports whether the folder is this user's own. Its mode is set
// again when it is taken over, and nobody can give a folder to another user.
func stageIsMine(_ string, fi fs.FileInfo) (bool, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid()), nil
}

// dressLike gives the new program the old one's mode.
func dressLike(next, _ string, mode fs.FileMode) error { return os.Chmod(next, mode) }

// noRight reports whether err says that the person may not write there.
func noRight(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS)
}

// tryLock takes the lock on f, or reports that another process has it.
func tryLock(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}
