//go:build linux

package volumeread

import (
	"errors"
	"io/fs"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// openRegular opens name in root for reading only if it is a regular file.
// It first opens it O_PATH|O_NOFOLLOW through the root: that opens nothing
// (no device driver, FIFO or tty is touched) and gives a symlink itself
// rather than its target. Only a regular file is then reopened read-only
// through /proc/self/fd, which reopens that same inode (checked again by
// device and inode), so nothing swapped in meanwhile is ever opened.
func openRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	pf, err := root.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer pf.Close()
	st, err := pf.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(int(pf.Fd())),
		os.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	st2, err := f.Stat()
	if err != nil || !st2.Mode().IsRegular() || !os.SameFile(st, st2) {
		f.Close()
		return nil, nil, errNotRegular
	}
	return f, st2, nil
}

// openDir opens name in root as a directory only, like openRegular: an
// O_PATH|O_NOFOLLOW open through the root (opens nothing, and gives a
// symlink itself: os.Root would otherwise follow a symlink inside the
// root), an fstat that must say directory, then a reopen of that same
// inode through /proc/self/fd with O_DIRECTORY (the kernel refuses
// anything else before a driver runs) and O_NONBLOCK|O_NOCTTY, checked
// again by device and inode. The fstat gives its mode and time, never a
// path looked up again.
func openDir(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	pf, err := root.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer pf.Close()
	st, err := pf.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.IsDir() {
		return nil, nil, errNotDir
	}
	fd, err := unix.Open("/proc/self/fd/"+strconv.Itoa(int(pf.Fd())),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOTDIR) {
		return nil, nil, errNotDir
	}
	if err != nil {
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	// Name the file after its own descriptor, not pf's: ReadDir falls back
	// to lstat(name + "/" + entry) on filesystems that do not report entry
	// types, and pf is closed when this returns.
	d := os.NewFile(uintptr(fd), "/proc/self/fd/"+strconv.Itoa(fd))
	st2, err := d.Stat()
	if err != nil || !st2.IsDir() || !os.SameFile(st, st2) {
		d.Close()
		return nil, nil, errNotDir
	}
	return d, st2, nil
}
