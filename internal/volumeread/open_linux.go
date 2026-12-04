//go:build linux

package volumeread

import (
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
