//go:build linux

package volumeread

import (
	"io/fs"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// dirHandle is an O_PATH descriptor of a directory: it opens nothing, and
// what is under it is reached by name relative to it.
type dirHandle struct{ fd int }

// openTop is the root's own directory.
func openTop(root *os.Root) (dirHandle, error) {
	f, err := root.OpenFile(".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return dirHandle{}, err
	}
	fd, err := dupCloexec(int(f.Fd()))
	f.Close()
	if err != nil {
		return dirHandle{}, err
	}
	return dirHandle{fd}, nil
}

// list reads h's names, through "." reopened relative to it as a
// directory only, without blocking.
func (h dirHandle) list() ([]string, error) {
	fd, err := unix.Openat(h.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), "/proc/self/fd/"+strconv.Itoa(fd))
	defer d.Close()
	return d.Readdirnames(-1)
}

// open is h's entry name, opened O_PATH|O_NOFOLLOW (which opens nothing,
// and gives a link as itself), and its fstat; a handle when it is a
// directory, nil otherwise.
func (h dirHandle) open(name string) (*dirHandle, fs.FileInfo, error) {
	fd, err := unix.Openat(h.fd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !info.IsDir() {
		f.Close()
		return nil, info, nil
	}
	// Kept open as the child's handle: os.File would close it when
	// collected, so the descriptor is taken from it.
	dfd, err := dupCloexec(fd)
	f.Close()
	if err != nil {
		return nil, nil, err
	}
	return &dirHandle{dfd}, info, nil
}

// dupCloexec is a copy of fd that is close-on-exec from the start: a
// command another goroutine starts meanwhile never inherits it.
func dupCloexec(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

func (h dirHandle) close() { unix.Close(h.fd) }
