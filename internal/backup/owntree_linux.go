//go:build linux

package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ownTree gives dir and everything under it to uid:gid. The agent runs it
// as root over a volume that the app's containers can change while it
// runs, so it never looks up a path of more than one name: it holds each
// directory open and reaches each entry by its name relative to that
// descriptor. An entry is opened O_PATH|O_NOFOLLOW, which opens nothing
// (no device or FIFO is touched) and gives a symlink itself rather than
// its target; ownership changes on exactly the inode that descriptor
// holds (fchownat with AT_EMPTY_PATH), and ownTree descends only into an
// inode that descriptor shows to be a directory, listed through it. So a
// symlink a container swaps in for a directory meanwhile is given to
// uid:gid itself and never followed, and nothing outside the volume
// changes owner. An entry removed meanwhile is skipped. Hard links are no
// way out: a container cannot link across the volume's mount. It ends with
// ctx, the job's (bounded).
func ownTree(ctx context.Context, dir string, uid, gid int) error {
	return ownTreeWith(ctx, dir, uid, gid, fchownFd)
}

// fchownFd gives the inode the O_PATH descriptor fd holds to uid:gid,
// itself even when it is a symlink.
func fchownFd(fd, uid, gid int) error {
	return unix.Fchownat(fd, "", uid, gid, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
}

// ownTreeHook, when set (tests only), runs before each entry under the
// top directory is opened, with its path; a test swaps the entry there to
// stand in for a container racing the walk.
var ownTreeHook func(path string)

// ownTreeWith is ownTree with chown in place of fchownFd: tests record
// which inodes it is given without needing root.
func ownTreeWith(ctx context.Context, dir string, uid, gid int, chown func(fd, uid, gid int) error) error {
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	defer unix.Close(fd)
	return ownDir(ctx, fd, dir, uid, gid, chown)
}

// ownDir gives the directory held by O_PATH descriptor fd (at path p, for
// errors) and everything under it to uid:gid. Its names are read through
// fd and the listing closed before they are visited, so a deep tree holds
// one descriptor per level.
func ownDir(ctx context.Context, fd int, p string, uid, gid int, chown func(fd, uid, gid int) error) error {
	if err := chown(fd, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", p, err)
	}
	names, err := listNames(fd, p)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := ownEntry(ctx, fd, name, filepath.Join(p, name), uid, gid, chown); err != nil {
			return err
		}
	}
	return nil
}

// ownEntry gives entry name of the directory held by parent (at path p)
// to uid:gid, and everything under it when it is a directory.
func ownEntry(ctx context.Context, parent int, name, p string, uid, gid int, chown func(fd, uid, gid int) error) error {
	if ownTreeHook != nil {
		ownTreeHook(p)
	}
	fd, err := unix.Openat(parent, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil // removed since it was listed
	}
	if err != nil {
		return &fs.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &fs.PathError{Op: "stat", Path: p, Err: err}
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return ownDir(ctx, fd, p, uid, gid, chown)
	}
	if err := chown(fd, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", p, err)
	}
	return nil
}

// listNames lists the directory held by O_PATH descriptor fd: it reopens
// that same directory for reading as "." relative to fd (a name nothing
// can swap) and reads its entries' names, never their types or a path.
func listNames(fd int, p string) ([]string, error) {
	dfd, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	d := os.NewFile(uintptr(dfd), p)
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", p, err)
	}
	return names, nil
}
