package volume

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// RemoveDir removes dir, a volume's directory from Dir, and all it holds,
// never through a link: its parent is opened as OpenDir does (a link on the
// way is refused), each directory below it with O_NOFOLLOW relative to the
// one above, and every entry is unlinked relative to its directory, so a
// link inside is removed as a link, never followed. A dir that isn't there
// is no error: removed says whether there was one.
func RemoveDir(dataRoot, dir string) (removed bool, err error) {
	parent, _, err := OpenDir(dataRoot, filepath.Dir(dir), false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer parent.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), filepath.Base(dir), &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return true, removeAt(int(parent.Fd()), filepath.Base(dir), 0)
}

// maxRemoveDepth bounds how deep removeAt goes: past it, nothing more is
// removed (a volume's state is never that deep).
const maxRemoveDepth = 64

// removeAt removes name in the directory dirfd, a directory with all it
// holds.
func removeAt(dirfd int, name string, depth int) error {
	err := unix.Unlinkat(dirfd, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return nil
	}
	if !errors.Is(err, unix.EISDIR) && !errors.Is(err, unix.EPERM) {
		return err
	}
	if depth >= maxRemoveDepth {
		return errors.New("volume: a directory is nested too deep to remove")
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	names, err := f.Readdirnames(-1)
	if err != nil {
		f.Close()
		return err
	}
	for _, n := range names {
		if err := removeAt(fd, n, depth+1); err != nil {
			f.Close()
			return err
		}
	}
	f.Close()
	if err := unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}
