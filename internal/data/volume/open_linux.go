package volume

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenDir opens dir, a volume's directory from Dir, one step at a time
// from <dataRoot>/volumes, never through a link: each step is opened with
// O_NOFOLLOW relative to the one before, so a link put there meanwhile is
// refused, not followed. With create, a missing step is made (0750, less the
// umask); created says whether dir itself was. What root then does to the
// directory (its mode, its owner) goes through the descriptor.
func OpenDir(dataRoot, dir string, create bool) (f *os.File, created bool, err error) {
	base := filepath.Clean(filepath.Join(dataRoot, "volumes"))
	rel, err := filepath.Rel(base, filepath.Clean(dir))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false, fmt.Errorf("%s is not inside %s", dir, base)
	}
	if create {
		if err := os.MkdirAll(base, 0o755); err != nil {
			return nil, false, err
		}
	}
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, &os.PathError{Op: "open", Path: base, Err: err}
	}
	at := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		created = false
		if create {
			switch err := unix.Mkdirat(fd, part, 0o750); {
			case err == nil:
				created = true
			case !errors.Is(err, unix.EEXIST):
				unix.Close(fd)
				return nil, false, &os.PathError{Op: "mkdir", Path: at, Err: err}
			}
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, false, fmt.Errorf("%s is a link or not a directory; a volume's path never goes through one", at)
		}
		if err != nil {
			return nil, false, &os.PathError{Op: "open", Path: at, Err: err}
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), dir), created, nil
}
