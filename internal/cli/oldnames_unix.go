//go:build !windows

package cli

import (
	"errors"
	"os"
	"syscall"
)

// keepGroup gives the new file tmp, still open, the group of the file it
// replaces, as it has its permissions: a folder's own rule (a setgid group)
// gave the old file its group, or a person gave it by hand, and either way
// its group bits are meant for that group. When the group can't be given
// (the person is not in it) the file is left as it is.
func keepGroup(tmp *os.File, old os.FileInfo) error {
	was, ok := old.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	info, err := tmp.Stat()
	if err != nil {
		return err
	}
	if now, ok := info.Sys().(*syscall.Stat_t); ok && now.Gid == was.Gid {
		return nil
	}
	if tmp.Chown(-1, int(was.Gid)) != nil {
		return errors.New("its group can't be given to a new file")
	}
	return nil
}
