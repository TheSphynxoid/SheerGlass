package upgrade

import (
	"fmt"
	"os"
	"syscall"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
)

type owner struct{ uid, gid int }

func ownerOf(p string) (owner, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return owner{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return owner{}, fmt.Errorf("owner of %s: no stat", p)
	}
	return owner{int(st.Uid), int(st.Gid)}, nil
}

func (o owner) applyFile(f *os.File) error { return f.Chown(o.uid, o.gid) }

// apply gives p the owner: a regular file through its descriptor, opened
// through its folder and refused with another name (safefile.Chown); anything
// else (a folder, a link itself) by its name, never followed.
func (o owner) apply(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode().IsRegular() {
		return safefile.Chown(p, o.uid, o.gid)
	}
	return os.Lchown(p, o.uid, o.gid)
}
