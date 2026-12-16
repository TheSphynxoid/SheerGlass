package upgrade

import (
	"fmt"
	"os"
	"syscall"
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

func (o owner) apply(p string) error { return os.Lchown(p, o.uid, o.gid) }
