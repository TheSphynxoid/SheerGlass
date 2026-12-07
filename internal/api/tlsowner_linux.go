//go:build linux

package api

import (
	"os"
	"syscall"
)

// chownLike gives each path the owner of ref, when running as root (a
// server's own user has nothing to change). Failures are ignored: the files
// are then simply root's, as before.
func chownLike(ref string, paths ...string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(ref)
	if err != nil {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	for _, p := range paths {
		os.Lchown(p, int(st.Uid), int(st.Gid))
	}
}
