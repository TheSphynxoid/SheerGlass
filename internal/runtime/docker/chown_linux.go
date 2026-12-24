package docker

import (
	"os"
	"syscall"
)

// chown gives a volume directory, opened, to its owner; only Linux has
// owners that containers see.
func chown(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

// fileGroup is the group id owning path on the host (for the Docker
// socket: the group whose members may use it).
func fileGroup(path string) (int, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}
