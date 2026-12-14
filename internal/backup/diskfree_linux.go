//go:build linux

package backup

import "golang.org/x/sys/unix"

// diskFree is the space an unprivileged writer may use on dir's
// filesystem; ok is false when it cannot be told.
func diskFree(dir string) (free int64, ok bool) {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true
}
