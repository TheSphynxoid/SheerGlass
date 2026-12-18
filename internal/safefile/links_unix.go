//go:build unix

package safefile

import (
	"io/fs"
	"syscall"
)

// links is the number of names fi's file has; 1 where that can't be told.
func links(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
