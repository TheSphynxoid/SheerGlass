package volume

import (
	"io/fs"
	"syscall"
)

// fileBytes is the space fi's blocks take (st_blocks is in 512-byte units).
func fileBytes(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return fi.Size()
}
