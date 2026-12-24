//go:build unix

package audit

import (
	"io/fs"
	"os"
	"syscall"
)

// chownLike gives path the owner and group of fi: root rewrites a key file
// that the server's user must go on reading.
func chownLike(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Lchown(path, int(st.Uid), int(st.Gid))
}
