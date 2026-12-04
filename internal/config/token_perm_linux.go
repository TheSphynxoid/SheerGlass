package config

import (
	"fmt"
	"os"
	"syscall"
)

// tokenFileWarnings says what is wrong with a release token file's owner
// and mode: it should be root's, readable by root alone.
func tokenFileWarnings(fi os.FileInfo) []string {
	var out []string
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		out = append(out, "is not owned by root: chown root:root it")
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		out = append(out, fmt.Sprintf("is readable or writable by others than its owner (mode %04o): chmod 0600 it", perm))
	}
	return out
}
