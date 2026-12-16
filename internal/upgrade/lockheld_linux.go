package upgrade

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// LockHeld reports whether a process holds the lock file at path (TryLock),
// for sheerglassd, which may not open it: the kernel lists every lock in
// /proc/locks, by the file's number. known is false when that can't be told.
func LockHeld(path string) (held, known bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false, false
	}
	b, err := os.ReadFile("/proc/locks")
	if err != nil {
		return false, false
	}
	return flockIn(string(b), st.Ino), true
}

// flockIn reports whether list, the text of /proc/locks, has a flock held on
// the file numbered inode: "2: FLOCK  ADVISORY  WRITE 11 08:01:4242 0 EOF". A
// line with "->" waits for one. Another disk's file can have the same number;
// then the answer is held, which the caller's time limit ends.
func flockIn(list string, inode uint64) bool {
	for line := range strings.Lines(list) {
		f := strings.Fields(line)
		if len(f) > 5 && f[1] == "FLOCK" && strings.HasSuffix(f[5], ":"+strconv.FormatUint(inode, 10)) {
			return true
		}
	}
	return false
}
