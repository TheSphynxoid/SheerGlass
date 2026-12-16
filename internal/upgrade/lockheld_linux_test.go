package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLockHeld(t *testing.T) {
	p := filepath.Join(t.TempDir(), "check.lock")
	want := func(held, known bool) {
		t.Helper()
		if h, k := LockHeld(p); h != held || k != known {
			t.Fatalf("held %v, known %v; want %v, %v", h, k, held, known)
		}
	}
	want(false, false) // no file: nothing is known
	unlock, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	want(true, true)
	unlock()
	want(false, true)
	// It asks only the file's number, never opens it: the server may not.
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	want(false, true)
}

func TestLockInList(t *testing.T) {
	const list = "1: POSIX  ADVISORY  WRITE 10 08:01:777 0 EOF\n" +
		"2: FLOCK  ADVISORY  WRITE 11 08:01:4242 0 EOF\n" +
		"2: -> FLOCK  ADVISORY  WRITE 12 08:01:555 0 EOF\n"
	for inode, want := range map[uint64]bool{4242: true, 777: false, 555: false, 242: false} {
		if got := flockIn(list, inode); got != want {
			t.Errorf("%d: %v", inode, got)
		}
	}
}
