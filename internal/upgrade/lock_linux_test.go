package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestTryLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "check.lock")
	unlock, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("a second lock: %v", err)
	}
	// Nobody but root may open it, or they could hold it.
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	unlock()
	unlock, err = TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	link := filepath.Join(t.TempDir(), "check.lock")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(link); err == nil || errors.Is(err, ErrLocked) {
		t.Fatalf("through a link: %v", err)
	}
}

func TestLockHeld(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "upgrade.lock")
	if LockHeld(p) {
		t.Fatal("no file, and held")
	}
	unlock, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if !LockHeld(p) {
		t.Fatal("held, and not seen")
	}
	other := filepath.Join(dir, "other.lock")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if LockHeld(other) {
		t.Fatal("another file's lock counts")
	}
	// Nothing about the file itself is needed, as it is root's alone.
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if !LockHeld(p) {
		t.Fatal("it has to open the file")
	}
	unlock()
	if LockHeld(p) {
		t.Fatal("released, and held")
	}
	// What can't be told counts as held.
	if !LockHeld(filepath.Join(p, "below-a-file")) {
		t.Fatal("not a directory, and not held")
	}
}

func TestHoldsFlock(t *testing.T) {
	const locks = `1: POSIX  ADVISORY  WRITE 812 00:1a:77 0 EOF
2: FLOCK  ADVISORY  WRITE 4242 00:1a:1234 0 EOF
2: -> FLOCK  ADVISORY  WRITE 4243 00:1a:99 0 EOF
3: FLOCK  ADVISORY  WRITE 5 103:02:88 0 EOF
`
	for _, c := range []struct {
		major, minor uint32
		ino          uint64
		want         bool
	}{
		{0, 0x1a, 1234, true},
		{0, 0x1a, 123, false},
		{0, 0x1b, 1234, false},
		{0, 0x1a, 77, false}, // a lock of another kind
		{0, 0x1a, 99, false}, // only waits for it
		{0x103, 2, 88, true},
	} {
		if got := holdsFlock([]byte(locks), c.major, c.minor, c.ino); got != c.want {
			t.Errorf("%x:%x:%d: %v", c.major, c.minor, c.ino, got)
		}
	}
}
