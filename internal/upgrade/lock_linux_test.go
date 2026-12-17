package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Whoever asks for the upgrade lock can tell a held one from any other error,
// and a person reads what holds it.
func TestLockSaysThatItIsHeld(t *testing.T) {
	p := filepath.Join(t.TempDir(), "upgrade.lock")
	unlock, err := lockUpgrade(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockUpgrade(p); !errors.Is(err, ErrLocked) || !strings.Contains(err.Error(), "another upgrade is already running") {
		t.Fatalf("held: %v", err)
	}
	unlock()
	if unlock, err = lockUpgrade(p); err != nil {
		t.Fatalf("free again: %v", err)
	}
	unlock()
	if _, err := lockUpgrade(filepath.Join(p, "x")); err == nil || errors.Is(err, ErrLocked) {
		t.Fatalf("no such folder: %v", err)
	}
}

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

func TestReadLock(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "upgrade.lock")
	want := func(what, path string, want LockState) {
		t.Helper()
		if got := ReadLock(path); got != want {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
	want("no file", p, LockNoFile)
	unlock, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	want("held", p, LockIsHeld)
	other := filepath.Join(dir, "other.lock")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want("another file's lock", other, LockFree)
	// Nothing about the file itself is needed, as it is root's alone.
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	want("held, and no right to open it", p, LockIsHeld)
	unlock()
	want("released", p, LockFree)
	want("below a file", filepath.Join(p, "x"), LockUnreadable)
}

func TestLockInList(t *testing.T) {
	const locks = `1: POSIX  ADVISORY  WRITE 812 00:1a:77 0 EOF
2: FLOCK  ADVISORY  WRITE 4242 00:1a:1234 0 EOF
2: -> FLOCK  ADVISORY  WRITE 4243 00:1a:99 0 EOF
3: FLOCK  ADVISORY  WRITE 5 103:02:88 0 EOF
4: FLOCK  ADVISORY  WRITE 6 08:01:500 0 EOF
5: FLOCK  ADVISORY  WRITE 7 00:1a:500 0 EOF
6: FLOCK  ADVISORY  WRITE 8 nonsense 0 EOF
7: FLOCK
`
	for _, c := range []struct {
		major, minor uint32
		ino          uint64
		want         LockState
	}{
		{0, 0x1a, 1234, LockIsHeld},
		{0x103, 2, 88, LockIsHeld},
		{0, 0x1a, 123, LockFree},
		{0, 0x1b, 1234, LockUnsure}, // another file, or btrfs
		{0, 0x1a, 88, LockUnsure},
		{0, 0x1a, 500, LockIsHeld}, // both: the one that matches counts
		{0, 0x1a, 77, LockFree},    // a lock of another kind
		{0, 0x1a, 99, LockFree},    // only waits for it
	} {
		if got := lockIn([]byte(locks), c.major, c.minor, c.ino); got != c.want {
			t.Errorf("%x:%x:%d: %v, want %v", c.major, c.minor, c.ino, got, c.want)
		}
	}
}

// The lock is taken through a handle that can't write, and no file is made:
// the release check sees /run read-only.
func TestTryLockExisting(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "upgrade.lock")
	unlock, err := TryLockExisting(p)
	if err != nil {
		t.Fatalf("no file: %v", err)
	}
	unlock()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("it made the file: %v", err)
	}
	held, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLockExisting(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("held by an upgrade: %v", err)
	}
	held()
	// Neither the folder nor the file can be written.
	if err := errors.Join(os.Chmod(p, 0o400), os.Chmod(dir, 0o500)); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	unlock, err = TryLockExisting(p)
	if err != nil {
		t.Fatalf("read-only: %v", err)
	}
	// While it is held no upgrade can begin.
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("an upgrade beside it: %v", err)
	}
	unlock()
	link := filepath.Join(t.TempDir(), "upgrade.lock")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := TryLockExisting(link); err == nil || errors.Is(err, ErrLocked) {
		t.Fatalf("through a link: %v", err)
	}
}
