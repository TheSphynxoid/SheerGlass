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
