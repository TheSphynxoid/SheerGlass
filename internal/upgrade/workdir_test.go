package upgrade

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The plain copy that a killed upgrade left goes at the next start of any
// sheerglassd as root, but never under an upgrade that runs.
func TestLeftoverWorkRemoved(t *testing.T) {
	tmp := t.TempDir()
	lock, backups, mount := filepath.Join(tmp, "upgrade.lock"), filepath.Join(tmp, "backups"), filepath.Join(tmp, "work")
	disk := filepath.Join(backups, diskWorkDir)
	put := func() {
		must(t, os.MkdirAll(disk, 0o700))
		must(t, os.WriteFile(filepath.Join(disk, plainDB), []byte("plain"), 0o600))
		must(t, os.MkdirAll(mount, 0o700))
	}
	put()
	release, err := TryLock(lock)
	must(t, err)
	if got, err := RemoveLeftoverWork(lock, backups, mount); err != nil || (len(got) > 0 && lockWorks) {
		t.Errorf("under a running upgrade: %v, %v", got, err)
	}
	release()
	if !lockWorks {
		put() // without the lock, the call above removed them already
	}
	got, err := RemoveLeftoverWork(lock, backups, mount)
	if err != nil || !slices.Equal(got, []string{disk, mount}) || fileExists(disk) || fileExists(mount) {
		t.Errorf("removed %v, %v", got, err)
	}
	if got, err := RemoveLeftoverWork(lock, backups, mount); err != nil || len(got) != 0 {
		t.Errorf("again: %v, %v", got, err)
	}
}
