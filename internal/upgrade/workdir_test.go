package upgrade

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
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

// Without the memory for it, the working folder is on the disk: the upgrade says
// where, and the plain copy there is overwritten before it goes.
func TestDiskWorkSaidAndErased(t *testing.T) {
	tmp := t.TempDir()
	var log strings.Builder
	u := &Upgrader{Paths: Paths{Backups: filepath.Join(tmp, "backups")}, Log: &log, Now: time.Now}
	u.diskFree = func(string) (int64, bool) { return 0, false }
	must(t, u.openWork(1, 0))
	disk := filepath.Join(u.Paths.Backups, diskWorkDir)
	if u.work != disk || !strings.Contains(log.String(), disk) || !strings.Contains(log.String(), "plain copy") {
		t.Fatalf("work %q, log: %s", u.work, log.String())
	}
	p := filepath.Join(disk, plainDB)
	must(t, os.WriteFile(p, []byte(strings.Repeat("plain text ", 1000)), 0o600))
	var held *os.File
	if runtime.GOOS != "windows" { // Windows can't remove an open file
		f, err := os.Open(p)
		must(t, err)
		defer f.Close()
		held = f
	}
	must(t, u.closeWork())
	if fileExists(disk) {
		t.Error("the working folder is still there")
	}
	if held != nil {
		b, err := io.ReadAll(held)
		must(t, err)
		if strings.Contains(string(b), "plain") {
			t.Error("the plain copy was unlinked, not overwritten first")
		}
	}
}

// A working folder that an earlier run left keeps no upgrade from making its
// own: it is removed, or set aside for the next run to remove.
func TestLeftWorkFolderNeverBlocks(t *testing.T) {
	tmp := t.TempDir()
	var log strings.Builder
	u := &Upgrader{Paths: Paths{Backups: filepath.Join(tmp, "backups")}, Log: &log, Now: time.Now}
	u.diskFree = func(string) (int64, bool) { return 0, false }
	disk := filepath.Join(u.Paths.Backups, diskWorkDir)
	must(t, os.MkdirAll(disk, 0o700))
	must(t, os.WriteFile(filepath.Join(disk, plainDB), []byte("plain"), 0o600))
	if err := u.openWork(1, 0); err != nil {
		t.Fatalf("a left working folder blocks the upgrade: %v", err)
	}
	if fileExists(filepath.Join(disk, plainDB)) {
		t.Error("the plain copy that was left is still there")
	}
	must(t, u.closeWork())
}
