//go:build unix

package backup

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestCompareNeverOpensAFIFO: a live file swapped for a FIFO with the
// snapshot's size and mtime is skipped, not opened (an open would block
// the agent with no way to cancel it).
func TestCompareNeverOpensAFIFO(t *testing.T) {
	dir := t.TempDir()
	restored := filepath.Join(dir, "restored")
	if err := os.WriteFile(restored, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	vol := filepath.Join(dir, "vol")
	if err := os.Mkdir(vol, 0o700); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(vol, "live")
	if err := syscall.Mkfifo(live, 0o600); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(live, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(vol)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan error, 1)
	go func() { done <- compare(context.Background(), restored, root, "live", 0, mtime) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("compare on a FIFO: %v, want it skipped", err)
		}
	case <-time.After(5 * time.Second):
		// Unblock the open so the test can end, then fail.
		if f, _ := os.OpenFile(live, os.O_WRONLY|syscall.O_NONBLOCK, 0); f != nil {
			f.Close()
		}
		<-done
		t.Fatal("compare blocked on a FIFO in the volume")
	}
}

// TestCompareNeverFollowsALink: a live file swapped for a link to a file
// outside the volume is skipped: the agent never reads the target, so a
// mismatch or a match says nothing about it.
func TestCompareNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	content := []byte("outside the volume")
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, content, 0o600); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(dir, "restored")
	if err := os.WriteFile(restored, []byte("something else here"), 0o600); err != nil {
		t.Fatal(err)
	}
	vol := filepath.Join(dir, "vol")
	if err := os.Mkdir(vol, 0o700); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(vol, "live")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(vol)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := compare(context.Background(), restored, root, "live", fi.Size(), fi.ModTime()); err != nil {
		t.Errorf("compare followed a link out of the volume: %v", err)
	}
	// A regular file that differs is still caught.
	if err := os.Remove(filepath.Join(vol, "live")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "live"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err = os.Stat(filepath.Join(vol, "live")); err != nil {
		t.Fatal(err)
	}
	if err := compare(context.Background(), restored, root, "live", fi.Size(), fi.ModTime()); err == nil {
		t.Error("compare missed a live file that differs")
	}
}
