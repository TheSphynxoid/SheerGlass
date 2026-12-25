//go:build unix

package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A live file the app grows while the check hashes it is read only up to
// the size its stat showed, and then passed over as changed meanwhile: it
// is not hashed to its new end, nor called different from its snapshot.
// The restored copy stands as a FIFO, so the file grows at the moment its
// hash begins.
func TestCompareReadsNoFurtherThanTheSizeItSaw(t *testing.T) {
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	if err := os.Mkdir(vol, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("the snapshot's content")
	live := filepath.Join(vol, "live")
	if err := os.WriteFile(live, content, 0o600); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(live, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(dir, "restored")
	if err := syscall.Mkfifo(restored, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(vol)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan error, 1)
	go func() { done <- compare(context.Background(), restored, root, "live", int64(len(content)), mtime) }()
	// Opened for writing once compare reads the restored copy: the live
	// file's stat is behind it.
	w, err := os.OpenFile(restored, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(live, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte("grown"), 1<<16)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := <-done; err != nil {
		t.Errorf("a live file grown during the hash: %v, want it passed over", err)
	}
}

// A check whose job ended reads no more of a live file: compare ends with
// the job's context.
func TestCompareEndsWithItsJob(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte("x"), 1<<20)
	restored := filepath.Join(dir, "restored")
	if err := os.WriteFile(restored, content, 0o600); err != nil {
		t.Fatal(err)
	}
	vol := filepath.Join(dir, "vol")
	if err := os.Mkdir(vol, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "live"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(vol, "live"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(vol)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := compare(ctx, restored, root, "live", fi.Size(), fi.ModTime()); !errors.Is(err, context.Canceled) {
		t.Errorf("compare once its job ended: %v", err)
	}
	if err := compare(context.Background(), restored, root, "live", fi.Size(), fi.ModTime()); err != nil {
		t.Errorf("compare of the same file: %v", err)
	}
}
