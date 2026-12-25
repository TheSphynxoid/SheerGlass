//go:build unix

package volume

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A FIFO a container puts where a directory was listed is never opened by
// the walk that measures the volume: the walk goes on, and counts the rest.
func TestUsageNeverOpensAFIFOSwappedForADirectory(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a", "b", "c"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "f"), make([]byte, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fifo := filepath.Join(dir, "b")
	var swapped atomic.Bool
	usageHook = func(name string, d fs.DirEntry) {
		if name != "a" {
			return
		}
		// "b" was listed as a directory: it is a FIFO by the time it is read.
		if err := os.RemoveAll(fifo); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Error(err)
		}
		swapped.Store(true)
	}
	t.Cleanup(func() { usageHook = nil })

	var used atomic.Int64
	done := make(chan error, 1)
	go func() {
		n, err := Usage(context.Background(), dir)
		used.Store(n)
		done <- err
	}()
	opened := false
	var err error
	testwait.For(t, "the walk to end, or to open the FIFO", func() bool {
		select {
		case err = <-done:
			return true
		default:
		}
		if !swapped.Load() {
			return false
		}
		// A writer gets in without waiting only while a reader has it open.
		w, werr := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if werr == nil {
			opened = true
			w.Close() // the reader sees its end, and the walk goes on
			err = <-done
			return true
		}
		if !errors.Is(werr, syscall.ENXIO) {
			t.Errorf("open the FIFO for writing: %v", werr)
			return true
		}
		return false
	})
	if opened {
		t.Error("the walk opened the FIFO standing where a directory was listed")
	}
	if err != nil || used.Load() < 2*4096 {
		t.Errorf("usage %d, %v: want a and c counted", used.Load(), err)
	}
}
