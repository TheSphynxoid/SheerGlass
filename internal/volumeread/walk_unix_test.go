//go:build unix

package volumeread

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A walk of a live volume never opens a FIFO that stands where a directory
// was listed: it passes over it and walks the rest, names that are not
// UTF-8 included. It ends with its context.
func TestWalkNeverOpensAFIFOSwappedForADirectory(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a", "b", "c\xe9"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fifo := filepath.Join(dir, "b")
	var swapped atomic.Bool
	var seen []string
	done := make(chan error, 1)
	go func() {
		_, err := Walk(context.Background(), root, func(e WalkEntry) error {
			p := e.Path()
			seen = append(seen, p)
			if p == "a" {
				// "b" was listed as a directory: a FIFO by the time it is opened.
				if err := os.RemoveAll(fifo); err != nil {
					return err
				}
				if err := syscall.Mkfifo(fifo, 0o600); err != nil {
					return err
				}
				swapped.Store(true)
			}
			return nil
		})
		done <- err
	}()
	opened := false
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
			w.Close()
			err = <-done
			return true
		}
		return !errors.Is(werr, syscall.ENXIO)
	})
	if opened {
		t.Error("the walk opened the FIFO standing where a directory was listed")
	}
	if want := []string{"a", "a/f", "b", "c\xe9", "c\xe9/f"}; err != nil || !slices.Equal(seen, want) {
		t.Errorf("walked %q, %v; want %q", seen, err, want)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Walk(ctx, root, func(WalkEntry) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("a walk whose context ended: %v", err)
	}
}
