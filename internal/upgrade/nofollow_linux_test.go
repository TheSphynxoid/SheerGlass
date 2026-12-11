package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A FIFO in place of the request must not block the root side.
func TestReadRequestFIFODoesNotBlock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "upgrade-request.json")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := TakeRequest(p)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("blocked on a FIFO")
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("FIFO left: %v", err)
	}
}
