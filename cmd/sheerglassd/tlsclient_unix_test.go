//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// The pin of the server's certificate is read from a regular file alone:
// a FIFO there gives no pin and holds nothing, nor does a link to an
// endless file.
func TestLocalPinReadsOnlyARegularFile(t *testing.T) {
	for name, plant := range map[string]func(p string) error{
		"fifo": func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"link": func(p string) error { return os.Symlink("/dev/zero", p) },
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			dir := filepath.Join(state, tlsDirName)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := plant(filepath.Join(dir, "server.crt")); err != nil {
				t.Fatal(err)
			}
			done := make(chan string, 1)
			go func() { done <- localPin(state) }()
			select {
			case pin := <-done:
				if pin != "" {
					t.Errorf("pin %q from a %s", pin, name)
				}
			case <-time.After(testwait.Ceiling):
				t.Fatalf("held by a %s", name)
			}
		})
	}
}
