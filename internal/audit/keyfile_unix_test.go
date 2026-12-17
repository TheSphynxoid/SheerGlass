//go:build unix

package audit

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe in the key file's place makes nobody wait.
func TestKeyFileThatIsAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), KeyFile)
	must(t, syscall.Mkfifo(path, 0o600))
	done := make(chan error, 1)
	go func() { _, err := readKeyFile(path); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a pipe is read")
		}
	case <-time.After(10 * time.Second):
		t.Error("it waits for the pipe")
	}
	// Also when it took the file's place after the first look.
	if f, err := openKeyFile(path); err == nil {
		f.Close()
	}
}
