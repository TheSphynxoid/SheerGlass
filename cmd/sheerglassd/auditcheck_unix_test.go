//go:build unix

package main

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Interrupted, audit-check removes its copy of the database: on Ctrl-C and on
// SIGTERM.
func TestAuditCheckInterruptedLeavesNoCopy(t *testing.T) {
	if dir := os.Getenv("SG_CHECK_STOP_DIR"); dir != "" {
		auditCheckCopied = func(work string) {
			os.Stdout.WriteString("copied " + work + "\n")
			select {}
		}
		t.Fatal(run([]string{"audit-check", "--state-dir", dir}, &bytes.Buffer{}))
	}
	_, dir := initBox(t)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestAuditCheckInterruptedLeavesNoCopy$")
			cmd.Env = append(os.Environ(), "SG_CHECK_STOP_DIR="+dir, "TMPDIR="+t.TempDir())
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(out)
			work := ""
			for sc.Scan() {
				if w, ok := strings.CutPrefix(sc.Text(), "copied "); ok {
					work = w
					break
				}
			}
			if work == "" {
				cmd.Process.Kill()
				t.Fatal("it never made its copy")
			}
			if _, err := os.Stat(work); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				cmd.Process.Kill()
				t.Fatal("it didn't stop")
			}
			if _, err := os.Stat(work); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("its copy %s is left: %v", work, err)
			}
		})
	}
}
