//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// within fails the test if f does not return within testwait.Ceiling: what it
// opens must not hold it.
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(testwait.Ceiling):
		t.Fatal("held by what it opened")
	}
}

// The note of cleared settings is read as a regular file of the state
// folder only: a link there is refused (whatever it names, a file of the
// note's own shape included), and a FIFO is not waited on.
func TestClearedNoteReadOnlyAsARegularFile(t *testing.T) {
	dir := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "root-only.json")
	if err := os.WriteFile(elsewhere, []byte(`[{"org":"o","key":"k","at":"2026-12-24T00:00:00Z","by":"x"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, clearedNote)
	if err := os.Symlink(elsewhere, p); err != nil {
		t.Fatal(err)
	}
	if list, err := readCleared(p); err == nil {
		t.Errorf("read through a link: %+v", list)
	}
	os.Remove(p)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	within(t, func() {
		if _, err := readCleared(p); err == nil {
			t.Error("a FIFO was read as the note")
		}
	})
}

// The note is written through the folder: a FIFO at its temporary name holds
// nothing, and a file linked there is never written through.
func TestClearedNoteWrittenThroughTheFolder(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, clearedNote+".tmp")
	if err := os.Link(other, tmp); err != nil {
		t.Fatal(err)
	}
	c := clearedSetting{Org: "default", Key: "domain", At: time.Unix(1_800_000_000, 0).UTC(), By: "root"}
	if err := writeCleared(dir, []clearedSetting{c}); err != nil {
		t.Fatalf("with a hard link at the temporary name: %v", err)
	}
	if b, _ := os.ReadFile(other); !bytes.Equal(b, []byte("keep me")) {
		t.Errorf("the linked file was written through: %q", b)
	}
	if list, err := readCleared(filepath.Join(dir, clearedNote)); err != nil || len(list) != 1 || list[0] != c {
		t.Errorf("the note: %+v, %v", list, err)
	}
	os.Remove(tmp)
	if err := syscall.Mkfifo(tmp, 0o600); err != nil {
		t.Fatal(err)
	}
	within(t, func() {
		if err := writeCleared(dir, []clearedSetting{c, c}); err != nil {
			t.Errorf("with a FIFO at the temporary name: %v", err)
		}
	})
}
