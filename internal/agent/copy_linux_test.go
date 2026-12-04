//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A symlink a container left in its volume never lets a copy read outside
// it: named directly or on the way it is refused, and in a tar it is an
// entry with its literal target, never followed. A FIFO is skipped.
func TestCopyOutSymlinkEscapes(t *testing.T) {
	s := newCopyServer(t)
	a, vol, _ := copyAgent(t, s, map[string]string{"d/ok.txt": "ok"})
	if err := os.Symlink("/etc", filepath.Join(vol, "etc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(vol, "d", "passwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../../../", filepath.Join(vol, "d", "up")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(vol, "d", "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCopies(a,
		copyOf("cp-etc", "etc/passwd", 1<<20),
		copyOf("cp-link", "d/passwd", 1<<20),
		copyOf("cp-up", "d/up/etc/passwd", 1<<20),
		copyOf("cp-fifo", "d/fifo", 1<<20),
	)
	runCopies(a, copyOf("cp-tar", "d", 1<<20))
	for _, id := range []string{"cp-etc", "cp-link", "cp-up", "cp-fifo"} {
		got, ok := s.answer(id)
		if !ok || got.refusal == "" || len(got.body) != 0 {
			t.Errorf("%s: answer %+v", id, got)
		}
		if strings.Contains(string(got.body), "root:") {
			t.Errorf("%s: read /etc/passwd", id)
		}
	}
	got, ok := s.answer("cp-tar")
	if !ok || got.kind != "tar" || got.bodyErr != nil {
		t.Fatalf("tar answer %+v", got)
	}
	names := tarNames(t, got.body)
	want := map[string]string{"ok.txt": "ok", "passwd": "-> /etc/passwd", "up": "-> ../../../../../../"}
	if len(names) != len(want) {
		t.Errorf("tar %v, want %v", names, want)
	}
	for k, v := range want {
		if names[k] != v {
			t.Errorf("tar[%q] = %q, want %q", k, names[k], v)
		}
	}
	if strings.Contains(string(got.body), "root:") {
		t.Error("the tar holds /etc/passwd")
	}
}
