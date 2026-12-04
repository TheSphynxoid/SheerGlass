//go:build linux

package volumeread

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A symlink in the volume that points outside it, named directly or as a
// directory on the way, is refused; so is a symlink named directly even if
// it stays inside.
func TestVolumeReadRefusesSymlinkEscapes(t *testing.T) {
	vol := volume(t, map[string]string{"in.txt": "inside", "sub/": ""})
	for link, target := range map[string]string{"etc": "/etc", "up": "..", "sub/back": "../../", "inlink": "in.txt"} {
		if err := os.Symlink(target, filepath.Join(vol, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"etc", "etc/shadow", "etc/passwd", "up", "up/x", "sub/back/etc/passwd", "inlink"} {
		e, err := Open(vol, p)
		if err == nil {
			e.Close()
			t.Errorf("Open(%q) opened", p)
			continue
		}
		if strings.Contains(err.Error(), vol) {
			t.Errorf("Open(%q): %v names the host path", p, err)
		}
	}
}

// A tar of a directory writes symlinks as symlink entries with their
// literal target and never follows them; FIFOs, sockets and devices are
// skipped (and a FIFO is never opened, which would block).
func TestVolumeReadTarSkipsSpecialFiles(t *testing.T) {
	vol := volume(t, map[string]string{"d/file.txt": "data", "d/sub/": ""})
	if err := os.Symlink("/etc", filepath.Join(vol, "d", "etc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(vol, "d", "sub", "passwd")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(vol, "d", "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	e, err := Open(vol, "d")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	var buf bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- WriteTar(&buf, e.Root, e.Dir, 1<<20) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WriteTar blocked (opened the FIFO?)")
	}
	got := tarEntries(t, buf.Bytes())
	want := map[string]string{"file.txt": "data", "sub/": "<dir>", "etc": "-> /etc", "sub/passwd": "-> /etc/passwd"}
	if len(got) != len(want) {
		t.Errorf("tar %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("tar[%q] = %q, want %q", k, got[k], v)
		}
	}

	// A FIFO named directly is refused without blocking.
	ch := make(chan error, 1)
	go func() {
		e, err := Open(vol, "d/fifo")
		if err == nil {
			e.Close()
		}
		ch <- err
	}()
	select {
	case err := <-ch:
		if err == nil {
			t.Error("Open of a FIFO succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open of a FIFO blocked")
	}
}
