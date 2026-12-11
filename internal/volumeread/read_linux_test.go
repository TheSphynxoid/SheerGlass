//go:build linux

package volumeread

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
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
	case <-time.After(testwait.Ceiling):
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
	case <-time.After(testwait.Ceiling):
		t.Fatal("Open of a FIFO blocked")
	}
}

// openRegular refuses anything but a regular file from its O_PATH
// descriptor, without opening it: a FIFO with no writer would block a real
// open (even here, where O_NONBLOCK is not asked for the probe), and a
// device node would reach its driver.
func TestOpenRegularNeverOpensSpecialFiles(t *testing.T) {
	vol := volume(t, map[string]string{"f.txt": "data"})
	if err := syscall.Mkfifo(filepath.Join(vol, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f.txt", filepath.Join(vol, "link")); err != nil {
		t.Fatal(err)
	}
	names := []string{"fifo", "link"}
	// A char device (like /dev/null) when this test may make one (root
	// with CAP_MKNOD, as in a container).
	if err := syscall.Mknod(filepath.Join(vol, "dev"), syscall.S_IFCHR|0o644, 1<<8|3); err == nil {
		names = append(names, "dev")
	} else {
		t.Logf("no device node (%v); checking the FIFO and the symlink", err)
	}
	root, err := os.OpenRoot(vol)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, n := range names {
		done := make(chan error, 1)
		go func() {
			f, _, err := openRegular(root, n)
			if err == nil {
				f.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, errNotRegular) {
				t.Errorf("%s: %v, want errNotRegular", n, err)
			}
		case <-time.After(testwait.Ceiling):
			t.Fatalf("%s: openRegular blocked: it opened the file", n)
		}
	}
	f, st, err := openRegular(root, "f.txt")
	if err != nil || st.Size() != 4 {
		t.Fatalf("regular file: %v %v", st, err)
	}
	f.Close()
}

// The tar walk opens a directory as a directory only: a FIFO or a device
// node standing where a directory was listed (a container renamed it in
// after the listing) is skipped inside the tree and refused at the top,
// without being opened (a FIFO with no writer would block the open).
func TestWriteTarNeverOpensANonDirectoryAsADirectory(t *testing.T) {
	vol := volume(t, map[string]string{"f.txt": "data"})
	if err := syscall.Mkfifo(filepath.Join(vol, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	names := []string{"fifo", "f.txt"}
	if err := syscall.Mknod(filepath.Join(vol, "dev"), syscall.S_IFCHR|0o644, 1<<8|3); err == nil {
		names = append(names, "dev")
	} else {
		t.Logf("no device node (%v); checking the FIFO and the file", err)
	}
	if err := os.Symlink("/etc", filepath.Join(vol, "link")); err != nil {
		t.Fatal(err)
	}
	names = append(names, "link")
	root, err := os.OpenRoot(vol)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	within := func(what string, fn func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			return err
		case <-time.After(testwait.Ceiling):
			t.Fatalf("%s blocked: it opened a non-directory", what)
			return nil
		}
	}
	for _, n := range names {
		// Listed as a directory inside the tree: skipped, nothing written.
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := within(n+" inside", func() error { return writeDir(tw, root, n, n, false) }); err != nil {
			t.Errorf("%s inside the tree: %v, want it skipped", n, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%s inside the tree: wrote %d bytes", n, buf.Len())
		}
		// Named as the directory to copy: refused.
		buf.Reset()
		err := within(n+" at the top", func() error { return WriteTar(&buf, root, n, 1<<20) })
		if err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("%s at the top: %v, want not a directory", n, err)
		}
	}
}
