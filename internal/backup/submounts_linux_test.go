package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// As root, a command on a volume sees what is mounted inside the volume (a
// tmpfs, a directory bound there) as the volume's containers do: a backup
// reads its files, a link inside it is not followed either, a read-only
// command writes nothing there, and a write lands on the mount, not in the
// directory under it. The mounts are made in a namespace of the test's own.
// (scripts/test-as-root.sh)
func TestVolumeToolsSeeWhatIsMountedInsideTheVolume(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run scripts/test-as-root.sh")
	}
	ctx := context.Background()
	base := t.TempDir()
	outside := filepath.Join(base, "host")
	disk := filepath.Join(base, "disk")
	vol := filepath.Join(base, "volumes", "o", "app", "media")
	sub, bound := filepath.Join(vol, "uploads"), filepath.Join(vol, "bound")
	for _, d := range []string{outside, disk, sub, bound} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const secret = "the host's own file"
	if err := os.WriteFile(filepath.Join(outside, "shadow"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(disk, "on-the-disk"), []byte("d"), 0o644); err != nil {
		t.Fatal(err)
	}
	inOwnMounts(t, func() {
		if err := unix.Mount("tmpfs", sub, "tmpfs", 0, "size=4m"); err != nil {
			t.Errorf("mount a tmpfs in the volume: %v", err)
			return
		}
		if err := unix.Mount(disk, bound, "", unix.MS_BIND, ""); err != nil {
			t.Errorf("bind a directory in the volume: %v", err)
			return
		}
		if err := os.WriteFile(filepath.Join(sub, "uploaded"), []byte("u"), 0o644); err != nil {
			t.Error(err)
			return
		}
		if err := os.Symlink(outside, filepath.Join(sub, "d")); err != nil {
			t.Error(err)
			return
		}

		// What a backup reads: the files on both mounts.
		var out bytes.Buffer
		if err := (ExecRunner{Path: "find"}).Run(ctx, Cmd{Args: []string{vol}, Stdout: &out, Volume: vol}); err != nil {
			t.Errorf("find in the volume: %v", err)
		}
		for _, want := range []string{filepath.Join(sub, "uploaded"), filepath.Join(bound, "on-the-disk")} {
			if !strings.Contains(out.String(), want+"\n") {
				t.Errorf("a command on the volume does not see %s:\n%s", want, out.String())
			}
		}

		// A link on a mount inside the volume is not followed.
		out.Reset()
		err := ExecRunner{Path: "cat"}.Run(ctx, Cmd{Args: []string{filepath.Join(sub, "d", "shadow")}, Stdout: &out, Volume: vol})
		if err == nil || strings.Contains(out.String(), secret) {
			t.Errorf("a read through a link on a mount in the volume: %v, %q", err, out.String())
		}

		// Read-only for a read, on the mounts too.
		for _, p := range []string{filepath.Join(sub, "ro"), filepath.Join(bound, "ro")} {
			if err := (ExecRunner{Path: "/bin/sh"}).Run(ctx, Cmd{Args: []string{"-c", `echo x > "$0"`, p}, Volume: vol}); err == nil {
				t.Errorf("a read-only command wrote %s", p)
			}
		}

		// A write lands on the mount.
		w := filepath.Join(sub, "restored")
		if err := (ExecRunner{Path: "/bin/sh"}).Run(ctx, Cmd{Args: []string{"-c", `echo r > "$0"`, w}, Volume: vol, VolumeWrite: true}); err != nil {
			t.Errorf("a write on a mount in the volume: %v", err)
		}
		if b, err := os.ReadFile(w); err != nil || string(b) != "r\n" {
			t.Errorf("the write is not on the mount: %q, %v", b, err)
		}
		if err := unix.Unmount(sub, 0); err != nil {
			t.Errorf("unmount: %v", err)
			return
		}
		if _, err := os.Lstat(filepath.Join(sub, "restored")); err == nil {
			t.Error("the write landed in the directory under the mount")
		}
	})
}

// inOwnMounts runs fn on a thread of its own in a mount namespace of its
// own, whose mounts are private: what fn mounts, and the commands it starts
// see, is seen nowhere else, and goes with the thread.
func inOwnMounts(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			t.Errorf("make the mounts private: %v", err)
			return
		}
		fn()
	}()
	<-done
}
