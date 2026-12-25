package nofollow

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// The mounts under a volume's are read from mountinfo as a path reaches
// them: each parent before its children, a path with a space as it is, and
// a mount hidden by another at the same place, with what is mounted on it,
// left out for the one over it.
func TestMountTreeIsWhatAPathReaches(t *testing.T) {
	info := `22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 0:30 /srv/v /srv/v rw,nosuid shared:2 - ext4 /dev/sdb1 rw
40 30 0:40 / /srv/v/media rw,nosymfollow - ext4 /dev/sda1 rw
41 40 0:41 / /srv/v/media/up\040loads ro,nosymfollow - tmpfs tmpfs rw
42 40 0:42 / /srv/v/media/cache rw - tmpfs tmpfs rw
43 42 0:43 / /srv/v/media/cache/deep rw - tmpfs tmpfs rw
44 42 0:44 / /srv/v/media/cache rw,nosymfollow - tmpfs tmpfs rw
45 22 0:45 / /elsewhere rw - tmpfs tmpfs rw
`
	all, err := parseMountinfo([]byte(info))
	if err != nil {
		t.Fatal(err)
	}
	got, err := subtree(all, 40)
	if err != nil {
		t.Fatal(err)
	}
	var points []string
	for _, m := range got {
		points = append(points, m.point)
	}
	want := []string{"/srv/v/media", "/srv/v/media/up loads", "/srv/v/media/cache"}
	if !slices.Equal(points, want) {
		t.Errorf("tree %q, want %q", points, want)
	}
	if got[2].id != 44 || !slices.Contains(got[1].opts, "ro") {
		t.Errorf("tree %+v: the mount over the hidden one, with its options", got)
	}
	if _, err := subtree(all, 99); err == nil {
		t.Error("a mount not listed gave a tree")
	}
	if _, err := parseMountinfo([]byte("1 2 3\n")); err == nil {
		t.Error("a short line was read")
	}
}

// As root, on a kernel without mount_setattr (stood in for), every mount
// under the directory is remounted on its own, and each is checked: a
// tmpfs and a bound directory inside it get nosymfollow, nosuid, nodev,
// noexec and ro. (scripts/test-as-root.sh)
func TestGuardTreeRemountsEachMountWithoutMountSetattr(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run scripts/test-as-root.sh")
	}
	mountSetattr = func(int, string, uint, *unix.MountAttr) error { return unix.ENOSYS }
	t.Cleanup(func() { mountSetattr = unix.MountSetattr })
	base := t.TempDir()
	dir, disk := filepath.Join(base, "vol"), filepath.Join(base, "disk")
	sub, bound := filepath.Join(dir, "sub"), filepath.Join(dir, "bound")
	for _, d := range []string{sub, bound, disk} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread and its mounts end with the goroutine
		for _, step := range []func() error{
			func() error { return unix.Unshare(unix.CLONE_NEWNS) },
			func() error { return unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "") },
			func() error { return unix.Mount("tmpfs", sub, "tmpfs", 0, "size=1m") },
			func() error { return unix.Mount(disk, bound, "", unix.MS_BIND, "") },
			func() error { return unix.Mount(dir, dir, "", unix.MS_BIND|unix.MS_REC, "") },
		} {
			if err := step(); err != nil {
				t.Errorf("set up: %v", err)
				return
			}
		}
		if code, msg := guardTree(dir, true); code != 0 {
			t.Errorf("guardTree: %d %s", code, msg)
			return
		}
		tree, err := mountTree(dir)
		if err != nil || len(tree) != 3 {
			t.Errorf("tree %+v, %v: want the volume and its two mounts", tree, err)
			return
		}
		for _, m := range tree {
			for _, w := range []string{"nosymfollow", "nosuid", "nodev", "noexec", "ro"} {
				if !slices.Contains(m.opts, w) {
					t.Errorf("%s is not %s: %v", m.point, w, m.opts)
				}
			}
		}
	}()
	<-done
}
