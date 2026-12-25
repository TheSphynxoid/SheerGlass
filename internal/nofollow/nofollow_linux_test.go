package nofollow

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

// As root, on a kernel whose mount_setattr is missing (before 5.12, ENOSYS)
// or does not know nosymfollow (5.12 and 5.13, EINVAL), both stood in for,
// every mount under the directory is remounted on its own, and each is
// checked: a tmpfs and a read-only bound directory inside it get
// nosymfollow, nosuid, nodev and noexec, ro for a read, and the bound one
// stays read-only for a write too. (scripts/test-as-root.sh)
func TestGuardTreeRemountsEachMountWithoutMountSetattr(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run scripts/test-as-root.sh")
	}
	t.Cleanup(func() { mountSetattr = unix.MountSetattr })
	for _, kernel := range []struct {
		name string
		err  error
	}{{"no mount_setattr", unix.ENOSYS}, {"mount_setattr without nosymfollow", unix.EINVAL}} {
		for _, ro := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, ro %v", kernel.name, ro), func(t *testing.T) {
				mountSetattr = func(int, string, uint, *unix.MountAttr) error { return kernel.err }
				guardTreeOnTwoMounts(t, ro)
			})
		}
	}
}

func guardTreeOnTwoMounts(t *testing.T, ro bool) {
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
			func() error { return unix.Mount("", bound, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, "") },
			func() error { return unix.Mount(dir, dir, "", unix.MS_BIND|unix.MS_REC, "") },
		} {
			if err := step(); err != nil {
				t.Errorf("set up: %v", err)
				return
			}
		}
		if code, msg := guardTree(dir, ro); code != 0 {
			t.Errorf("guardTree: %d %s", code, msg)
			return
		}
		tree, err := mountTree(dir)
		if err != nil || len(tree) != 3 {
			t.Errorf("tree %+v, %v: want the volume and its two mounts", tree, err)
			return
		}
		for _, m := range tree {
			want := []string{"nosymfollow", "nosuid", "nodev", "noexec"}
			if ro || m.point == bound {
				want = append(want, "ro")
			} else {
				want = append(want, "rw")
			}
			for _, w := range want {
				if !slices.Contains(m.opts, w) {
					t.Errorf("%s is not %s: %v", m.point, w, m.opts)
				}
			}
		}
	}()
	<-done
}

// fakeKernel stands in for the mount calls of a kernel: its mounts, by
// point, the one at the volume first.
type fakeKernel struct {
	mounts      []mountEntry
	setattrErr  error
	nosymfollow bool // the remount knows MS_NOSYMFOLLOW (5.10 and later)
	dropRO      bool // a remount loses a mount's ro, whatever it is given
	remounts    []string
}

func (k *fakeKernel) ops() mountOps {
	return mountOps{
		setattr: func(string, uint64) error { return k.setattrErr },
		remount: func(point string, flags uintptr) error {
			k.remounts = append(k.remounts, point)
			for i := range k.mounts {
				if k.mounts[i].point != point {
					continue
				}
				opts := []string{"rw"}
				if flags&unix.MS_RDONLY != 0 && !k.dropRO {
					opts[0] = "ro"
				}
				for f, o := range map[uintptr]string{unix.MS_NOSUID: "nosuid", unix.MS_NODEV: "nodev", unix.MS_NOEXEC: "noexec"} {
					if flags&f != 0 {
						opts = append(opts, o)
					}
				}
				if flags&unix.MS_NOSYMFOLLOW != 0 && k.nosymfollow {
					opts = append(opts, "nosymfollow")
				}
				k.mounts[i].opts = opts
			}
			return nil
		},
		tree: func(string) ([]mountEntry, error) {
			return slices.Clone(k.mounts), nil
		},
	}
}

func volumeMounts() []mountEntry {
	return []mountEntry{
		{id: 40, parent: 30, point: "/v", opts: []string{"rw", "relatime"}},
		{id: 41, parent: 40, point: "/v/up", opts: []string{"rw"}},
		{id: 42, parent: 40, point: "/v/ref", opts: []string{"ro", "relatime"}},
	}
}

// Where mount_setattr is missing (ENOSYS) or does not know nosymfollow
// (EINVAL, Linux 5.12 and 5.13), each mount is remounted, the volume's
// first; a read-only one stays so for a write, and one the kernel makes
// writable, or leaves following links, refuses the command.
func TestGuardTreeFallsBackAndKeepsReadOnly(t *testing.T) {
	for _, setattrErr := range []error{unix.ENOSYS, unix.EINVAL} {
		for _, ro := range []bool{false, true} {
			k := &fakeKernel{mounts: volumeMounts(), setattrErr: setattrErr, nosymfollow: true}
			if code, msg := guardTreeWith(k.ops(), "/v", ro); code != 0 {
				t.Errorf("%v, ro %v: %d %s", setattrErr, ro, code, msg)
				continue
			}
			if !slices.Equal(k.remounts, []string{"/v", "/v/up", "/v/ref"}) {
				t.Errorf("%v: remounted %q", setattrErr, k.remounts)
			}
			for _, m := range k.mounts {
				if wantRO := ro || m.point == "/v/ref"; slices.Contains(m.opts, "ro") != wantRO {
					t.Errorf("%v, ro %v: %s is %v", setattrErr, ro, m.point, m.opts)
				}
			}
		}
	}
	k := &fakeKernel{mounts: volumeMounts(), setattrErr: unix.EINVAL, nosymfollow: true, dropRO: true}
	if code, msg := guardTreeWith(k.ops(), "/v", false); code != ExitSetup || !strings.Contains(msg, "/v/ref, mounted inside /v, is not ro") {
		t.Errorf("a read-only mount made writable: %d %s", code, msg)
	}
	k = &fakeKernel{mounts: volumeMounts(), setattrErr: unix.ENOSYS}
	if code, _ := guardTreeWith(k.ops(), "/v", true); code != ExitUnsupported {
		t.Errorf("a kernel without nosymfollow: %d, want unsupported", code)
	}
	k = &fakeKernel{mounts: volumeMounts(), setattrErr: unix.EPERM, nosymfollow: true}
	if code, _ := guardTreeWith(k.ops(), "/v", true); code != ExitSetup || len(k.remounts) != 0 {
		t.Errorf("another refusal of mount_setattr: %d, remounted %q", code, k.remounts)
	}
}
