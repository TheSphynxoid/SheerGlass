package nofollow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() {
	if len(os.Args) > 0 && os.Args[0] == HelperName {
		os.Exit(helper(os.Args[1:]))
	}
}

// Command is a command that runs the program path with args where dir, an
// absolute and clean path, is mounted on itself, with every mount inside
// it, each with nosymfollow, nosuid, nodev and noexec, and read-only unless
// write. The program sees every other path as it is. A program not given
// by its path is looked up in PATH. When the guard can't be set up, the command fails before the
// program runs (Unsupported).
func Command(ctx context.Context, dir string, write bool, path string, args ...string) (*exec.Cmd, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, fmt.Errorf("%s: %q is not a volume's directory", HelperName, dir)
	}
	prog, err := exec.LookPath(path)
	if err != nil {
		return nil, err
	}
	if prog, err = filepath.Abs(prog); err != nil {
		return nil, err
	}
	mode := "ro"
	if write {
		mode = "rw"
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", append([]string{mode, dir, prog}, args...)...)
	cmd.Args[0] = HelperName
	// The child is made in a mount namespace of its own, whose mounts are
	// all private (Go marks / so): nothing it mounts is seen outside.
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	return cmd, nil
}

// helper runs in the namespace Command made: args are the mode ("ro" or
// "rw"), the directory, the program's path and its arguments. It mounts the
// directory on itself, with every mount inside it, without links, checks
// that the kernel did so for each, and becomes the program.
func helper(args []string) int {
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(os.Stderr, HelperName+": "+format+"\n", a...)
		return code
	}
	if len(args) < 3 || (args[0] != "ro" && args[0] != "rw") {
		return fail(ExitSetup, "usage: %s ro|rw <dir> <program> [<argument>...]", HelperName)
	}
	ro, dir, prog := args[0] == "ro", args[1], args[2]
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || !filepath.IsAbs(prog) {
		return fail(ExitSetup, "%q or %q is not an absolute path", dir, prog)
	}
	// Mounts made here must stay here, whatever Go's own unshare did.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail(ExitSetup, "make the mounts private: %v", err)
	}
	// Recursively: what is mounted inside the directory (a disk, a tmpfs, a
	// directory bound there) is seen as the volume's containers see it, and
	// each of those mounts is guarded too (guardTree).
	if err := unix.Mount(dir, dir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fail(ExitSetup, "mount %s on itself: %v", dir, err)
	}
	if code, msg := guardTree(dir, ro); code != 0 {
		return fail(code, "%s", msg)
	}
	argv := append([]string{filepath.Base(prog)}, args[3:]...)
	err := unix.Exec(prog, argv, os.Environ())
	return fail(127, "run %s: %v", filepath.Base(prog), err) // as a shell says it
}

// mountSetattr is unix.MountSetattr; a test stands in a kernel without it.
var mountSetattr = unix.MountSetattr

// unsupported is the helper's message when the kernel can't mount dir
// without following links.
func unsupported(dir string) string {
	return fmt.Sprintf("the kernel can't mount %s without following links (nosymfollow needs Linux 5.10 or later)", dir)
}

// guardTree gives the mount at dir, a recursive bind of dir on itself, and
// every mount under it nosymfollow, nosuid, nodev and noexec, and ro too,
// then checks each in /proc/self/mountinfo. It sets them all at once with
// mount_setattr(AT_RECURSIVE), or, on a kernel whose mount_setattr is
// missing (before 5.12: ENOSYS) or does not know nosymfollow (5.12 and 5.13,
// whose MOUNT_ATTR_* stop before it: EINVAL), remounts each mount in turn,
// parents first, keeping ro on each that was. A mount left without one of
// them, or a read-only one made writable, fails it (code ExitUnsupported or
// ExitSetup, and why): nothing runs.
func guardTree(dir string, ro bool) (code int, msg string) {
	return guardTreeWith(realMounts, dir, ro)
}

// mountOps are the calls guardTree makes; a test stands in a kernel.
type mountOps struct {
	setattr func(dir string, set uint64) error
	remount func(point string, flags uintptr) error
	tree    func(dir string) ([]mountEntry, error)
}

var realMounts = mountOps{
	setattr: func(dir string, set uint64) error {
		return mountSetattr(unix.AT_FDCWD, dir, unix.AT_RECURSIVE|unix.AT_SYMLINK_NOFOLLOW, &unix.MountAttr{Attr_set: set})
	},
	remount: func(point string, flags uintptr) error { return unix.Mount("", point, "", flags, "") },
	tree:    mountTree,
}

func guardTreeWith(sys mountOps, dir string, ro bool) (code int, msg string) {
	before, terr := sys.tree(dir)
	if terr != nil {
		return ExitSetup, terr.Error()
	}
	set := uint64(unix.MOUNT_ATTR_NOSYMFOLLOW | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC)
	if ro {
		set |= unix.MOUNT_ATTR_RDONLY
	}
	switch err := sys.setattr(dir, set); {
	case err == nil:
	case errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL):
		// Each mount on its own, the top one first, so that no path to a
		// lower one follows a link. A remount sets a mount's own flags
		// whole: one that was read-only stays so (its atime is kept, as
		// none is given).
		flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_NOSYMFOLLOW | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
		for i, m := range before {
			f := flags
			if ro || slices.Contains(m.opts, "ro") {
				f |= unix.MS_RDONLY
			}
			if err := sys.remount(m.point, f); err != nil {
				if i == 0 && errors.Is(err, unix.EINVAL) {
					return ExitUnsupported, unsupported(dir)
				}
				return ExitSetup, fmt.Sprintf("mount %s without links: %v", m.point, err)
			}
		}
	default:
		return ExitSetup, fmt.Sprintf("mount %s without links: %v", dir, err)
	}
	tree, terr := sys.tree(dir)
	if terr != nil {
		return ExitSetup, terr.Error()
	}
	wasRO := map[int]bool{}
	for _, m := range before {
		wasRO[m.id] = slices.Contains(m.opts, "ro")
	}
	// A kernel older than nosymfollow ignores the flag it does not know: ask
	// what each mount is now.
	for i, m := range tree {
		want := []string{"nosymfollow", "nosuid", "nodev", "noexec"}
		if ro || wasRO[m.id] {
			want = append(want, "ro")
		}
		for _, w := range want {
			if slices.Contains(m.opts, w) {
				continue
			}
			if i == 0 && w == "nosymfollow" {
				return ExitUnsupported, unsupported(dir)
			}
			if i == 0 {
				return ExitSetup, fmt.Sprintf("%s is not %s once mounted so", dir, w)
			}
			return ExitSetup, fmt.Sprintf("%s, mounted inside %s, is not %s once mounted so", m.point, dir, w)
		}
	}
	return 0, ""
}

// mountEntry is one mount of /proc/self/mountinfo: its id, its parent's,
// where it is mounted, and its own options (ro, nosuid, nosymfollow, ...).
type mountEntry struct {
	id, parent int
	point      string
	opts       []string
}

// mountTree is the mount at dir and every mount under it that a path
// reaches, the one at dir first and each parent before its children: what
// /proc/self/mountinfo lists under the mount whose id statx gives for dir. A
// mount over another at the same place hides it: the hidden one is left
// out (subtree).
func mountTree(dir string) ([]mountEntry, error) {
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, dir, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stx); err != nil {
		return nil, fmt.Errorf("read the mount of %s: %v", dir, err)
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return nil, fmt.Errorf("read the mount of %s: the kernel does not say which it is", dir)
	}
	// The thread's own: a mount namespace is a thread's, and /proc/self is
	// the process's first thread.
	b, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read the mounts: %v", err)
	}
	all, err := parseMountinfo(b)
	if err != nil {
		return nil, err
	}
	return subtree(all, int(stx.Mnt_id))
}

// subtree is the mount top of all and the mounts under it that a path
// reaches, each parent before its children.
func subtree(all []mountEntry, top int) ([]mountEntry, error) {
	byID := map[int]mountEntry{}
	children := map[int][]mountEntry{}
	for _, m := range all {
		byID[m.id] = m
		if m.parent != m.id {
			children[m.parent] = append(children[m.parent], m)
		}
	}
	root, ok := byID[top]
	if !ok {
		return nil, fmt.Errorf("read the mounts: mount %d is not listed", top)
	}
	// A mount another was mounted over at the same place is reached by no
	// path, nor is what is mounted on it: the one over it is, its child.
	var over func(m mountEntry) mountEntry
	over = func(m mountEntry) mountEntry {
		for _, o := range children[m.id] {
			if o.point == m.point {
				return over(o)
			}
		}
		return m
	}
	out := []mountEntry{over(root)}
	for i := 0; i < len(out); i++ {
		for _, c := range children[out[i].id] {
			out = append(out, over(c))
		}
	}
	return out, nil
}

// parseMountinfo reads the lines of /proc/self/mountinfo (proc(5)).
func parseMountinfo(b []byte) ([]mountEntry, error) {
	var out []mountEntry
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			return nil, fmt.Errorf("read the mounts: a line of mountinfo has %d fields", len(f))
		}
		id, err1 := strconv.Atoi(f[0])
		parent, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			return nil, errors.New("read the mounts: a mount id is not a number")
		}
		out = append(out, mountEntry{id: id, parent: parent, point: unescapeMount(f[4]), opts: strings.Split(f[5], ",")})
	}
	return out, nil
}

// unescapeMount undoes the octal escapes (\040 for a space, ...) the kernel
// writes a path of mountinfo with.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
