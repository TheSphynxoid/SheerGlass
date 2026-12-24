package nofollow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// What statfs says of a mount (linux/statfs.h); x/sys has no names for
// them.
const (
	stRdonly      = 0x0001
	stNoSymFollow = 0x2000
)

func init() {
	if len(os.Args) > 0 && os.Args[0] == HelperName {
		os.Exit(helper(os.Args[1:]))
	}
}

// Command is a command that runs the program path with args where dir, an
// absolute and clean path, is mounted on itself with nosymfollow, nosuid,
// nodev and noexec, and read-only unless write. The program sees every
// other path as it is. A program not given by its path is looked up in
// PATH. When the guard can't be set up, the command fails before the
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
// directory on itself without links, checks that the kernel did so, and
// becomes the program.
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
	if err := unix.Mount(dir, dir, "", unix.MS_BIND, ""); err != nil {
		return fail(ExitSetup, "mount %s on itself: %v", dir, err)
	}
	flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_NOSYMFOLLOW | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if ro {
		flags |= unix.MS_RDONLY
	}
	if err := unix.Mount("", dir, "", flags, ""); err != nil {
		if errors.Is(err, unix.EINVAL) {
			return fail(ExitUnsupported, "the kernel can't mount %s without following links (nosymfollow needs Linux 5.10 or later)", dir)
		}
		return fail(ExitSetup, "mount %s without links: %v", dir, err)
	}
	// A kernel older than nosymfollow ignores the flag it does not know: ask
	// what the mount is now.
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fail(ExitSetup, "read the mount of %s: %v", dir, err)
	}
	if st.Flags&stNoSymFollow == 0 {
		return fail(ExitUnsupported, "the kernel can't mount %s without following links (nosymfollow needs Linux 5.10 or later)", dir)
	}
	if ro && st.Flags&stRdonly == 0 {
		return fail(ExitSetup, "%s is not read-only once mounted so", dir)
	}
	argv := append([]string{filepath.Base(prog)}, args[3:]...)
	err := unix.Exec(prog, argv, os.Environ())
	return fail(127, "run %s: %v", filepath.Base(prog), err) // as a shell says it
}
