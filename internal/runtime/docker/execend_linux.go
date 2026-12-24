package docker

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// errNotTheExec is a pid that is not, or no longer, the exec's process.
var errNotTheExec = errors.New("the pid is not the exec's process")

// endProcess asks the process pid, the exec's in container containerID, to
// stop (SIGTERM). It is signalled through a pidfd opened first, and only
// when that process is in the container's cgroup and runs one of progs (the
// exec's command's words: timeout, or the program it runs in the same
// process): a pid the engine gives from another pid namespace (a Docker
// Desktop), or one the kernel has given to another process since, is never
// signalled.
func endProcess(pid int, containerID string, progs []string) error {
	if pid <= 1 || containerID == "" {
		return errNotTheExec
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	proc := "/proc/" + strconv.Itoa(pid)
	cg, err := os.ReadFile(proc + "/cgroup")
	if err != nil {
		return err
	}
	if !bytes.Contains(cg, []byte(containerID)) {
		return errNotTheExec
	}
	cmdline, err := os.ReadFile(proc + "/cmdline")
	if err != nil {
		return err
	}
	argv0, _, _ := bytes.Cut(cmdline, []byte{0})
	ok := false
	for _, p := range progs {
		ok = ok || (p != "" && filepath.Base(string(argv0)) == filepath.Base(p))
	}
	if !ok {
		return errNotTheExec
	}
	// What was read is of the process the pidfd holds while it is there.
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		return fmt.Errorf("%w: %v", errNotTheExec, err)
	}
	return unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0)
}
