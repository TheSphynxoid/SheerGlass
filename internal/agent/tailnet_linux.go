//go:build linux

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"golang.org/x/sys/unix"
)

// dialTailnet connects to tailscaled's socket in dir, sg-tailnet's run
// volume's directory under dataRoot (volume.Dir of its record), never
// through a link sg-tailnet put there: the directory is opened one step at
// a time without following one (volume.OpenDir), the socket O_PATH and
// O_NOFOLLOW in it (which opens nothing), checked to be a socket, and
// connected to through that descriptor (/proc/self/fd), so that what is
// connected to is the inode checked, whatever is renamed meanwhile. A path
// of any length works so. As root, it connects as tailnetUID (connectAs).
// The socket is non-blocking: a listener whose backlog is full refuses at
// once, never holds the check.
func dialTailnet(ctx context.Context, dataRoot, dir string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, _, err := volume.OpenDir(dataRoot, dir, false)
	if err != nil {
		return nil, errTailnetSocket
	}
	defer d.Close()
	pfd, err := unix.Openat(int(d.Fd()), ingress.TailnetSocket, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errTailnetSocket
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, errTailnetSocket
	}
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, errTailnetUnreached
	}
	if err := connectAs(s, &unix.SockaddrUnix{Name: "/proc/self/fd/" + strconv.Itoa(pfd)}); err != nil {
		unix.Close(s)
		return nil, errTailnetUnreached
	}
	f := os.NewFile(uintptr(s), ingress.TailnetSocket)
	c, err := net.FileConn(f) // a copy of the descriptor
	f.Close()
	if err != nil {
		return nil, errTailnetUnreached
	}
	return c, nil
}

// errThreadKept is a connect whose thread could not be made root again as
// it was: the thread ends with its goroutine, never used again.
var errThreadKept = errors.New("the thread that connected could not be made as it was")

// connectAs connects fd to sa. An agent that runs as root connects as
// tailnetUID: tailscaled reads its caller's uid from the connection
// (SO_PEERCRED, as it was at connect), and lets uid 0 change its settings.
// The uid is changed for one thread alone, locked to a goroutine of its
// own, for the connect only: setresuid as a raw system call, which Linux
// applies to the calling thread (Go's own Setresuid changes every
// thread's), with the real and saved uids left 0 so that the thread can
// be root again. Only the effective uid changes, so the thread's
// filesystem uid follows it and its effective capabilities are dropped
// meanwhile; the connect goes through /proc/self/fd, which the thread may
// read as any uid (it is its own process's). The thread is given back to
// the scheduler only once it is root again with the capabilities it had
// and the process as dumpable as it was (an effective uid's change sets
// it to the system's suid_dumpable); otherwise it ends with the goroutine.
// Go makes no thread from a locked one (the template thread does), so no
// thread is made with the uid.
func connectAs(fd int, sa *unix.SockaddrUnix) error {
	if os.Geteuid() != 0 {
		return unix.Connect(fd, sa)
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		restored, err := connectOnThread(fd, sa)
		if restored {
			runtime.UnlockOSThread()
		}
		done <- err
	}()
	return <-done
}

// connectOnThread is connectAs on a locked thread; restored reports
// whether the thread is as it was.
func connectOnThread(fd int, sa *unix.SockaddrUnix) (restored bool, err error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3} // Pid 0: this thread
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, &caps[0]); err != nil {
		return true, err
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return true, err
	}
	minus := ^uintptr(0) // -1: left as it is
	if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, minus, tailnetUID, minus); e != 0 {
		return true, e // nothing changed
	}
	cerr := unix.Connect(fd, sa)
	if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, minus, 0, minus); e != 0 || unix.Geteuid() != 0 {
		return false, errThreadKept
	}
	hdr = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var now [2]unix.CapUserData
	if err := unix.Capget(&hdr, &now[0]); err != nil {
		return false, errThreadKept
	}
	if now != caps {
		hdr = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		if err := unix.Capset(&hdr, &caps[0]); err != nil {
			return false, errThreadKept
		}
	}
	if d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return false, errThreadKept
	} else if d != dumpable && (dumpable == 0 || dumpable == 1) {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, uintptr(dumpable), 0, 0, 0); err != nil {
			return false, errThreadKept
		}
	}
	return true, cerr
}
