//go:build linux

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/nodump"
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

// errDumpableKept is a connect after which the process could not be given
// back its dumpable flag.
var errDumpableKept = errors.New("the process's dumpable flag could not be put back")

// connectMu keeps the connects that change a thread's uid one at a time.
// The dumpable flag is the process's, one for all its threads, and Linux
// sets it to the system's suid_dumpable at every change of an effective
// uid: two windows that overlapped would each leave the flag as the
// other's change made it. The connect is non-blocking, so a window is
// short.
var connectMu sync.Mutex

// setEUID sets the calling thread's effective uid alone: setresuid as a
// raw system call, which Linux applies to the calling thread (Go's own
// Setresuid changes every thread's), the real and saved uids left. A
// variable for the tests, which make the return to root fail.
var setEUID = func(uid uintptr) unix.Errno {
	minus := ^uintptr(0) // -1: left as it is
	_, _, e := unix.RawSyscall(unix.SYS_SETRESUID, minus, uid, minus)
	return e
}

// onMainThread reports whether the calling thread is the process's main
// thread.
func onMainThread() bool { return unix.Gettid() == unix.Getpid() }

var firstDumpable struct {
	once sync.Once
	v    int
	err  error
}

// wantDumpable is the dumpable flag the process is to keep: the one
// nodump.Set gave it at start, or, when it gave none (dumps allowed, or a
// test), the flag as it was at the first connect, read under connectMu,
// outside any window. Never a flag read inside one.
func wantDumpable() (int, error) {
	if v, ok := nodump.Chosen(); ok {
		return v, nil
	}
	firstDumpable.once.Do(func() { firstDumpable.v, firstDumpable.err = nodump.Dumpable() })
	return firstDumpable.v, firstDumpable.err
}

// connectAs connects fd to sa. An agent that runs as root connects as
// tailnetUID: tailscaled reads its caller's uid from the connection
// (SO_PEERCRED, as it was at connect), and lets uid 0 change its settings.
// The uid is changed for one thread alone, locked to a goroutine of its
// own, for the connect only, one connect at a time (connectMu), with the
// real and saved uids left 0 so that the thread can be root again. Only
// the effective uid changes, so the thread's filesystem uid follows it
// and its effective capabilities are dropped meanwhile; the connect goes
// through /proc/self/fd, which the thread may read as any uid (it is its
// own process's). The thread is given back to the scheduler only once it
// is root again with the capabilities it had; otherwise it ends with its
// goroutine. Either way, the process is given back the dumpable flag it
// is to keep (wantDumpable). Go makes no thread from a locked one (the
// template thread does), so no thread is made with the uid, and the
// uid's thread is never the main thread, which Go would leave parked
// rather than end.
func connectAs(fd int, sa *unix.SockaddrUnix) error {
	if os.Geteuid() != 0 {
		return unix.Connect(fd, sa)
	}
	connectMu.Lock()
	defer connectMu.Unlock()
	want, err := wantDumpable()
	if err != nil {
		return err
	}
	if want != 0 && want != 1 {
		return errDumpableKept // a flag prctl can't set: no window opened
	}
	done := make(chan error, 1)
	go connectThread(fd, sa, want, done)
	return <-done
}

// connectThread is connectAs on a thread locked to this goroutine, which
// sends what came of it on done. On the main thread, it holds that thread
// while another goroutine, on another thread, connects. A thread that
// could not be made as it was is never unlocked: Go ends it with the
// goroutine.
func connectThread(fd int, sa *unix.SockaddrUnix, want int, done chan<- error) {
	runtime.LockOSThread()
	if onMainThread() {
		inner := make(chan error, 1)
		go connectThread(fd, sa, want, inner)
		err := <-inner
		runtime.UnlockOSThread()
		done <- err
		return
	}
	restored, err := connectOnThread(fd, sa, want)
	if !restored {
		done <- err
		return // locked: the thread ends here
	}
	runtime.UnlockOSThread()
	done <- err
}

// connectOnThread connects on the calling, locked thread as tailnetUID,
// and puts back the thread's uid and capabilities, then the process's
// dumpable flag (want), whatever came of the rest: every change of
// credentials before it (also capset's) may set the flag. restored reports
// whether the thread is as it was.
func connectOnThread(fd int, sa *unix.SockaddrUnix, want int) (restored bool, err error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3} // Pid 0: this thread
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, &caps[0]); err != nil {
		return true, err
	}
	if e := setEUID(tailnetUID); e != 0 {
		return true, e // nothing changed
	}
	cerr := unix.Connect(fd, sa)
	restored = setEUID(0) == 0 && unix.Geteuid() == 0 && restoreCaps(caps)
	derr := unix.Prctl(unix.PR_SET_DUMPABLE, uintptr(want), 0, 0, 0)
	switch {
	case !restored:
		return false, errThreadKept
	case derr != nil:
		return true, errDumpableKept
	}
	return true, cerr
}

// restoreCaps gives the calling thread the capabilities caps, read before
// its uid changed, when they differ from what it has now.
func restoreCaps(caps [2]unix.CapUserData) bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var now [2]unix.CapUserData
	if err := unix.Capget(&hdr, &now[0]); err != nil {
		return false
	}
	if now == caps {
		return true
	}
	hdr = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	return unix.Capset(&hdr, &caps[0]) == nil
}
