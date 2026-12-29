//go:build linux

package agent

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/nodump"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"golang.org/x/sys/unix"
)

// mainThreadEnv names, in a copy of the test binary run by
// TestUnrestoredMainThreadIsLeft, the socket it connects to from its main
// thread, in init, as tailscaled's (before any test runs).
const mainThreadEnv = "SG_TEST_TAILNET_MAIN_THREAD"

// startDumpable is the test process's dumpable flag before any test ran
// (and so before any connect changed a uid).
var startDumpable, _ = nodump.Dumpable()

func init() {
	sock := os.Getenv(mainThreadEnv)
	if sock == "" {
		return
	}
	// init runs on the main thread, the main goroutine locked to it. The
	// return to root fails, as it never does on a box.
	setEUID = failingReturn(setEUID)
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		fmt.Println("socket:", err)
		os.Exit(2)
	}
	done := make(chan error, 1)
	connectThread(s, &unix.SockaddrUnix{Name: sock}, 0, done)
	err = <-done
	fmt.Printf("on main: %v\nconnect: %v\n", unix.Gettid() == unix.Getpid(), err)
	b, _ := os.ReadFile(fmt.Sprintf("/proc/self/task/%d/status", unix.Getpid()))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "Uid:") {
			fmt.Println("main thread", l)
		}
	}
	os.Exit(0)
}

// failingReturn is set as setEUID, failing the return to uid 0.
func failingReturn(set func(uintptr) unix.Errno) func(uintptr) unix.Errno {
	return func(uid uintptr) unix.Errno {
		if uid == 0 {
			return unix.EPERM
		}
		return set(uid)
	}
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("changes a thread's uid: root only")
	}
}

// threadsNotRoot are the process's threads whose uids are not all 0, by
// their status's Uid line.
func threadsNotRoot(t *testing.T) []string {
	t.Helper()
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range tasks {
		b, err := os.ReadFile(filepath.Join("/proc/self/task", e.Name(), "status"))
		if err != nil {
			continue // a thread that ended meanwhile
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Uid:") && strings.Join(strings.Fields(l), " ") != "Uid: 0 0 0 0" {
				out = append(out, e.Name()+" "+l)
			}
		}
	}
	return out
}

// listen is a socket in a temporary folder that accepts connections and
// closes them.
func listen(t *testing.T) string {
	t.Helper()
	dir := shortTemp(t)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// As tailscaled's: anybody may connect (the uid connects by its path
	// here, not through a descriptor).
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return sock
}

// connectMany connects to sock n times from each of k goroutines at once,
// as concurrent checks do, while other goroutines read their thread's
// effective uid; it returns what those read that was not 0.
func connectMany(t *testing.T, sock string, k, n int) []int {
	t.Helper()
	var stop atomic.Bool
	var mu sync.Mutex
	var seen []int
	var watchers sync.WaitGroup
	for range 2 * runtime.GOMAXPROCS(0) {
		watchers.Add(1)
		go func() {
			defer watchers.Done()
			for !stop.Load() {
				if u := unix.Geteuid(); u != 0 {
					mu.Lock()
					seen = append(seen, u)
					mu.Unlock()
				}
				runtime.Gosched()
			}
		}()
	}
	var wg sync.WaitGroup
	for range k {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range n {
				s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Error(err)
					return
				}
				if err := connectAs(s, &unix.SockaddrUnix{Name: sock}); err != nil && err != unix.EAGAIN {
					t.Errorf("connect: %v", err)
				}
				unix.Close(s)
			}
		}()
	}
	wg.Wait()
	stop.Store(true)
	watchers.Wait()
	return seen
}

// Connects at once from many checks, as root, leave every thread of the
// process root, and the process as dumpable as it was: the dumpable flag
// is the process's, and Linux sets it at each change of an effective uid,
// so no connect's window overlaps another's, and each puts back the flag
// the process is to keep (nodump.Set's), never one read inside a window.
// No other goroutine runs as the uid meanwhile.
func TestConnectsLeaveEveryThreadRoot(t *testing.T) {
	needRoot(t)
	sock := listen(t)
	check := func(what string, want int) {
		t.Helper()
		if seen := connectMany(t, sock, 32, 50); len(seen) > 0 {
			t.Errorf("%s: other goroutines ran as uid %v during the connects", what, seen[:min(len(seen), 5)])
		}
		if d, err := nodump.Dumpable(); err != nil || d != want {
			t.Errorf("%s: dumpable %d (%v), want %d", what, d, err, want)
		}
		if bad := threadsNotRoot(t); len(bad) > 0 {
			t.Errorf("%s: threads not root: %v", what, bad)
		}
	}
	// A process nodump left dumpable, as it was before any connect: where
	// the system's suid_dumpable is not 1, a change of uid moves the flag.
	if _, ok := nodump.Chosen(); !ok && startDumpable == 1 {
		check("dumpable", 1)
	} else {
		t.Logf("the process was not dumpable at start (%d): only the case of nodump", startDumpable)
	}
	if allowed, err := nodump.Set(); allowed || err != nil {
		t.Fatalf("nodump: %v %v", allowed, err)
	}
	check("not dumpable", 0)
}

// A thread that could not be made root again ends with its goroutine: it
// is never given back to the scheduler, so no goroutine runs as the uid,
// and the process is left as dumpable as it was.
func TestUnrestoredThreadEnds(t *testing.T) {
	needRoot(t)
	sock := listen(t)
	want, err := wantDumpable()
	if err != nil {
		t.Fatal(err)
	}
	set := setEUID
	setEUID = failingReturn(set)
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = connectAs(s, &unix.SockaddrUnix{Name: sock})
	setEUID = set
	unix.Close(s)
	if err == nil {
		t.Error("a connect whose thread was not made root again succeeded")
	}
	testwait.For(t, "the thread to end", func() bool { return len(threadsNotRoot(t)) == 0 })
	if seen := connectMany(t, sock, 8, 20); len(seen) > 0 {
		t.Errorf("goroutines ran as uid %v after it", seen[:min(len(seen), 5)])
	}
	if d, err := nodump.Dumpable(); err != nil || d != want {
		t.Errorf("dumpable %d (%v), want %d", d, err, want)
	}
}

// The main thread is never the one whose uid changes: Go does not end it
// with a goroutine locked to it, but leaves it parked, so a failed return
// to root would leave the process's own status naming the uid. A copy of
// the test binary connects from its main thread, in init, and fails the
// return to root.
func TestUnrestoredMainThreadIsLeft(t *testing.T) {
	needRoot(t)
	sock := listen(t)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), mainThreadEnv+"="+sock)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "on main: true") {
		t.Fatalf("the copy did not connect from its main thread:\n%s", text)
	}
	if !strings.Contains(text, "connect: ") || strings.Contains(text, "connect: <nil>") {
		t.Errorf("the connect did not fail:\n%s", text)
	}
	var uid string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "main thread Uid:") {
			uid = strings.Join(strings.Fields(strings.TrimPrefix(l, "main thread ")), " ")
		}
	}
	if uid != "Uid: 0 0 0 0" {
		t.Errorf("the main thread's uids after it: %q\n%s", uid, text)
	}
}
