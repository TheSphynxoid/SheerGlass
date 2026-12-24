package docker

import (
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// endProcess signals a process only when it is in the container's cgroup
// and runs one of the exec's command's words: never another process that
// has the pid (another pid namespace's, or the pid given again).
func TestEndProcessSignalsOnlyTheExecsProcess(t *testing.T) {
	sleep := exec.Command("sleep", "60")
	if err := sleep.Start(); err != nil {
		t.Skip("no sleep")
	}
	done := make(chan error, 1)
	go func() { done <- sleep.Wait() }()
	t.Cleanup(func() { sleep.Process.Kill() })
	pid := sleep.Process.Pid
	proc := "/proc/" + strconv.Itoa(pid)
	testwait.For(t, "sleep to run", func() bool {
		b, err := os.ReadFile(proc + "/cmdline")
		return err == nil && strings.HasPrefix(string(b), "sleep\x00")
	})
	cg, err := os.ReadFile(proc + "/cgroup")
	if err != nil {
		t.Skip("no /proc")
	}
	// The last name of the child's cgroup stands for the container's id.
	lines := strings.Split(strings.TrimSpace(string(cg)), "\n")
	own := path.Base(lines[len(lines)-1])
	if own == "" || own == "/" {
		t.Skip("the test runs in the root cgroup")
	}
	for _, c := range []struct {
		id    string
		progs []string
	}{
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", []string{"sleep"}},
		{own, []string{"timeout", "pg_dump"}},
		{"", []string{"sleep"}},
	} {
		if err := endProcess(pid, c.id, c.progs); err == nil {
			t.Errorf("signalled for %q, %q", c.id, c.progs)
		}
	}
	select {
	case err := <-done:
		t.Fatalf("the process ended: %v", err)
	default:
	}
	if err := endProcess(pid, own, []string{"timeout", "60", "sleep"}); err != nil {
		t.Fatal(err)
	}
	err = <-done
	if ee, ok := err.(*exec.ExitError); !ok || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Errorf("the process ended with %v, want SIGTERM", err)
	}
}
