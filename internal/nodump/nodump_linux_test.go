package nodump

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A child that calls Set reports 0 from PR_GET_DUMPABLE and a core limit of
// 0; another process of its own user, without privileges, can't read its
// /proc/<pid>/environ, as it can without Set. With AllowEnv the mark stays.
func TestProcessNotDumpable(t *testing.T) {
	if os.Getenv("SG_NODUMP_CHILD") != "" {
		child()
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root, to run the child and the reader as a user without privileges")
	}
	const nobody = 65534
	// The test binary, where a user without privileges can run it.
	dir, err := os.MkdirTemp("", "nodump-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	bin := filepath.Join(dir, "nodump.test")
	b, err := os.ReadFile(os.Args[0])
	if err == nil {
		err = os.WriteFile(bin, b, 0o755)
	}
	if err == nil {
		err = os.Chmod(dir, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		env      string
		dumpable string
		readable bool
	}{
		{"set", "", "0", false},
		{"not set", "SG_NODUMP_SKIP=1", "1", true},
		{"allowed on purpose", AllowEnv + "=1", "1", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(bin, "-test.run=^TestProcessNotDumpable$")
			cmd.Env = append(os.Environ(), "SG_NODUMP_CHILD=1", "SG_NODUMP_SECRET=made-up-secret", c.env)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
			cmd.Dir = dir
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			buf := make([]byte, 64)
			n, err := out.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Fields(string(buf[:n]))
			// A program it runs keeps the filter: a dump of it holds no memory.
			if len(got) != 3 || got[0] != c.dumpable || c.dumpable == "0" && (got[1] != "0" || strings.Trim(got[2], "0") != "") {
				t.Fatalf("the child reports %q", got)
			}
			read := exec.Command("cat", "/proc/"+strconv.Itoa(cmd.Process.Pid)+"/environ")
			read.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
			b, err := read.CombinedOutput()
			if readable := err == nil && strings.Contains(string(b), "made-up-secret"); readable != c.readable {
				t.Errorf("its environ read by its own user: %v (%v)", readable, err)
			}
		})
	}
}

// child is the process TestProcessNotDumpable looks at.
func child() {
	if os.Getenv("SG_NODUMP_SKIP") == "" {
		if _, err := Set(); err != nil {
			fmt.Println("error", err)
			os.Exit(1)
		}
	}
	d, _ := Dumpable()
	var lim unix.Rlimit
	_ = unix.Getrlimit(unix.RLIMIT_CORE, &lim)
	filter, _ := exec.Command("cat", "/proc/self/coredump_filter").Output()
	fmt.Println(d, lim.Max, strings.TrimSpace(string(filter)))
	time.Sleep(time.Minute) // until the test kills it
	os.Exit(0)
}
