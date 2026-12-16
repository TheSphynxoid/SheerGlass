package upgrade

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func inRAM(t *testing.T, dir string) bool {
	t.Helper()
	var fs unix.Statfs_t
	must(t, unix.Statfs(dir, &fs))
	return fs.Type == unix.RAMFS_MAGIC
}

// The plain copy of the database is in memory, root's alone, and nothing of it
// stays: after success, after a failure, and once the next run has begun after
// one that was killed.
func TestWorkCopyInMemory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting needs root")
	}
	if dir := os.Getenv("SG_KILL_WORK"); dir != "" {
		u := &Upgrader{Paths: Paths{WorkMount: dir, Backups: filepath.Dir(dir)}}
		u.defaults()
		must(t, u.openWork(1<<20, 0))
		must(t, os.WriteFile(filepath.Join(dir, plainDB), []byte("plain"), 0o600))
		os.Exit(77)
	}
	b := oldBox(t)
	b.paths.WorkMount = filepath.Join(t.TempDir(), "work")
	t.Cleanup(func() { _ = unmountRAM(b.paths.WorkMount) })
	gone := func(when string) {
		t.Helper()
		if _, err := os.Lstat(b.paths.WorkMount); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the working folder is still there (%v)", when, err)
		}
		b.noLeftovers(t)
	}
	looked := 0
	look := func(u *Upgrader) {
		u.at = func(step string) {
			if step != "rehearsal copied" && step != "database copied" {
				return
			}
			looked++
			fi, err := os.Stat(u.work)
			must(t, err)
			if u.work != b.paths.WorkMount || !inRAM(t, u.work) || fi.Mode().Perm() != 0o700 {
				t.Errorf("the working folder is %s, in memory %v, mode %v", u.work, inRAM(t, u.work), fi.Mode())
			}
			if fileExists(filepath.Join(b.paths.Backups, diskWorkDir)) {
				t.Error("there is one on the disk too")
			}
		}
	}

	u := b.upgrader(true, false)
	look(u)
	u.writeSpeed = func(string, int64) (float64, error) { return 0, errors.New("no") }
	if err := u.Run(context.Background()); err == nil {
		t.Fatal("not refused")
	}
	gone("after a failure")

	cmd := exec.Command(os.Args[0], "-test.run=^TestWorkCopyInMemory$")
	cmd.Env = append(os.Environ(), "SG_KILL_WORK="+b.paths.WorkMount)
	out, err := cmd.CombinedOutput()
	if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
		t.Fatalf("%v\n%s", err, out)
	}
	if !inRAM(t, b.paths.WorkMount) || !fileExists(filepath.Join(b.paths.WorkMount, plainDB)) {
		t.Fatal("the killed run left nothing to remove")
	}
	u = b.upgrader(true, false)
	look(u)
	must(t, u.Run(context.Background()))
	gone("after a success that followed a killed run")
	if looked < 3 || !u.rehearsal.InMemory {
		t.Errorf("looked %d times; %+v", looked, u.rehearsal)
	}
}

// When something else takes the memory meanwhile, the upgrade stops before
// anything changed.
func TestMemoryRunsLow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting needs root")
	}
	b := oldBox(t)
	b.paths.WorkMount = filepath.Join(t.TempDir(), "work")
	t.Cleanup(func() { _ = unmountRAM(b.paths.WorkMount) })
	u := b.upgrader(true, false)
	asked := 0
	u.memFree = func() (int64, bool) {
		if asked++; asked == 1 {
			return 1 << 40, true
		}
		return 1 << 20, true
	}
	ctx, done := context.WithCancel(context.Background())
	defer done()
	u.defaults()
	must(t, u.openWork(1, 0))
	ctx, end := u.watchMemory(ctx)
	<-ctx.Done()
	if err := end(ctx.Err()); err == nil || !strings.Contains(err.Error(), "memory ran low") {
		t.Errorf("err = %v", err)
	}
	must(t, u.closeWork())
}

const lockWorks = true
