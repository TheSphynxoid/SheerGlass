package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A disk with no room: every write past a limit fails while VACUUM runs. The
// database is as it was, and the next scrub does it.
func TestScrubOnAFullDisk(t *testing.T) {
	if p := os.Getenv("SG_FULL_CHILD"); p != "" {
		signal.Ignore(syscall.SIGXFSZ)
		scrubHook = func(step string) error {
			if step != "vacuum" {
				return nil
			}
			const limit = 64 << 10
			return syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit})
		}
		s, err := Open(p, fixtureOptions)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("the scrub ended:", s.Scrub(context.Background(), false, nil))
		return
	}
	path, gone := usedCopy(t, "v0_18_0")
	before := func() map[string]string {
		s, err := Open(path, fixtureOptions)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return newValues(t, s)
	}()
	c := exec.Command(os.Args[0], "-test.run=^TestScrubOnAFullDisk$")
	c.Env = append(os.Environ(), "SG_FULL_CHILD="+path)
	out, _ := c.CombinedOutput()
	if !strings.Contains(string(out), "the scrub ended: store: scrub: vacuum: ") {
		t.Fatalf("the child: %s", out)
	}
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sameValues(t, before, newValues(t, s))
	if st, err := s.ScrubState(context.Background()); err != nil || !st.Pending {
		t.Errorf("%+v, %v", st, err)
	}
	if err := s.Scrub(context.Background(), false, nil); err != nil {
		t.Fatal(err)
	}
	if got := filesHold(t, path, gone...); len(got) > 0 {
		t.Errorf("still there: %v", got)
	}
}

// openFiles is the files that process pid has open, those deleted by name
// included.
func openFiles(pid int) []string {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	es, _ := os.ReadDir(dir)
	var out []string
	for _, e := range es {
		if to, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil && strings.HasPrefix(to, "/") {
			out = append(out, to)
		}
	}
	return out
}

// The migration and VACUUM each write a temporary file with old pages in it: in
// the database's folder and nowhere else, whoever opens the database.
func TestTemporaryFilesStayInTheStateFolder(t *testing.T) {
	if p := os.Getenv("SG_TEMP_CHILD"); p != "" {
		s, err := Open(p, fixtureOptions)
		fmt.Println("migrated")
		if err == nil {
			err = s.Scrub(context.Background(), false, nil)
		}
		fmt.Println("ended:", err)
		return
	}
	path, _ := usedCopy(t, "v0_18_0")
	onFile(t, path, func(db *sql.DB) {
		// Large enough to spill out of memory.
		mustExec(t, db, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, app_id, data, at, prev_hash, hash)
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<15000)
			SELECT 'default', 1000000+i, 'a', 'cli', 3, 'x', 'y', '', '{"k":"'||hex(randomblob(300))||'"}', i, 'p', 'h' FROM n`)
	})
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestTemporaryFilesStayInTheStateFolder$")
	c.Env = append(os.Environ(), "SG_TEMP_CHILD="+path)
	// By what the child was at: the second file can have the first one's number,
	// and then its name too.
	var out lockedOutput
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[string]bool{"the migration": {}, "VACUUM": {}}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Microsecond):
				at := "the migration"
				if strings.Contains(out.String(), "migrated") {
					at = "VACUUM"
				}
				for _, f := range openFiles(c.Process.Pid) {
					seen[at][f] = true
				}
			}
		}
	}()
	err = c.Wait()
	close(stop)
	wg.Wait()
	if err != nil || !strings.Contains(out.String(), "ended: <nil>") {
		t.Fatalf("%v: %s", err, out.String())
	}
	for at, files := range seen {
		temp := 0
		for f := range files {
			switch {
			case f == dir || f == os.Args[0] || strings.HasPrefix(f, "/proc/") || strings.HasPrefix(f, "/dev/") || strings.HasPrefix(f, "/sys/") || strings.HasPrefix(f, "/usr/") || strings.HasPrefix(f, "/etc/"):
			case filepath.Dir(f) != dir:
				t.Errorf("%s: a file outside the state folder: %s", at, f)
			case !slices.Contains([]string{"state.db", "state.db-wal", "state.db-shm"}, filepath.Base(f)):
				temp++
			}
		}
		if temp == 0 {
			t.Errorf("%s: no temporary file was seen in the state folder", at)
		}
	}
}

// lockedOutput is a child's output that is read while it runs.
type lockedOutput struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *lockedOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *lockedOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}
