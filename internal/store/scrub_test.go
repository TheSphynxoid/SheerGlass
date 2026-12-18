package store

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// scrubAt sets scrubHook for a test.
func scrubAt(t *testing.T, fn func(step string) error) {
	t.Helper()
	scrubHook = fn
	t.Cleanup(func() { scrubHook = nil })
}

// testStoreAt is a new store and its path.
func testStoreAt(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

// filesHold is which of path's files hold any of texts.
func filesHold(t *testing.T, path string, texts ...string) []string {
	t.Helper()
	var out []string
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		b, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range texts {
			if bytes.Contains(b, []byte(x)) {
				out = append(out, filepath.Base(f)+" holds "+x)
			}
		}
	}
	return out
}

// usedCopy is a fixture that was used: values were replaced and rows deleted,
// as by releases before v0.20.0, which overwrote nothing. It returns texts that
// only the old database may have.
func usedCopy(t *testing.T, version string) (path string, gone []string) {
	t.Helper()
	path = fixtureCopy(t, version)
	onFile(t, path, func(db *sql.DB) {
		mustExec(t, db, `PRAGMA secure_delete=OFF`)
		big := strings.Repeat("marker-replaced-value ", 400)
		mustExec(t, db, `UPDATE specs SET raw=? || raw`, big)
		mustExec(t, db, `UPDATE specs SET raw=substr(raw, ?)`, len(big)+1)
		mustExec(t, db, `CREATE TABLE t(x)`)
		mustExec(t, db, `INSERT INTO t VALUES(?)`, strings.Repeat("marker-deleted-row ", 400))
		mustExec(t, db, `DROP TABLE t`)
		for _, q := range []string{`SELECT hash FROM audit`, `SELECT request_hash FROM approval_holds`, `SELECT argv_hash FROM approved_commands`, `SELECT user_code_hash FROM oauth_codes`} {
			rows, err := db.Query(q)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var h string
				if err := rows.Scan(&h); err != nil {
					t.Fatal(err)
				}
				if len(h) == 64 { // fillMarkers makes a short one
					gone = append(gone, h)
				}
			}
			rows.Close()
		}
	})
	if len(gone) == 0 {
		t.Fatal("fixture: no old hashes")
	}
	gone = append(gone, "marker-", `"config_hash":"`)
	if got := filesHold(t, path, "marker-replaced-value", "marker-deleted-row"); len(got) < 2 {
		t.Fatalf("fixture: what was replaced and deleted is not in the file any more: %v", got)
	}
	return path, gone
}

func TestScrubLeavesNoMarker(t *testing.T) {
	for _, version := range fixtureVersions {
		t.Run(version, func(t *testing.T) {
			path, gone := usedCopy(t, version)
			s, err := Open(path, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx := context.Background()
			if st, err := s.ScrubState(ctx); err != nil || !st.Pending || st.Attempts != 0 || !st.DoneAt.IsZero() {
				t.Errorf("after the migration: %+v, %v", st, err)
			}
			if len(filesHold(t, path, gone...)) == 0 {
				t.Error("fixture: there is nothing to scrub after the migration")
			}
			if err := s.Scrub(ctx, false, nil); err != nil {
				t.Fatal(err)
			}
			if got := filesHold(t, path, gone...); len(got) > 0 {
				t.Errorf("still there: %v", got)
			}
			st, err := s.ScrubState(ctx)
			if err != nil || st.Pending || st.Attempts != 0 || st.DoneAt.IsZero() {
				t.Errorf("after the scrub: %+v, %v", st, err)
			}
			scrubAt(t, func(step string) error { return errors.New("a second scrub") })
			if err := s.Scrub(ctx, false, nil); err != nil {
				t.Errorf("once it is done: %v", err)
			}
			if err := s.Scrub(ctx, true, nil); err == nil {
				t.Error("a forced scrub did nothing")
			}
		})
	}
}

func TestScrubKeepsTheWALSmall(t *testing.T) {
	path, _ := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	size := func() int64 {
		fi, err := os.Stat(path + "-wal")
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	if size() == 0 {
		t.Fatal("fixture: the migration left no WAL")
	}
	seen := false
	scrubAt(t, func(step string) error {
		if step == "vacuum" {
			if seen = true; size() != 0 {
				t.Errorf("the WAL has %d bytes when VACUUM starts", size())
			}
		}
		return nil
	})
	if err := s.Scrub(context.Background(), false, nil); err != nil || !seen {
		t.Fatalf("%v, reached VACUUM %v", err, seen)
	}
}

// Copies of the database that can't be removed keep the scrub from counting as
// done, and cost no second VACUUM.
func TestScrubWaitsForTheCopies(t *testing.T) {
	path, _ := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	left := errors.New("one is left")
	for range maxScrubTries + 1 {
		if err := s.Scrub(ctx, false, func() error { return left }); !errors.Is(err, ErrCopiesLeft) || !errors.Is(err, left) {
			t.Fatalf("%v, want the copy named", err)
		}
		if st, err := s.ScrubState(ctx); err != nil || !st.Pending || st.DoneAt.IsZero() || st.Attempts != 0 {
			t.Errorf("%+v, %v", st, err)
		}
		scrubAt(t, func(step string) error { return errors.New("the file was written again: " + step) })
	}
	if err := s.Scrub(ctx, false, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if st, err := s.ScrubState(ctx); err != nil || st.Pending || st.DoneAt.IsZero() {
		t.Errorf("%+v, %v", st, err)
	}
}

// A scrub that fails at any step, as on a full disk, leaves a database that
// works, and the next one does it. After three it waits, an hour first, and
// then a start tries again by itself: it is never given up.
func TestScrubResumes(t *testing.T) {
	ctx := context.Background()
	for _, at := range []string{"checkpoint", "vacuum", "last checkpoint", "mark"} {
		t.Run(at, func(t *testing.T) {
			path, gone := usedCopy(t, "v0_18_0")
			s, err := Open(path, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			fake := clock.NewFake(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC))
			scrubClock = fake
			t.Cleanup(func() { scrubClock = clock.Real })
			full := errors.New("the disk is full")
			scrubAt(t, func(step string) error {
				if step == at {
					return full
				}
				return nil
			})
			for i := 1; i <= maxScrubTries; i++ {
				if err := s.Scrub(ctx, false, nil); !errors.Is(err, full) {
					t.Fatalf("try %d: %v", i, err)
				}
				if st, err := s.ScrubState(ctx); err != nil || !st.Pending || st.Attempts != i {
					t.Errorf("after try %d: %+v, %v", i, st, err)
				}
			}
			scrubHook = nil
			var off *ScrubPutOffError
			if err := s.Scrub(ctx, false, nil); !errors.As(err, &off) || !errors.Is(err, ErrScrubPutOff) || !off.Next.Equal(fake.Now().Add(time.Hour)) {
				t.Errorf("the fourth try at once: %v", err)
			}
			fake.Advance(time.Hour)
			if err := s.Scrub(ctx, false, nil); err != nil {
				t.Fatalf("the try an hour later: %v", err)
			}
			if got := filesHold(t, path, gone...); len(got) > 0 {
				t.Errorf("still there: %v", got)
			}
		})
	}
}

// A server told to stop during the scrub has not failed at it.
func TestScrubStoppedIsNoTry(t *testing.T) {
	path, _ := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	scrubAt(t, func(step string) error {
		if step == "vacuum" {
			cancel()
		}
		return nil
	})
	if err := s.Scrub(ctx, false, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("the scrub: %v", err)
	}
	if st, err := s.ScrubState(context.Background()); err != nil || !st.Pending || st.Attempts != 0 {
		t.Errorf("%+v, %v", st, err)
	}
}

// Killed before, during and after VACUUM: the next start finishes it.
func TestScrubKilled(t *testing.T) {
	if p := os.Getenv("SG_SCRUB_CHILD"); p != "" {
		scrubHook = func(step string) error {
			if step == os.Getenv("SG_SCRUB_STEP") {
				fmt.Println("at the step")
				if step != "vacuum" {
					select {}
				}
			}
			return nil
		}
		s, err := Open(p, fixtureOptions)
		if err == nil {
			err = s.Scrub(context.Background(), false, nil)
		}
		fmt.Println("the scrub ended:", err)
		return
	}
	for _, step := range []string{"checkpoint", "vacuum", "last checkpoint", "mark"} {
		t.Run(step, func(t *testing.T) {
			path, gone := usedCopy(t, "v0_18_0")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestScrubKilled$")
			c.Env = append(os.Environ(), "SG_SCRUB_CHILD="+path, "SG_SCRUB_STEP="+step)
			out, err := c.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || strings.TrimSpace(line) != "at the step" {
				t.Errorf("the child said %q, %v", line, err)
			}
			_ = c.Process.Kill()
			io.Copy(io.Discard, out)
			c.Wait()
			s, err := Open(path, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if st, err := s.ScrubState(ctx); err != nil || st.Pending && st.Attempts != 1 {
				t.Errorf("after the kill: %+v, %v", st, err)
			}
			if err := s.Scrub(ctx, false, nil); err != nil {
				t.Fatal(err)
			}
			if got := filesHold(t, path, gone...); len(got) > 0 {
				t.Errorf("still there: %v", got)
			}
		})
	}
}

// Without an empty WAL the old pages may still be in it: that isn't done.
func TestScrubNotDoneWhileAReaderHolds(t *testing.T) {
	path, _ := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	var tx *sql.Tx
	onFile(t, path, func(other *sql.DB) {
		scrubAt(t, func(step string) error {
			if step != "last checkpoint" {
				return nil
			}
			// Short, so that the test needn't wait for the timeout.
			s.db.SetMaxOpenConns(1)
			if _, err := s.db.Exec(`PRAGMA busy_timeout=1`); err != nil {
				return err
			}
			var n int
			if tx, err = other.Begin(); err != nil {
				return err
			}
			return tx.QueryRow(`SELECT COUNT(*) FROM orgs`).Scan(&n)
		})
		if err := s.Scrub(ctx, false, nil); err == nil || !strings.Contains(err.Error(), "something else is using") {
			t.Errorf("the scrub: %v", err)
		}
		if st, err := s.ScrubState(ctx); err != nil || !st.Pending {
			t.Errorf("%+v, %v", st, err)
		}
		tx.Rollback()
	})
}

// secure_delete is each connection's own, so every one of the pool needs it.
func TestDeletedRowsLeaveNothing(t *testing.T) {
	s, path := testStoreAt(t)
	ctx := context.Background()
	var conns []*sql.Conn
	for range 8 {
		c, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var on int
		if err := c.QueryRowContext(ctx, `PRAGMA secure_delete`).Scan(&on); err != nil || on != 1 {
			t.Errorf("secure_delete = %d, %v", on, err)
		}
		conns = append(conns, c)
	}
	for i, c := range conns {
		for _, q := range []string{`CREATE TABLE t(x)`, `INSERT INTO t VALUES(replace(hex(zeroblob(4000)),'00','gone-row '))`, `DELETE FROM t`, `DROP TABLE t`} {
			if _, err := c.ExecContext(ctx, q); err != nil {
				t.Fatalf("connection %d: %s: %v", i, q, err)
			}
		}
	}
	for _, c := range conns {
		c.Close()
	}
	if err := s.emptyWAL(ctx); err != nil {
		t.Fatal(err)
	}
	if got := filesHold(t, path, "gone-row"); len(got) > 0 {
		t.Error(got)
	}
}

func TestTempDirTooLate(t *testing.T) {
	if os.Getenv("SG_TEMPDIR_CHILD") != "" {
		dir, state := t.TempDir(), t.TempDir()
		if err := SetTempDir("somewhere"); err == nil {
			t.Error("a folder that isn't there was taken")
		}
		if err := SetTempDir(dir); err != nil {
			t.Error(err)
		}
		s, err := Open(filepath.Join(state, "state.db"), fixtureOptions)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if got := os.Getenv(tempDirEnv); got != dir {
			t.Errorf("SQLite is told %q, want %q", got, dir)
		}
		return
	}
	testStoreAt(t)
	if err := SetTempDir(t.TempDir()); err == nil {
		t.Error("set after a database was opened, where SQLite doesn't look any more")
	}
	c := exec.Command(os.Args[0], "-test.run=^TestTempDirTooLate$", "-test.v")
	c.Env = append(os.Environ(), "SG_TEMPDIR_CHILD=1")
	if out, err := c.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: TestTempDirTooLate")) {
		t.Errorf("in a new process: %v\n%s", err, out)
	}
}

// An image reference with a user name and password before v0.18.0's rule is
// stored in deployments.images, in the clear: the scrub takes the password
// out of it, and out of the file.
func TestScrubTakesPasswordsOutOfImages(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	const password = "hunter2-in-an-old-image"
	images := `{"site":"me:` + password + `@registry.example.net/blog:1","db":"postgres:16@sha256:` + strings.Repeat("a", 64) + `","web":"me@registry.example.net/web"}`
	if _, err := s.db.ExecContext(ctx, `INSERT INTO deployments(org_id,id,app,spec_version,images,state,actor,started_at,finished_at)
		VALUES('o1','d-1','blog',1,?,'done','x',1,1)`, images); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Scrub(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := s.db.QueryRowContext(ctx, `SELECT images FROM deployments WHERE id='d-1'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	want := `{"db":"postgres:16@sha256:` + strings.Repeat("a", 64) + `","site":"registry.example.net/blog:1","web":"registry.example.net/web"}`
	if got != want {
		t.Errorf("images = %s\nwant %s", got, want)
	}
	if hold := filesHold(t, s.path, password); len(hold) > 0 {
		t.Errorf("the password is still in %v", hold)
	}
}

// The wait between tries doubles from an hour and stays at a day: however often
// a scrub fails, a later start tries again.
func TestScrubWaitIsBounded(t *testing.T) {
	for attempts, want := range map[int]time.Duration{0: 0, 2: 0, 3: time.Hour, 4: 2 * time.Hour, 7: 16 * time.Hour, 8: 24 * time.Hour, 1000: 24 * time.Hour} {
		if got := scrubWait(attempts); got != want {
			t.Errorf("after %d tries: wait %s, want %s", attempts, got, want)
		}
	}
}

// A try saved with a time in the future (the clock was ahead then, or is
// behind now) leaves nothing to wait for: the next start tries.
func TestScrubTriedInTheFutureIsDue(t *testing.T) {
	ctx := context.Background()
	path, _ := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fake := clock.NewFake(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC))
	scrubClock = fake
	t.Cleanup(func() { scrubClock = clock.Real })
	if _, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub='pending', scrubbed_at=0, scrub_attempts=5, scrub_tried_at=?`,
		fake.Now().Add(365*24*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if st, err := s.ScrubState(ctx); err != nil || !st.NextTry.IsZero() {
		t.Errorf("next try %v (%v), want now", st.NextTry, err)
	}
	if err := s.Scrub(ctx, false, nil); err != nil {
		t.Fatalf("the try: %v", err)
	}
}
