package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// untilLow has fillUp use the space up, and returns once watchSpace has seen it.
func untilLow(t *testing.T) (fillUp func(free *atomic.Int64)) {
	t.Helper()
	low := make(chan struct{})
	spaceLow = func() { close(low) }
	t.Cleanup(func() { spaceLow = func() {} })
	return func(free *atomic.Int64) {
		free.Store(0)
		<-low
	}
}

// freeIs has the disk report what fn says.
func freeIs(t *testing.T, fn func() int64) {
	t.Helper()
	old := diskFree
	diskFree = func(string) (int64, bool) { return fn(), true }
	t.Cleanup(func() { diskFree = old })
}

func TestSpaceFor(t *testing.T) {
	const mb, gb = 1_000_000, 1 << 30
	for _, c := range []struct {
		step                SpaceStep
		size, need, reserve int64
	}{
		{SpaceToEncrypt, mb, 11 * mb / 2, 11 * mb / 2}, {SpaceToScrub, mb, 5 * mb / 2, 5 * mb / 2},
		{SpaceToEncrypt, gb, 11 * gb / 2, gb}, {SpaceToScrub, gb, 5 * gb / 2, gb},
	} {
		if need, reserve := SpaceFor(c.step, c.size); need != c.need || reserve != c.reserve {
			t.Errorf("step %d of %d bytes: %d and %d, want %d and %d", c.step, c.size, need, reserve, c.need, c.reserve)
		}
	}
}

// With a byte too few the migration doesn't begin and the file stays as it is;
// with enough it does. Once it is done, nothing asks for that space again.
func TestMigrationWantsItsSpace(t *testing.T) {
	path := fixtureCopy(t, "v0_18_0")
	size, err := databaseSize(path)
	if err != nil {
		t.Fatal(err)
	}
	need, reserve := SpaceFor(SpaceToEncrypt, size)
	free := need + reserve - 1
	freeIs(t, func() int64 { return free })
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(path, fixtureOptions)
	var full *NoSpaceError
	if !errors.As(err, &full) || full.Stopped || full.Free != free || full.Dir == "" || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("without the space: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Errorf("the database changed, %v", err)
	}
	free++
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	free = 0
	if s, err = Open(path, fixtureOptions); err != nil {
		t.Fatalf("once it is encrypted: %v", err)
	}
	s.Close()
	if s, err = Open(filepath.Join(t.TempDir(), "new.db"), fixtureOptions); err != nil {
		t.Fatalf("a new database: %v", err)
	}
	s.Close()
}

// Something else fills the disk while the migration runs: it stops with half of
// the reserve left, and the old database is whole.
func TestMigrationStopsWhenTheSpaceRunsLow(t *testing.T) {
	path := fixtureCopy(t, "v0_18_0")
	var free atomic.Int64
	free.Store(1 << 40)
	freeIs(t, free.Load)
	fillUp := untilLow(t)
	_, err := Open(path, fixtureOptions.withProgress(func(phase string, done, total int64) {
		if phase == "checking" && done == 0 {
			fillUp(&free)
		}
	}))
	var full *NoSpaceError
	if !errors.As(err, &full) || !full.Stopped {
		t.Fatalf("%v, want it stopped for the space", err)
	}
	if v, err := SchemaVersion(context.Background(), path); err != nil || v >= encryptMigration {
		t.Errorf("the database is at schema %d, %v", v, err)
	}
	free.Store(1 << 40)
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// A scrub without the space is put off: no try is counted, and one that had
// begun leaves the database as it was.
func TestScrubIsPutOffWithoutSpace(t *testing.T) {
	path, gone := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	before := newValues(t, s)
	var free atomic.Int64
	freeIs(t, free.Load)
	fillUp := untilLow(t)
	putOff := func(stopped bool) {
		t.Helper()
		var full *NoSpaceError
		if err := s.Scrub(ctx, false, nil); !errors.As(err, &full) || full.Stopped != stopped {
			t.Errorf("%v, want it put off (stopped %v)", err, stopped)
		}
		if st, err := s.ScrubState(ctx); err != nil || !st.Pending || st.Attempts != 0 || !st.DoneAt.IsZero() {
			t.Errorf("%+v, %v", st, err)
		}
	}
	for range maxScrubTries + 1 {
		putOff(false)
	}
	free.Store(1 << 40)
	scrubAt(t, func(step string) error {
		if step == "vacuum" {
			fillUp(&free)
		}
		return nil
	})
	putOff(true)
	scrubHook = nil
	sameValues(t, before, newValues(t, s))
	free.Store(1 << 40)
	if err := s.Scrub(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	if got := filesHold(t, path, gone...); len(got) > 0 {
		t.Errorf("still there: %v", got)
	}
}

// enlarge adds n audit entries of about 2 KB, as by a release before v0.19.0.
func enlarge(t *testing.T, path string, n int) {
	t.Helper()
	enlargeBy(t, path, n, 800)
}

// enlargeBy adds n audit entries that hold 2*half bytes each.
func enlargeBy(t *testing.T, path string, n, half int) {
	t.Helper()
	onFile(t, path, func(db *sql.DB) {
		mustExec(t, db, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, app_id, data, at, prev_hash, hash)
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
			SELECT 'default', 1000000+i, 'a', 'cli', 3, 'x', 'y', '', '{"k":"'||hex(randomblob(?))||'"}', i, 'p', 'h' FROM n`, n, half)
	})
}

// A disk that has just the space that the migration wants gets its scrub in the
// same start: the migration leaves a file twice as large and a WAL, and neither
// counts as data. SG_LARGE=1 tries 50 and 210 MB too.
func TestScrubFitsWhereTheMigrationDid(t *testing.T) {
	sizes := []int{0, 2000}
	if os.Getenv("SG_LARGE") != "" {
		sizes = append(sizes, 25_000, 100_000)
	}
	for _, n := range sizes {
		t.Run(fmt.Sprint(n, " entries"), func(t *testing.T) {
			path, gone := usedCopy(t, "v0_18_0")
			if n > 0 {
				enlarge(t, path, n)
			}
			size, err := databaseSize(path)
			if err != nil {
				t.Fatal(err)
			}
			used := func() (all int64) {
				es, err := os.ReadDir(filepath.Dir(path))
				if err != nil {
					t.Error(err)
				}
				for _, e := range es {
					if fi, err := e.Info(); err == nil {
						all += fi.Size()
					}
				}
				return all
			}
			need, reserve := SpaceFor(SpaceToEncrypt, size)
			disk := used() + need + reserve
			freeIs(t, func() int64 { return disk - used() })
			s, err := Open(path, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			content, err := s.contentSize(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			free := disk - used()
			if err := s.Scrub(context.Background(), false, nil); err != nil {
				t.Fatal(err)
			}
			after := used()
			t.Logf("%d bytes before; after the migration %d were free; content %d, and the new file %d", size, free, content, after)
			if off := float64(after) / float64(content); off > 1.15 || off < 0.8 {
				t.Errorf("the new file has %.2f times the size that was told", off)
			}
			if got := filesHold(t, path, gone...); len(got) > 0 {
				t.Errorf("still there: %v", got)
			}
		})
	}
}

// The reserve is for the others on the disk, so the figure alone must do for
// both: of a large database the reserve is only a small part. Small entries
// grow the most when they are encrypted, and those of 9 KB take the most space
// in the migration.
func TestSpaceToEncryptIsEnoughAlone(t *testing.T) {
	old := maxSpaceReserve
	maxSpaceReserve = 1 << 20
	t.Cleanup(func() { maxSpaceReserve = old })
	for name, c := range map[string]struct{ n, half int }{"the smallest entries": {60_000, 1}, "entries of 9 KB": {1500, 4500}} {
		t.Run(name, func(t *testing.T) {
			path, _ := usedCopy(t, "v0_18_0")
			enlargeBy(t, path, c.n, c.half)
			size, err := databaseSize(path)
			if err != nil {
				t.Fatal(err)
			}
			used := func() (all int64) {
				es, err := os.ReadDir(filepath.Dir(path))
				if err != nil {
					t.Error(err)
				}
				for _, e := range es {
					if fi, err := e.Info(); err == nil {
						all += fi.Size()
					}
				}
				return all
			}
			need, reserve := SpaceFor(SpaceToEncrypt, size)
			start := used()
			disk := start + need + reserve
			var most atomic.Int64
			freeIs(t, func() int64 {
				n := used()
				if n > most.Load() {
					most.Store(n)
				}
				return disk - n
			})
			s, err := Open(path, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			migration := most.Swap(0)
			t.Logf("%d bytes; the migration took %.1f times that, and left %.1f times that free", size,
				float64(migration-start)/float64(size), float64(disk-used())/float64(size))
			if err := s.Scrub(context.Background(), false, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The copies can hold the space that the scrub lacks: they go before it is
// looked at.
func TestScrubRemovesTheCopiesFirst(t *testing.T) {
	path, _ := usedCopy(t, "v0_18_0")
	s, err := Open(path, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var free atomic.Int64
	freeIs(t, free.Load)
	if err := s.Scrub(context.Background(), false, func() error { free.Store(1 << 40); return nil }); err != nil {
		t.Error(err)
	}
}
