package store

import (
	"context"
	"errors"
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
		{SpaceToEncrypt, mb, 4 * mb, 4 * mb}, {SpaceToScrub, mb, 3 * mb, 3 * mb},
		{SpaceToEncrypt, gb, 4 * gb, gb}, {SpaceToScrub, gb, 3 * gb, gb},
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
