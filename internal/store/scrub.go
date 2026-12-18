package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// Scrubbing. Once migration 0024 has encrypted the old values, their plain text
// is still in the file: in pages that are free now, and in the WAL. VACUUM
// writes the file anew without them, once. The disk may keep the blocks that the
// file has given back: see
// "The first start of v0.20.0 takes longer" in docs/install.md.

// maxScrubTries is how often starts try one after another: each costs the same
// pause. After that a start tries again only once scrubWait has passed since
// the last try: never given up.
const maxScrubTries = 3

// scrubWait is how long a scrub that failed attempts times waits after its
// last try: an hour after the third, doubling with each try after, a day at
// most.
func scrubWait(attempts int) time.Duration {
	if attempts < maxScrubTries {
		return 0
	}
	w := time.Hour
	for range attempts - maxScrubTries {
		if w *= 2; w >= 24*time.Hour {
			return 24 * time.Hour
		}
	}
	return w
}

// scrubClock tells Scrub the time; tests set a fake.
var scrubClock clock.Clock = clock.Real

// ErrScrubPutOff is Scrub's answer, wrapped in a *ScrubPutOffError, while it
// waits after tries that failed or were cut off: a start after Next tries
// again.
var ErrScrubPutOff = errors.New("store: removing the old plain text from the database failed, and is tried again later")

// ScrubPutOffError says until when the scrub waits, and after how many tries.
type ScrubPutOffError struct {
	Tries int
	Next  time.Time
}

func (e *ScrubPutOffError) Error() string {
	return fmt.Sprintf("removing the old plain text from the database failed %d times; the first start after %s tries again",
		e.Tries, e.Next.Local().Format("2 Jan 15:04"))
}

func (e *ScrubPutOffError) Unwrap() error { return ErrScrubPutOff }

// ScrubState says whether the old plain text is still to be removed.
type ScrubState struct {
	Pending  bool
	Attempts int // tries since the file was last written anew or forced
	// TriedAt is when the last try began; NextTry is when a start tries
	// again (zero: at the next one).
	TriedAt, NextTry time.Time
	// DoneAt is when the file was written anew. It is set while Pending when
	// only copies of the database beside it are left.
	DoneAt time.Time
}

// ErrCopiesLeft is Scrub's error when the database itself is clean and the
// copies beside it could not all be removed.
var ErrCopiesLeft = errors.New("store: old copies of the database are left beside it")

// ScrubState reads it.
func (s *Store) ScrubState(ctx context.Context) (ScrubState, error) {
	var st ScrubState
	var at, tried int64
	err := s.q.QueryRowContext(ctx, `SELECT scrub='pending', scrub_attempts, scrubbed_at, scrub_tried_at FROM at_rest WHERE id=1`).Scan(&st.Pending, &st.Attempts, &at, &tried)
	if err != nil {
		return ScrubState{}, fmt.Errorf("store: read whether the old plain text is removed: %w", err)
	}
	st.DoneAt, st.TriedAt = fromTS(at), fromTS(tried)
	// A try dated in the future (the clock was ahead then, or is behind now)
	// leaves nothing to wait for: the next try is due now. Counted from it,
	// every start would put it off again until the clock got there.
	if w := scrubWait(st.Attempts); w > 0 && st.Pending && st.DoneAt.IsZero() && !st.TriedAt.IsZero() && !st.TriedAt.After(scrubClock.Now()) {
		st.NextTry = st.TriedAt.Add(w)
	}
	return st, nil
}

// scrubHook, when set (tests), runs before each step of a scrub, and fails it
// with its error.
var scrubHook func(step string) error

// Scrub removes the old plain text. copies, unless it is nil, comes first: it
// removes the copies of the database that something left beside it, which may
// hold the very space that the rest needs. Then Scrub empties the WAL, writes
// the database anew, and empties the WAL again. It is done only when all of it
// is, and then nothing is left to do; where only copies are left, the next call
// has only those to do. force does it all, and forgets earlier tries.
// Nobody can write meanwhile, so nothing else may be using the database. One
// that is stopped at any point leaves the database as it was, and the next
// call starts over.
// Without the free space for it (SpaceToScrub) it doesn't begin, and it stops
// if the space runs low: a *NoSpaceError, which counts as no try.
func (s *Store) Scrub(ctx context.Context, force bool, copies func() error) error {
	if s.tx {
		return errors.New("store: Scrub in a transaction")
	}
	st, err := s.ScrubState(ctx)
	if err != nil {
		return err
	}
	if !st.Pending && !force {
		return nil
	}
	var left error
	if copies != nil {
		left = copies()
	}
	switch {
	case force:
		st = ScrubState{}
	case !st.DoneAt.IsZero():
		return s.scrubDone(ctx, left)
	case !st.NextTry.IsZero() && scrubClock.Now().Before(st.NextTry):
		return errors.Join(&ScrubPutOffError{Tries: st.Attempts, Next: st.NextTry}, left)
	}
	// Counted first: a try that kills the server counts too.
	if _, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub='pending', scrub_attempts=?, scrubbed_at=0, scrub_tried_at=? WHERE id=1`,
		st.Attempts+1, scrubClock.Now().UnixNano()); err != nil {
		return errors.Join(fmt.Errorf("store: scrub: %w", err), left)
	}
	if err = s.scrub(ctx); err == nil {
		return s.scrubDone(ctx, left)
	}
	after := context.WithoutCancel(ctx)
	var full *NoSpaceError
	if ctx.Err() != nil || errors.As(err, &full) {
		// Told to stop, or put off for want of space: that is no failure, and
		// the next start tries again.
		if _, uerr := s.db.ExecContext(after, `UPDATE at_rest SET scrub_attempts=?, scrub_tried_at=0 WHERE id=1`, st.Attempts); uerr != nil {
			err = errors.Join(err, uerr)
		}
	}
	// The WAL can have grown to the size of the database. Whether this works
	// says nothing new.
	_ = s.emptyWAL(after)
	return errors.Join(fmt.Errorf("store: scrub: %w", err), left)
}

func (s *Store) scrub(ctx context.Context) (err error) {
	done := func(err error) error { return err }
	defer func() { err = done(err) }()
	for _, step := range []struct {
		name string
		do   func() error
	}{
		// Else the migration's WAL, as large as the database, stays beside
		// VACUUM's, and takes the space that is looked at next.
		{"checkpoint", func() error { return s.emptyWAL(ctx) }},
		{"space", func() error {
			size, err := s.contentSize(ctx)
			if err != nil {
				return err
			}
			if err := checkSpace(s.path, SpaceToScrub, size); err != nil {
				return err
			}
			ctx, done = watchSpace(ctx, s.path, SpaceToScrub, size)
			return nil
		}},
		{"image passwords", func() error { return s.takeImagePasswords(ctx) }},
		{"vacuum", func() error { _, err := s.db.ExecContext(ctx, `VACUUM`); return err }},
		{"last checkpoint", func() error { return s.emptyWAL(ctx) }},
		{"mark", func() error {
			_, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub_attempts=0, scrubbed_at=? WHERE id=1`, time.Now().UnixNano())
			return err
		}},
	} {
		if scrubHook != nil {
			if err := scrubHook(step.name); err != nil {
				return err
			}
		}
		if err := step.do(); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	return nil
}

// scrubDone is the last part of a scrub; left is what the copies' removal
// returned.
func (s *Store) scrubDone(ctx context.Context, left error) error {
	if left != nil {
		return fmt.Errorf("%w: %w", ErrCopiesLeft, left)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub='done' WHERE id=1`); err != nil {
		return fmt.Errorf("store: scrub: %w", err)
	}
	return nil
}

// contentSize is about the size of the file that VACUUM writes. After the
// migration the present one says little: whole pages are free, and half of most
// others is. So it is told from the rows of each table and index: as many of
// their average size as fit go on a page. Pages of large values are full.
func (s *Store) contentSize(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT SUM(size) FROM (
		SELECT MAX(pgsize) * CASE WHEN pagetype='leaf' AND SUM(ncell)>0
			THEN MIN(COUNT(*), 1 + SUM(ncell) / MAX(1, MAX(pgsize) * SUM(ncell) / SUM(pgsize-unused)))
			ELSE COUNT(*) END AS size
		FROM dbstat GROUP BY name, pagetype)`).Scan(&n); err != nil {
		return 0, fmt.Errorf("measure the database: %w", err)
	}
	return n, nil
}

// emptyWAL moves all of the WAL into the database and truncates it. A reader
// that still needs it, after the busy timeout, is an error.
func (s *Store) emptyWAL(ctx context.Context) error {
	var busy, pages, moved int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &pages, &moved); err != nil {
		return err
	}
	if busy != 0 {
		return errors.New("something else is using the database, so its WAL can't be emptied")
	}
	return nil
}
