package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Scrubbing. Once migration 0024 has encrypted the old values, their plain text
// is still in the file: in pages that are free now, and in the WAL. VACUUM
// writes the file anew without them, once. The disk may keep the blocks that the
// file has given back: see
// "The first start of v0.19.0 takes longer" in docs/install.md.

// maxScrubTries is how often a start tries: it costs the same pause each time.
const maxScrubTries = 3

// ErrScrubGivenUp is Scrub's refusal after maxScrubTries tries that failed, or
// were cut off.
var ErrScrubGivenUp = fmt.Errorf("store: removing the old plain text from the database failed %d times, and isn't tried again by itself", maxScrubTries)

// ScrubState says whether the old plain text is still to be removed.
type ScrubState struct {
	Pending  bool
	Attempts int // tries since the file was last written anew or forced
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
	var at int64
	err := s.q.QueryRowContext(ctx, `SELECT scrub='pending', scrub_attempts, scrubbed_at FROM at_rest WHERE id=1`).Scan(&st.Pending, &st.Attempts, &at)
	if err != nil {
		return ScrubState{}, fmt.Errorf("store: read whether the old plain text is removed: %w", err)
	}
	st.DoneAt = fromTS(at)
	return st, nil
}

// scrubHook, when set (tests), runs before each step of a scrub, and fails it
// with its error.
var scrubHook func(step string) error

// Scrub removes the old plain text: it empties the WAL, writes the database
// anew, and empties the WAL again. Then copies, unless it is nil, removes the
// copies of the database that something left beside it. It is done only when
// all of it is, and then nothing is left to do; where only the copies are left,
// the next call has only those to do. force does it all, and forgets earlier
// tries.
// Nobody can write meanwhile, so nothing else may be using the database. One
// that is stopped at any point leaves the database as it was, and the next
// call starts over.
// Without the free space for it (CheckSpace) it doesn't begin, and it stops if
// the space runs low: a *NoSpaceError, which counts as no try.
func (s *Store) Scrub(ctx context.Context, force bool, copies func() error) error {
	if s.tx {
		return errors.New("store: Scrub in a transaction")
	}
	st, err := s.ScrubState(ctx)
	if err != nil {
		return err
	}
	switch {
	case force:
		st = ScrubState{}
	case !st.Pending:
		return nil
	case !st.DoneAt.IsZero():
		return s.scrubCopies(ctx, copies)
	case st.Attempts >= maxScrubTries:
		return ErrScrubGivenUp
	}
	if err := CheckSpace(s.path, SpaceToScrub); err != nil {
		return fmt.Errorf("store: scrub: %w", err)
	}
	// Counted first: a try that kills the server counts too.
	if _, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub='pending', scrub_attempts=?, scrubbed_at=0 WHERE id=1`, st.Attempts+1); err != nil {
		return fmt.Errorf("store: scrub: %w", err)
	}
	wctx, done := watchSpace(ctx, s.path, SpaceToScrub)
	err = done(s.scrub(wctx))
	if err == nil {
		return s.scrubCopies(ctx, copies)
	}
	after := context.WithoutCancel(ctx)
	var full *NoSpaceError
	if ctx.Err() != nil || errors.As(err, &full) {
		// Told to stop, or put off: that is no failure.
		if _, uerr := s.db.ExecContext(after, `UPDATE at_rest SET scrub_attempts=? WHERE id=1`, st.Attempts); uerr != nil {
			err = errors.Join(err, uerr)
		}
	}
	// The WAL can have grown to the size of the database. Whether this works
	// says nothing new.
	_ = s.emptyWAL(after)
	return fmt.Errorf("store: scrub: %w", err)
}

func (s *Store) scrub(ctx context.Context) error {
	for _, step := range []struct {
		name string
		do   func() error
	}{
		// Else the migration's WAL stays beside VACUUM's at its full size.
		{"checkpoint", func() error { return s.emptyWAL(ctx) }},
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

// scrubCopies is the last part of a scrub.
func (s *Store) scrubCopies(ctx context.Context, copies func() error) error {
	if copies != nil {
		if err := copies(); err != nil {
			return fmt.Errorf("%w: %w", ErrCopiesLeft, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE at_rest SET scrub='done' WHERE id=1`); err != nil {
		return fmt.Errorf("store: scrub: %w", err)
	}
	return nil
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
