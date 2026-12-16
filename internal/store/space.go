package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// The disk that holds the database often holds the apps' data too, and a
// PostgreSQL that can't write its log stops. So nothing here that needs a lot
// of space begins without it, and it stops while some is left.

// SpaceStep is work that needs free space beside the database for as long as
// it runs.
type SpaceStep int

const (
	// SpaceToEncrypt is migration 0024 and the scrub that follows it.
	SpaceToEncrypt SpaceStep = iota
	// SpaceToScrub is the scrub alone.
	SpaceToScrub
)

// spaceTimes is how many times the database's size a step needs, its WAL and
// temporary files included: measured 3.2 and a little over 2 at most.
var spaceTimes = map[SpaceStep]int64{SpaceToEncrypt: 4, SpaceToScrub: 3}

// maxSpaceReserve is the most that must stay free for everything else.
const maxSpaceReserve = 1 << 30

// SpaceFor is what step needs for a database of size bytes, and what must be
// free beyond that for the others on the disk: as much again, 1 GiB at most. So
// the step takes no more than half of what is free, unless 1 GiB stays.
func SpaceFor(step SpaceStep, size int64) (need, reserve int64) {
	need = spaceTimes[step] * size
	return need, min(need, maxSpaceReserve)
}

// NoSpaceError is the refusal of a step for lack of free space.
type NoSpaceError struct {
	Dir                 string
	Need, Reserve, Free int64
	// Stopped: the step had begun, and something else took the space.
	Stopped bool
}

func (e *NoSpaceError) Error() string {
	what := "not enough free space"
	if e.Stopped {
		what = "stopped, because the free space ran low"
	}
	return fmt.Sprintf("%s in %s: it takes up to %s there for a while, and %s more must stay free for the apps on that disk; %s is free",
		what, e.Dir, megabytes(e.Need), megabytes(e.Reserve), megabytes(e.Free))
}

func megabytes(n int64) string { return fmt.Sprintf("%d MB", (n+999_999)/1_000_000) }

// diskFree is the space that the server's user may still write on dir's disk;
// ok is false where that can't be told (a ramfs, say). Tests replace it.
var diskFree = statFree

// CheckSpace reports whether the disk of the database at path has the space
// that step needs (SpaceFor), with a *NoSpaceError when it doesn't. Where the
// free space can't be told it is nil. Every place that asks uses it, so that
// what one lets begin another doesn't refuse.
func CheckSpace(path string, step SpaceStep) error {
	path, err := resolvePath(path)
	if err != nil {
		return err
	}
	size, err := databaseSize(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	need, reserve := SpaceFor(step, size)
	if free, ok := diskFree(dir); ok && free < need+reserve {
		return &NoSpaceError{Dir: dir, Need: need, Reserve: reserve, Free: free}
	}
	return nil
}

// databaseSize is the size of the database at path with its WAL.
func databaseSize(path string) (int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	size := fi.Size()
	if fi, err := os.Stat(path + "-wal"); err == nil {
		size += fi.Size()
	}
	return size, nil
}

// spaceEvery is how often the free space is looked at while a step runs.
const spaceEvery = 200 * time.Millisecond

// spaceLow is called once watchSpace has ended its context; for tests.
var spaceLow = func() {}

// watchSpace is ctx for step on the database at path. It ends when something
// else uses the space up, with half of the reserve still free: SQLite then
// stops and undoes the step. done ends the watch, and returns err or, when the
// space was the reason for it, a *NoSpaceError.
func watchSpace(ctx context.Context, path string, step SpaceStep) (_ context.Context, done func(err error) error) {
	size, err := databaseSize(path)
	dir := filepath.Dir(path)
	if _, ok := diskFree(dir); err != nil || !ok {
		return ctx, func(err error) error { return err }
	}
	need, reserve := SpaceFor(step, size)
	ctx, cancel := context.WithCancel(ctx)
	var low atomic.Pointer[NoSpaceError]
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		t := time.NewTicker(spaceEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if free, ok := diskFree(dir); ok && free < reserve/2 {
					low.Store(&NoSpaceError{Dir: dir, Need: need, Reserve: reserve, Free: free, Stopped: true})
					cancel()
					spaceLow()
					return
				}
			}
		}
	}()
	return ctx, func(err error) error {
		cancel()
		<-ended
		if e := low.Load(); e != nil && err != nil {
			return e
		}
		return err
	}
}
