package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// rollbackLookTimeout bounds RollbackDatabases: two copies of the database,
// one brought up to this release's schema, and the look itself.
const rollbackLookTimeout = 5 * time.Minute

// ErrRollbackUnread wraps why RollbackDatabases could not open one of the two
// databases: the caller can't tell what the rollback would change.
var ErrRollbackUnread = errors.New("can't be read")

// ErrRollbackStopped is a stop by hand (SIGINT, SIGTERM) while
// RollbackDatabases looked: the person called the rollback off, which no
// flag overrides. It never wraps ErrRollbackUnread.
var ErrRollbackStopped = errors.New("stopped by hand; nothing was changed")

// notifyStop has c hear SIGINT and SIGTERM until the returned func is
// called (signal.Notify, signal.Stop): after it, they end the process as
// before the look.
func notifyStop(c chan<- os.Signal) func() {
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	return func() { signal.Stop(c) }
}

// RollbackDatabases lets look read, before anything of rp is done, the
// database as it is now and the one rp would put back, each from a copy in
// the upgrade's working folder (root's own, in memory when there is room,
// overwritten and removed when it returns, also on SIGINT or SIGTERM), the
// one put back brought up to this release's schema there. Nothing is written
// in the state folder, and nothing look does reaches the live database or
// the backup. SQLite's temporary files go to the working folder too. A plan
// that puts no database back calls nothing and returns nil. A copy that
// can't be made or opened, no room for both or a look past
// rollbackLookTimeout is ErrRollbackUnread, naming which. A SIGINT or
// SIGTERM meanwhile ends the look and is ErrRollbackStopped, whatever the
// look returned.
//
// SQLite's temporary files go to the state folder, for the look and the
// rollback's own opens after it: the process reads the folder once
// (modernc's libc copies the environment at its first use), and the
// working folder is gone by then. They are deleted as they are opened, on
// the disk that holds the database anyway.
func (u *Upgrader) RollbackDatabases(ctx context.Context, rp *RollbackPlan, look func(ctx context.Context, now, back *store.Store) (err error)) (err error) {
	u.defaults()
	if !rp.Server || rp.Time.IsZero() {
		return nil
	}
	m, err := readManifest(rp.Dir)
	if err != nil {
		return fmt.Errorf("the backup's manifest %w: %w", ErrRollbackUnread, err)
	}
	if !m.DB {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, rollbackLookTimeout)
	defer cancel()
	// A stop by hand ends the look, the working folder is erased, and the
	// rollback ends: a signal is told from every other end of the look.
	ctx, stopLook := context.WithCancelCause(ctx)
	defer stopLook(nil)
	stops := make(chan os.Signal, 1)
	notify := u.notifyStop
	if notify == nil {
		notify = notifyStop
	}
	unnotify := notify(stops)
	var stopped atomic.Bool
	looked := make(chan struct{})
	heard := make(chan struct{})
	go func() {
		defer close(heard)
		select {
		case <-stops:
			stopped.Store(true)
			stopLook(ErrRollbackStopped)
		case <-looked:
		}
	}()
	defer func() {
		close(looked)
		<-heard
		// No signal is sent on stops once unnotify returns: the drain
		// after it misses none that came as the look ended.
		unnotify()
		select {
		case <-stops: // one that came as the look ended
			stopped.Store(true)
		default:
		}
		if stopped.Load() {
			err = fmt.Errorf("the look: %w", ErrRollbackStopped)
		}
	}()
	masters, err := BoxMasters(u.Paths.MasterKey)
	if err != nil {
		return fmt.Errorf("the master key %w: %w", ErrRollbackUnread, err)
	}
	if err := regularFile(u.Paths.StateDB); err != nil {
		return fmt.Errorf("the database now %w: %w", ErrRollbackUnread, err)
	}
	size, err := store.DatabaseSize(u.Paths.StateDB)
	if err != nil {
		return fmt.Errorf("the database now %w: %w", ErrRollbackUnread, err)
	}
	backSize, err := backupDBSize(rp.Dir, m)
	if err != nil {
		return fmt.Errorf("the database the rollback puts back %w: %w", ErrRollbackUnread, err)
	}
	if u.SetTempDir != nil {
		if err := u.SetTempDir(filepath.Dir(u.Paths.StateDB)); err != nil {
			return fmt.Errorf("SQLite's folder for temporary files %w: %w", ErrRollbackUnread, err)
		}
	}
	u.keepTempDir = true
	defer func() { u.keepTempDir = false }()
	// Each copy, and as much again for its WAL, its migration and SQLite's
	// temporary files.
	if err := u.openWork(2*(size+backSize), 0); err != nil {
		return fmt.Errorf("a folder for the copies %w: %w", ErrRollbackUnread, err)
	}
	defer u.leaveWork(nil)
	ctx, done := u.watchMemory(ctx)
	return done(u.lookAtCopies(ctx, rp, m, masters[0], look))
}

func (u *Upgrader) lookAtCopies(ctx context.Context, rp *RollbackPlan, m *manifest, master []byte, look func(ctx context.Context, now, back *store.Store) error) error {
	nowPath := filepath.Join(u.work, "now.db")
	if err := u.snapshot(ctx, nowPath); err != nil {
		return fmt.Errorf("the database now %w: %w", ErrRollbackUnread, err)
	}
	backPath := filepath.Join(u.work, "back.db")
	if _, err := u.openBackupDBTo(rp.Dir, m, func(write func(io.Writer) error) (string, error) {
		return backPath, writeNew(backPath, func(w io.Writer) error { return write(ctxWriter{ctx, w}) })
	}); err != nil {
		return fmt.Errorf("the database the rollback puts back %w: %w", ErrRollbackUnread, err)
	}
	now, err := store.OpenContext(ctx, nowPath, u.DBOptions(master))
	if err != nil {
		return fmt.Errorf("the database now %w: %w", ErrRollbackUnread, err)
	}
	defer now.Close()
	back, err := store.OpenContext(ctx, backPath, u.DBOptions(master))
	if err != nil {
		return fmt.Errorf("the database the rollback puts back %w: %w", ErrRollbackUnread, err)
	}
	defer back.Close()
	if err := look(ctx, now, back); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("the look %w: %w", ErrRollbackUnread, context.Cause(ctx))
		}
		return err
	}
	return nil
}

// backupDBSize is the size of the backup's database file in dir: as large as
// the database it holds, give or take its encryption.
func backupDBSize(dir string, m *manifest) (int64, error) {
	name := encryptedDB
	if m.Format != formatV2 {
		name = plainDB
	}
	fi, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// writeNew makes path, in root's own working folder, with write; it is
// removed when that fails.
func writeNew(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// ctxWriter stops a write once ctx is done.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}
