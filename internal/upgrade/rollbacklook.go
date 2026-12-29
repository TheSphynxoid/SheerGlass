package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// rollbackLookTimeout bounds RollbackDatabases: two copies of the database,
// one brought up to this release's schema, and the look itself.
const rollbackLookTimeout = 5 * time.Minute

// ErrRollbackUnread wraps why RollbackDatabases could not open one of the two
// databases: the caller can't tell what the rollback would change.
var ErrRollbackUnread = errors.New("can't be read")

// RollbackDatabases lets look read, before anything of rp is done, the
// database as it is now and the one rp would put back, each from a copy in
// the upgrade's working folder (root's own, in memory when there is room,
// overwritten and removed when it returns), the one put back brought up to
// this release's schema there: nothing look does reaches the live database
// or the backup. A plan that puts no database back calls nothing and returns
// nil. A copy that can't be made or opened is ErrRollbackUnread, naming
// which.
func (u *Upgrader) RollbackDatabases(ctx context.Context, rp *RollbackPlan, look func(ctx context.Context, now, back *store.Store) error) error {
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
	// SQLite's temporary files stay where they were: it asks only once where
	// they go, and the rollback after this opens databases too.
	setTemp := u.SetTempDir
	u.SetTempDir = nil
	err = u.openWork(4*size, 0)
	u.SetTempDir = setTemp
	if err != nil {
		return fmt.Errorf("a folder for the copies %w: %w", ErrRollbackUnread, err)
	}
	defer u.leaveWork(nil)
	nowPath := filepath.Join(u.work, "now.db")
	if err := u.snapshot(ctx, nowPath); err != nil {
		return fmt.Errorf("the database now %w: %w", ErrRollbackUnread, err)
	}
	backPath := filepath.Join(u.work, "back.db")
	if err := u.copyBackupDB(rp.Dir, m, backPath); err != nil {
		return fmt.Errorf("the database the rollback puts back %w: %w", ErrRollbackUnread, err)
	}
	now, err := store.OpenContext(ctx, nowPath, u.DBOptions(masters[0]))
	if err != nil {
		return fmt.Errorf("the database now %w: %w", ErrRollbackUnread, err)
	}
	defer now.Close()
	back, err := store.OpenContext(ctx, backPath, u.DBOptions(masters[0]))
	if err != nil {
		return fmt.Errorf("the database the rollback puts back %w: %w", ErrRollbackUnread, err)
	}
	defer back.Close()
	return look(ctx, now, back)
}

// copyBackupDB writes to dst, in the working folder, the database of the
// backup in dir as the rollback would put it back (openBackupDB), and removes
// what openBackupDB wrote beside the database.
func (u *Upgrader) copyBackupDB(dir string, m *manifest, dst string) error {
	p, err := u.openBackupDB(dir, m)
	if err != nil {
		return err
	}
	defer safefile.Remove(p)
	state, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return err
	}
	defer state.Close()
	in, err := state.Open(filepath.Base(p))
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
