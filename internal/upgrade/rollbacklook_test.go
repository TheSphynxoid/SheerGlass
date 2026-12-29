package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// RollbackDatabases hands look the database now and the one a rollback puts
// back, each a copy that leaves nothing behind and changes nothing of the
// live database or the backup; a backup that can't be opened is
// ErrRollbackUnread, and look is not called; a plan without the database
// calls nothing.
func TestRollbackDatabasesLookAtCopies(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	b.sd.calls = nil
	before := b.state()
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", true, false)
	must(t, err)
	var orgs [2]int
	err = u.RollbackDatabases(context.Background(), rp, func(ctx context.Context, now, back *store.Store) error {
		for i, st := range []*store.Store{now, back} {
			o, err := st.Orgs(ctx)
			if err != nil {
				return err
			}
			orgs[i] = len(o)
		}
		return nil
	})
	must(t, err)
	if orgs[0] == 0 || orgs[1] == 0 {
		t.Errorf("organisations now and back: %v", orgs)
	}
	if b.state() != before || len(b.sd.calls) != 0 {
		t.Errorf("the look changed something: %v", b.sd.calls)
	}
	b.noLeftovers(t)

	agent := *rp
	agent.Server = false
	must(t, u.RollbackDatabases(context.Background(), &agent, func(context.Context, *store.Store, *store.Store) error {
		t.Error("looked without the server's database")
		return nil
	}))

	must(t, os.Truncate(filepath.Join(dir, encryptedDB), 100_000))
	err = u.RollbackDatabases(context.Background(), rp, func(context.Context, *store.Store, *store.Store) error {
		t.Error("looked at a backup that can't be opened")
		return nil
	})
	if !errors.Is(err, ErrRollbackUnread) || !strings.Contains(err.Error(), "the database the rollback puts back") {
		t.Errorf("a damaged backup: %v", err)
	}
	b.noLeftovers(t)
}

// The look writes nothing in the state folder, which is the running server's
// (its disk, its user): both copies are made in the working folder, where
// SQLite's temporary files go too.
func TestRollbackLookWritesOnlyInTheWorkingFolder(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	state := filepath.Dir(b.paths.StateDB)
	u := b.upgrader(true, false)
	var tempDir string
	u.SetTempDir = func(dir string) error { tempDir = dir; return nil }
	rp, err := u.PlanRollback("", true, false)
	must(t, err)
	before := folderState(t, state)
	var during string
	must(t, u.RollbackDatabases(context.Background(), rp, func(context.Context, *store.Store, *store.Store) error {
		during = folderState(t, state)
		return nil
	}))
	if after := folderState(t, state); during != before || after != before {
		t.Errorf("the state folder changed:\nbefore %s\nduring %s\nafter  %s", before, during, after)
	}
	if want := filepath.Join(b.paths.Backups, diskWorkDir); tempDir != want {
		t.Errorf("SQLite's temporary files go to %q, want %q", tempDir, want)
	}
	b.noLeftovers(t)
}

// Without room for both copies the look refuses, naming what it needs, and
// writes nothing.
func TestRollbackLookNeedsRoomForBothCopies(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", true, false)
	must(t, err)
	size, err := store.DatabaseSize(b.paths.StateDB)
	must(t, err)
	fi, err := os.Stat(filepath.Join(rp.Dir, encryptedDB))
	must(t, err)
	need := 2 * (size + fi.Size())
	u.diskFree = func(string) (int64, bool) { return need - 1, true }
	err = u.RollbackDatabases(context.Background(), rp, func(context.Context, *store.Store, *store.Store) error {
		t.Error("looked without room")
		return nil
	})
	var full *store.NoSpaceError
	if !errors.Is(err, ErrRollbackUnread) || !errors.As(err, &full) || full.Need != need {
		t.Errorf("no room: %v, want ErrRollbackUnread and the need %d", err, need)
	}
	b.noLeftovers(t)
}

// folderState is dir's entries with their sizes, and its own time.
func folderState(t *testing.T, dir string) string {
	t.Helper()
	fi, err := os.Stat(dir)
	must(t, err)
	ents, err := os.ReadDir(dir)
	must(t, err)
	s := fi.ModTime().String()
	for _, e := range ents {
		s += " " + e.Name()
	}
	return s
}
