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
