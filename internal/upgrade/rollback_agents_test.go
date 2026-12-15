package upgrade

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// seedAgents puts agent credentials, as a release before v0.21.0 keeps
// them, and one personal token into the database at db.
func seedAgents(t *testing.T, db string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(db))
	must(t, err)
	defer raw.Close()
	for _, q := range []string{
		`INSERT INTO agent_grants (id, org_id, account_id, client_id, scopes, created_at, expires_at) VALUES ('g1','default','acc','c1','[]',1,9999999999), ('g2','default','acc','c2','[]',1,9999999999)`,
		`INSERT INTO api_tokens (hash, id, org_id, account_id, kind, name, scopes, created_at, grant_id) VALUES
			('h1','t1','default','acc','agent','','[]',1,'g1'),
			('h2','t2','default','acc','agent','','[]',1,'g2'),
			('h3','t3','default','acc','personal','mine','[]',1,'')`,
		`INSERT INTO refresh_tokens (hash, grant_id, created_at) VALUES ('r1','g1',1), ('r2','g2',1)`,
	} {
		_, err := raw.Exec(q)
		must(t, err)
	}
}

func countRows(t *testing.T, db, q string) int {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(db))
	must(t, err)
	defer raw.Close()
	var n int
	must(t, raw.QueryRow(q).Scan(&n))
	return n
}

// upgradeAcross upgrades the box from one release to another, the new
// server reporting its version once it starts.
func (b *box) upgradeAcross(from, to string) {
	b.t.Helper()
	b.chk.version = from
	b.sd.onStart = func() {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			b.chk.version = to
		} else {
			b.chk.version = from
		}
	}
	u := b.upgrader(true, false)
	u.Opts.Version = to
	must(b.t, u.Run(context.Background()))
}

func (b *box) rollback() error {
	b.t.Helper()
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", true, false)
	must(b.t, err)
	return u.Rollback(context.Background(), rp)
}

func TestRollbackAcrossAgentAccessEmptiesAgents(t *testing.T) {
	b := newBox(t)
	seedAgents(t, b.paths.StateDB)
	b.upgradeAcross("v0.20.1", "v0.21.0")
	must(t, b.rollback())
	db := b.paths.StateDB
	if n := countRows(t, db, `SELECT COUNT(*) FROM agent_grants`); n != 0 {
		t.Errorf("grants = %d, want 0", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM api_tokens WHERE kind='agent'`); n != 0 {
		t.Errorf("agent tokens = %d, want 0", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM refresh_tokens`); n != 0 {
		t.Errorf("refresh tokens = %d, want 0", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM api_tokens WHERE kind='personal'`); n != 1 {
		t.Errorf("personal tokens = %d, want 1", n)
	}
	if !b.sd.active[units.Server] {
		t.Error("the previous server was not started")
	}
}

func TestRollbackWithinNewReleasesKeepsAgents(t *testing.T) {
	b := newBox(t)
	seedAgents(t, b.paths.StateDB)
	b.upgradeAcross("v0.21.0", "v0.22.0")
	ds := b.dirs()
	snap := b.read(filepath.Join(ds[len(ds)-1], "state.db"))
	must(t, b.rollback())
	if !bytes.Equal(b.read(b.paths.StateDB), snap) {
		t.Fatal("the restored database differs from its snapshot")
	}
}

// A rollback between two releases before v0.21.0 leaves their agents be:
// both read agent_grants.
func TestRollbackBeforeAgentAccessKeepsAgents(t *testing.T) {
	b := newBox(t)
	seedAgents(t, b.paths.StateDB)
	b.upgradeAcross("v0.20.0", "v0.20.1")
	must(t, b.rollback())
	if n := countRows(t, b.paths.StateDB, `SELECT COUNT(*) FROM agent_grants`); n != 2 {
		t.Fatalf("grants = %d, want 2", n)
	}
}

// A release whose version is not known is treated as on the far side:
// the rollback fails closed.
func TestRollbackFromAnUnknownTargetEmptiesAgents(t *testing.T) {
	b := newBox(t)
	seedAgents(t, b.paths.StateDB)
	b.upgradeAcross("dev", "v0.21.0")
	must(t, b.rollback())
	if n := countRows(t, b.paths.StateDB, `SELECT COUNT(*) FROM agent_grants`); n != 0 {
		t.Fatalf("grants = %d, want 0", n)
	}
}

func TestRollbackFailCloseErrorStopsRollback(t *testing.T) {
	b := newBox(t)
	b.upgradeAcross("v0.20.1", "v0.21.0")
	// A database the rollback cannot write: the tests run as root, which
	// writes a read-only file, so the snapshot is one SQLite cannot open.
	ds := b.dirs()
	write(t, filepath.Join(ds[len(ds)-1], "state.db"), strings.Repeat("not a database ", 64))
	b.sd.calls = nil
	err := b.rollback()
	if err == nil || !strings.Contains(err.Error(), "rollback: could not end agent access in the restored database: ") {
		t.Fatalf("err = %v", err)
	}
	for _, c := range b.sd.calls {
		if strings.HasPrefix(c, "start") && strings.Contains(c, units.Server) {
			t.Fatalf("the previous server was started: %v", b.sd.calls)
		}
	}
	if b.sd.active[units.Server] {
		t.Fatal("the server is running")
	}
}

func TestFailCloseAgentsToleratesAnOldSchema(t *testing.T) {
	db := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(db))
	must(t, err)
	_, err = raw.Exec(`CREATE TABLE api_tokens (hash TEXT PRIMARY KEY, kind TEXT NOT NULL)`)
	must(t, err)
	_, err = raw.Exec(`INSERT INTO api_tokens VALUES ('a','agent'), ('p','personal')`)
	must(t, err)
	must(t, raw.Close())
	must(t, failCloseAgents(db))
	if n := countRows(t, db, `SELECT COUNT(*) FROM api_tokens`); n != 1 {
		t.Fatalf("tokens = %d, want 1", n)
	}
	if _, err := os.Stat(db + "-wal"); err == nil {
		t.Fatal("a -wal file was left beside the database")
	}
}
