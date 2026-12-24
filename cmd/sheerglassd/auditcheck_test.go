package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

// folderSum is every file of dir by its content: what a read-only command must
// leave as it was.
func folderSum(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %x\n", e.Name(), sha256.Sum256(raw))
	}
	return b.String()
}

func copyFolder(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	ents, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func sqlOn(t *testing.T, dir string, qs ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, stateDB)))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
}

// audit-check finds each attack of Tasks 33 and 34 on a copy of a state folder,
// foreign triggers, views and changed tables among them, and a log id or a head
// that doesn't fit; it changes no byte of the folder and migrates nothing.
func TestAuditCheckOnACopy(t *testing.T) {
	cfg, dir := initBox(t)
	var head audit.Head
	withLog(t, cfg, func(l *audit.Log) {
		ctx := context.Background()
		for range 5 {
			if _, err := l.Append(ctx, audit.Entry{OrgID: "default", Actor: "owner", Action: "spec.put"}); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.Keep(ctx); err != nil {
			t.Fatal(err)
		}
	})
	r := checkLogs(t, cfg)
	if r.State() != audit.Intact {
		t.Fatalf("the box isn't intact to begin with: %+v", r.Problems)
	}
	_, st, l, err := openState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h3, err := l.HashAt(context.Background(), systemSettings(st, "default"), 3)
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	head = audit.Head{LogID: r.LogID, Org: "default", Seq: 3, Hash: h3}
	headFile := filepath.Join(t.TempDir(), "head")
	if err := os.WriteFile(headFile, []byte(head.Line(time.Now())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, copy string, args ...string) (string, error) {
		t.Helper()
		before := folderSum(t, copy)
		var out bytes.Buffer
		err := run(append([]string{"audit-check", "--state-dir", copy}, args...), &out)
		if after := folderSum(t, copy); after != before {
			t.Errorf("the folder changed:\n%s\nwas\n%s", after, before)
		}
		return out.String(), err
	}
	t.Run("intact", func(t *testing.T) {
		out, err := check(t, copyFolder(t, dir), "--log-id", r.LogID, "--head", headFile)
		if err != nil || !strings.Contains(out, "intact") || !strings.Contains(out, "as the head says") {
			t.Errorf("%v\n%s", err, out)
		}
	})
	t.Run("another log id", func(t *testing.T) {
		if out, err := check(t, copyFolder(t, dir), "--log-id", strings.Repeat("ab", 32)); err == nil {
			t.Errorf("passed:\n%s", out)
		}
	})
	for name, attack := range map[string][]string{
		"a changed entry":     {`UPDATE audit SET actor='mallory' WHERE org_id='default' AND seq=2`},
		"the newest cut off":  {`DELETE FROM audit WHERE org_id='default' AND seq>=4`, `DELETE FROM audit_heads WHERE org_id='default' AND seq>=4`},
		"a foreign trigger":   {`CREATE TRIGGER keep_out BEFORE INSERT ON audit BEGIN SELECT RAISE(IGNORE); END`},
		"a foreign view":      {`CREATE VIEW audit_all AS SELECT * FROM audit`},
		"a changed table":     {`ALTER TABLE audit ADD COLUMN extra TEXT`},
		"a period taken away": {`DELETE FROM audit_epochs WHERE epoch=(SELECT max(epoch) FROM audit_epochs)`},
	} {
		t.Run(name, func(t *testing.T) {
			c := copyFolder(t, dir)
			sqlOn(t, c, attack...)
			if out, err := check(t, c, "--head", headFile); err == nil {
				t.Errorf("not found:\n%s", out)
			}
		})
	}
	t.Run("a release's older database is not migrated", func(t *testing.T) {
		c := t.TempDir()
		raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", "v0_18_0", "sheerglass.db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c, stateDB), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		m := make([]byte, 32)
		for i := range m {
			m[i] = byte(i + 1)
		}
		if err := secrets.WriteMasterKey(filepath.Join(c, masterKeyFile), m); err != nil {
			t.Fatal(err)
		}
		out, err := check(t, c)
		if err == nil || !strings.Contains(err.Error(), "schema") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}
