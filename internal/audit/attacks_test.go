package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// What somebody can do who can write the database and has no key: plain SQL on
// the file, from another program, while the server runs and while it is
// stopped. The check must find each, or the action must fail. None may pass
// without a word.

// sqlOn runs statements on the box's database file as another program does, on
// one connection.
func (b box) sqlOn(t testing.TB, qs ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(b.dir, "state.db"))+"?_pragma=busy_timeout(5000)")
	must(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("the attack: %s: %v", q, err)
		}
	}
}

// attacked is a box with two logs in the second period, attacked either while
// its server runs or while it is stopped, and the server afterwards.
func attacked(t *testing.T, running bool, qs ...string) box {
	t.Helper()
	b := newBox(t)
	b.add(t, "o1", 3)
	b.add(t, "o2", 2)
	b.move(t)
	b.add(t, "o1", 2) // 4 and 5
	b.intact(t, "before the attack", "o1", "o2")
	if running {
		b.sqlOn(t, qs...)
		return b
	}
	must(t, b.st.Close())
	b.sqlOn(t, qs...)
	return b.reopened(t)
}

// act is an action of actor; it reports whether it succeeded.
func (b box) act(t testing.TB, org, actor string) bool {
	t.Helper()
	_, err := b.l.Append(context.Background(), Entry{OrgID: org, Actor: actor, Action: "member.add", Target: "eve"})
	return err == nil
}

// actedUnseen fails if an action of actor succeeded and left no entry.
func (b box) actedUnseen(t testing.TB, org, actor string) {
	t.Helper()
	es, _ := b.l.List(context.Background(), every(b.st, org), Filter{Actor: actor})
	before := len(es)
	if b.act(t, org, actor) && len(b.listed(t, org, Filter{Actor: actor})) != before+1 {
		t.Errorf("%s acted, and the log doesn't say so", actor)
	}
}

func (b box) listed(t testing.TB, org string, f Filter) []Entry {
	t.Helper()
	es, err := b.l.List(context.Background(), every(b.st, org), f)
	must(t, err)
	return es
}

// found fails unless the check of everything finds something.
func (b box) found(t testing.TB) {
	t.Helper()
	r, err := b.l.CheckAll(context.Background(), 0)
	must(t, err)
	if len(r.Problems) == 0 {
		t.Error("the check says intact")
	}
}

const rewriteSchema = `PRAGMA writable_schema=ON`

// schemaAttacks are the ones that change what the database is, not what is in
// it.
var schemaAttacks = map[string][]string{
	"triggers that drop one actor's entries": {
		`CREATE TRIGGER a BEFORE INSERT ON audit WHEN NEW.actor='mallory' BEGIN SELECT RAISE(IGNORE); END`,
		`CREATE TRIGGER b BEFORE INSERT ON audit_heads WHEN NOT EXISTS (SELECT 1 FROM audit WHERE org_id=NEW.org_id AND seq=NEW.seq) BEGIN SELECT RAISE(IGNORE); END`,
		`CREATE TRIGGER c BEFORE UPDATE ON audit_heads WHEN NOT EXISTS (SELECT 1 FROM audit WHERE org_id=NEW.org_id AND seq=NEW.seq) BEGIN SELECT RAISE(IGNORE); END`},
	"a trigger that deletes them afterwards": {
		`CREATE TRIGGER a AFTER UPDATE ON audit_heads BEGIN DELETE FROM audit WHERE actor='mallory'; END`},
	"a trigger on another table": {
		`CREATE TRIGGER a AFTER INSERT ON runs BEGIN DELETE FROM audit WHERE actor='mallory'; END`},
	"a view in the log's place": {
		`ALTER TABLE audit RENAME TO audit_kept`, `CREATE VIEW audit AS SELECT * FROM audit_kept WHERE actor<>'mallory'`,
		`CREATE TRIGGER a INSTEAD OF INSERT ON audit BEGIN INSERT INTO audit_kept VALUES(NEW.org_id,NEW.seq,NEW.actor,NEW.action,NEW.target,NEW.at,NEW.prev_hash,NEW.hash,NEW.source,NEW.digest_version,NEW.app_id,NEW.data_enc,NEW.old_hashes_enc); END`},
	"a constraint that drops rows without an error": {rewriteSchema,
		`UPDATE sqlite_schema SET sql=replace(sql, 'PRIMARY KEY (org_id, seq)', 'PRIMARY KEY (org_id, seq) ON CONFLICT IGNORE') WHERE name='audit'`,
		`PRAGMA writable_schema=RESET`},
	"a constraint that refuses one actor": {rewriteSchema,
		`UPDATE sqlite_schema SET sql=replace(sql, 'PRIMARY KEY (org_id, seq)', 'CHECK (actor<>''mallory''), PRIMARY KEY (org_id, seq)') WHERE name='audit'`,
		`PRAGMA writable_schema=RESET`},
	"another collation": {rewriteSchema,
		`UPDATE sqlite_schema SET sql=replace(sql, 'CREATE INDEX audit_app ON audit (org_id, app_id, seq)', 'CREATE INDEX audit_app ON audit (org_id, app_id COLLATE NOCASE, seq)') WHERE name='audit_app'`,
		`PRAGMA writable_schema=RESET`, `REINDEX audit_app`},
	"an index that is gone":    {`DROP INDEX audit_app`},
	"a partial index in place": {`DROP INDEX audit_app`, `CREATE INDEX audit_app ON audit (org_id, app_id, seq) WHERE actor<>'mallory'`},
	"a table of somebody's":    {`CREATE TABLE notes (x)`},
	"a column more":            {`ALTER TABLE audit ADD COLUMN note TEXT`},
	"a generated column":       {`ALTER TABLE audit ADD COLUMN who TEXT GENERATED ALWAYS AS ('nobody') VIRTUAL`},
	"a trigger, and the old schema number": {
		`CREATE TRIGGER a BEFORE INSERT ON audit WHEN NEW.actor='mallory' BEGIN SELECT RAISE(IGNORE); END`, `PRAGMA schema_version=$v`},
	// The text of the index is right again, but it is empty.
	"an index that leaves entries out": {rewriteSchema,
		`UPDATE sqlite_schema SET sql='CREATE INDEX audit_app ON audit (org_id, app_id, seq) WHERE actor=''nobody''' WHERE name='audit_app'`,
		`PRAGMA writable_schema=RESET`, `REINDEX audit_app`, rewriteSchema,
		`UPDATE sqlite_schema SET sql='CREATE INDEX audit_app ON audit (org_id, app_id, seq)' WHERE name='audit_app'`,
		`PRAGMA writable_schema=RESET`},
}

func TestChangedSchemaIsSeen(t *testing.T) {
	for name, qs := range schemaAttacks {
		for _, running := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, running=%v", name, running), func(t *testing.T) {
				t.Parallel()
				v := 0
				for i, q := range qs {
					if strings.Contains(q, "$v") {
						b := newBox(t)
						v = int(b.int(t, `SELECT schema_version FROM pragma_schema_version`))
						qs = append(append([]string{}, qs[:i]...), strings.Replace(q, "$v", fmt.Sprint(v), 1))
					}
				}
				b := attacked(t, running, qs...)
				b.found(t) // before anything else is done
				b.actedUnseen(t, "o1", "mallory")
				b.act(t, "o1", "owner")
				b.found(t)
				_ = b.l.MoveKey(context.Background())
				b.found(t)
				b = b.reopened(t)
				b.actedUnseen(t, "o1", "mallory")
				b.found(t)
			})
		}
	}
}

// rowAttacks change rows that the check must look at.
var rowAttacks = map[string]string{
	"an entry with the number 0":    `INSERT INTO audit(org_id,seq,actor,action,target,at,prev_hash,hash,source,digest_version) VALUES('o1',0,'mallory-says','member.add','eve',1,'','','cli',3)`,
	"an entry with a negative one":  `INSERT INTO audit(org_id,seq,actor,action,target,at,prev_hash,hash,source,digest_version) VALUES('o1',-5,'mallory-says','member.add','eve',1,'','','cli',3)`,
	"an organisation's id as bytes": `INSERT INTO audit(org_id,seq,actor,action,target,at,prev_hash,hash,source,digest_version) VALUES(CAST('o1' AS BLOB),1,'m','a','t',1,'','','cli',3)`,
	"actor as bytes":                `UPDATE audit SET actor=CAST(actor AS BLOB) WHERE org_id='o1' AND seq=2`,
	"action as bytes":               `UPDATE audit SET action=CAST(action AS BLOB) WHERE org_id='o1' AND seq=2`,
	"target as bytes":               `UPDATE audit SET target=CAST(target AS BLOB) WHERE org_id='o1' AND seq=2`,
	"source as bytes":               `UPDATE audit SET source=CAST(source AS BLOB) WHERE org_id='o1' AND seq=2`,
	"app id as bytes":               `UPDATE audit SET app_id=CAST(app_id AS BLOB) WHERE org_id='o1' AND seq=2`,
	"hash as bytes":                 `UPDATE audit SET hash=CAST(hash AS BLOB) WHERE org_id='o1' AND seq=2`,
	"previous hash as bytes":        `UPDATE audit SET prev_hash=CAST(prev_hash AS BLOB) WHERE org_id='o1' AND seq=2`,
	"a time with a fraction":        `UPDATE audit SET at=at+0.5 WHERE org_id='o1' AND seq=2 AND at<1; UPDATE audit SET at='1.5' WHERE org_id='o1' AND seq=2`,
}

func TestChangedRowsAreSeen(t *testing.T) {
	for name, q := range rowAttacks {
		for _, running := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, running=%v", name, running), func(t *testing.T) {
				t.Parallel()
				b := attacked(t, running, q)
				b.found(t)
				b.act(t, "o1", "owner")
				b.found(t)
			})
		}
	}
}

// The newest entries cut off, with the signed heads of this period: no old copy
// is needed. The running server sees it. A stopped one can't, and the docs say
// so.
func TestCutInTheSamePeriod(t *testing.T) {
	cut := []string{`DELETE FROM audit WHERE org_id='o1' AND seq>3`, `DELETE FROM audit_heads WHERE org_id='o1' AND epoch=2`}
	whole := []string{`DELETE FROM audit WHERE org_id='o3'`, `DELETE FROM audit_heads WHERE org_id='o3'`}
	for name, qs := range map[string][]string{"o1": cut, "o3": whole} {
		t.Run(name, func(t *testing.T) {
			b := attacked(t, true)
			b.add(t, "o3", 2) // a log that begins in this period
			b.sqlOn(t, qs...)
			b.found(t)
			b.add(t, name, 1)
			if n := b.int(t, `SELECT COUNT(*) FROM audit_heads WHERE org_id=? AND epoch=2`, name); n != 0 {
				t.Error("the server signed over the cut")
			}
			b.found(t)
			if err := b.l.MoveKey(context.Background()); err == nil {
				t.Error("the key moved over it")
			}
			b.found(t)
			// Accepted, the server goes on.
			must(t, b.accept(t, "vera", "why"))
			b.add(t, name, 1)
			b.intact(t, "accepted", "o1", "o2", "o3")
		})
	}
	b := attacked(t, false, cut...)
	if r := b.checkAll(t); len(r.Problems) != 0 {
		t.Errorf("a server that was stopped sees it now: %+v. Say so in docs/install.md", r.Problems)
	}
}

// One row can't stop an organisation's entries.
func TestHighestNumberStopsNothing(t *testing.T) {
	const row = `INSERT INTO audit(org_id,seq,actor,action,target,at,prev_hash,hash,source,digest_version) VALUES('o1',%d,'m','a','t',1,'','','cli',4)`
	for name, qs := range map[string][]string{
		"the highest":       {fmt.Sprintf(row, int64(1<<63-1))},
		"the highest two":   {fmt.Sprintf(row, int64(1<<63-1)), fmt.Sprintf(row, int64(1<<63-2))},
		"the highest valid": {fmt.Sprintf(row, int64(1<<53-1)), fmt.Sprintf(row, int64(1<<53-2))},
		"far away":          {fmt.Sprintf(row, 1<<40)},
	} {
		t.Run(name, func(t *testing.T) {
			b := attacked(t, true, qs...)
			for i := range 4 {
				if !b.act(t, "o1", "owner") {
					t.Fatalf("entry %d was refused", i+1)
				}
			}
			b.found(t)
			must(t, b.accept(t, "vera", "why"))
			b.add(t, "o1", 2)
			b.intact(t, "accepted", "o1", "o2")
		})
	}
}

// The reasons from before v0.18.0 stay hidden, whatever number is changed.
func TestOldReasonsStayHidden(t *testing.T) {
	const quoted = "pull access denied for private/image"
	for name, q := range map[string]string{
		"the time kept in at_rest": `UPDATE at_rest SET old_text_before=0`,
		"no such time":             `DELETE FROM at_rest`,
		"a time that is text":      `UPDATE at_rest SET old_text_before='never'`,
		"the entry's own time":     `UPDATE audit SET at=9000000000000000000 WHERE org_id='default' AND seq=1`,
		"both":                     `UPDATE at_rest SET old_text_before=0; UPDATE audit SET at=9000000000000000000 WHERE org_id='default' AND seq=1`,
		"and the seal deleted":     `UPDATE at_rest SET old_text_before=0; DELETE FROM audit WHERE action='audit.sealed'`,
		"and every signature":      `UPDATE at_rest SET old_text_before=0; DELETE FROM audit WHERE action='audit.sealed'; DELETE FROM audit_heads; DELETE FROM audit_epochs`,
	} {
		t.Run(name, func(t *testing.T) {
			b := openBox(t, t.TempDir())
			before, err := b.st.OldTextBefore(context.Background())
			must(t, err)
			insertWithReason(t, b, before.Add(-time.Hour), `{"error":"`+quoted+`"}`)
			must(t, b.l.Start(context.Background()))
			b.add(t, "default", 1)
			must(t, b.st.Close())
			b.sqlOn(t, q)
			b = b.reopened(t)
			for _, e := range b.listed(t, "default", Filter{}) {
				if s := fmt.Sprint(e.Data); strings.Contains(s, "private/image") {
					t.Errorf("entry %d shows the old reason", e.Seq)
				}
			}
		})
	}
	// A reason of today is shown.
	b := newBox(t)
	_, err := b.l.Append(context.Background(), Entry{OrgID: "o1", Actor: "system", Action: "deploy.failed", Data: map[string]any{"error": "today's"}})
	must(t, err)
	if es := b.listed(t, "o1", Filter{}); es[0].Data["error"] != "today's" {
		t.Errorf("a new reason is hidden: %v", es[0].Data)
	}
}

// insertWithReason is an entry of v0.18.0 or older, the first of "default".
func insertWithReason(t testing.TB, b box, at time.Time, data string) {
	t.Helper()
	h, err := digest(DigestV3, GenesisHash, 1, "default", "node:n1", SourceAgent, "deploy.failed", "x", "", data, at)
	must(t, err)
	must(t, execPlain(b, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES ('default',1,'node:n1','agent',3,'deploy.failed','x',?,?,?,?)`,
		data, at.UnixNano(), GenesisHash, h))
}

// After an accepted break, an unreadable entry's time and bytes are still
// covered.
func TestUnreadableEntryIsPinned(t *testing.T) {
	for name, q := range map[string]string{
		"its time":    `UPDATE audit SET at=1 WHERE org_id='o1' AND seq=2`,
		"its version": `UPDATE audit SET digest_version=3 WHERE org_id='o1' AND seq=2`,
		"its bytes":   `UPDATE audit SET data_enc=CAST(substr(data_enc,1,length(data_enc)-1)||x'01' AS BLOB) WHERE org_id='o1' AND seq=2`,
	} {
		// The last byte made 00, or 02 where it was 00 already (1 in 256): never
		// left as it was.
		b := attacked(t, true, `UPDATE audit SET data_enc=CAST(substr(data_enc,1,length(data_enc)-1)||
			CASE WHEN substr(data_enc,-1)=x'00' THEN x'02' ELSE x'00' END AS BLOB) WHERE org_id='o1' AND seq=2`)
		must(t, b.accept(t, "vera", "why"))
		b.intact(t, "accepted", "o1")
		b.sqlOn(t, q)
		if r := b.checkAll(t); len(r.Problems) == 0 {
			t.Errorf("%s changed: the check says intact", name)
		}
	}
}

// The entry of an accepted break says how much there was, also when somebody
// made a lot of noise.
func TestAcceptedBreakNamesWhatMatters(t *testing.T) {
	b := newBox(t)
	if _, err := b.st.EnsureOrg(context.Background(), "zz"); err != nil {
		t.Fatal(err)
	}
	b.add(t, "zz", 3)
	b.sqlOn(t, `UPDATE audit SET actor='mallory' WHERE org_id='zz' AND seq=2`,
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150)
			INSERT INTO audit(org_id,seq,actor,action,target,at,prev_hash,hash,source,digest_version) SELECT 'a'||i,1,'x','y','z',1,'','','cli',3 FROM n`)
	total := len(b.checkAll(t).Problems)
	must(t, b.accept(t, "vera", "why"))
	es := b.listed(t, platformLog, Filter{Action: AcceptAction})
	if len(es) != 1 {
		t.Fatalf("%d entries", len(es))
	}
	d := es[0].Data
	if s := fmt.Sprint(d["problems"]); !strings.Contains(s, "org:zz") {
		t.Errorf("the real one isn't named: %s", s)
	}
	if d["problems_total"] != float64(total) || !isHash(fmt.Sprint(d["problems_hash"])) || total < 150 {
		t.Errorf("of %d problems the entry says %v, hash %v", total, d["problems_total"], d["problems_hash"])
	}
	// And each later check names the break.
	if r := b.verify(t, "zz"); r.FirstBad != 0 || len(r.Breaks) != 1 || r.Breaks[0].FirstBad != 2 {
		t.Errorf("Verify = %+v", r)
	}
}

// An organisation's key that is missing for a while, as while keys are changed,
// is no break: nothing is begun again, sealed or accepted for it, and with the
// key everything is as it was.
func TestMissingKeyIsNoBreak(t *testing.T) {
	ctx := context.Background()
	hide := `UPDATE data_keys SET org_id='hidden' WHERE org_id='o1'`
	show := `UPDATE data_keys SET org_id='o1' WHERE org_id='hidden'`
	gone := `DELETE FROM data_keys WHERE org_id='o1'`
	for name, qs := range map[string][2][]string{"renamed": {{hide}, {show}}, "gone": {{gone}, nil}} {
		t.Run(name, func(t *testing.T) {
			// An older log, not sealed yet.
			b := openBox(t, t.TempDir())
			b.sqlOnV3(t, "o1")
			if name == "gone" { // the row, as a statement that puts it back
				var row string
				must(t, store.Unscoped(b.st, "keep a key").QueryRowContext(ctx, `SELECT 'INSERT INTO data_keys(id,org_id,purpose,wrapped,active,created_at) VALUES('||
					quote(id)||','||quote(org_id)||','||quote(purpose)||','||quote(wrapped)||','||active||','||created_at||')' FROM data_keys WHERE org_id='o1'`).Scan(&row))
				qs[1] = []string{row}
			}
			must(t, b.st.Close())
			b.sqlOn(t, qs[0]...)
			c := b.reopened(t)
			if c.act(t, "o1", "owner") {
				t.Error("an entry was written after one whose hash can't be read: the chain began again")
			}
			c.add(t, "o2", 1)
			if err := c.l.Start(ctx); err == nil {
				t.Error("the logs were sealed without it")
			}
			must(t, c.st.Close())
			b.sqlOn(t, qs[1]...)
			c = b.reopened(t)
			must(t, c.l.Start(ctx))
			c.add(t, "o1", 2)
			c.intact(t, "the key is back", "o1", "o2")

			// The same once it is sealed.
			must(t, c.st.Close())
			b.sqlOn(t, qs[0]...)
			c = b.reopened(t)
			c.add(t, "o2", 1)
			if err := c.l.MoveKey(ctx); err != nil {
				t.Errorf("the key doesn't move: %v", err)
			}
			if r := c.verify(t, "o2"); r.FirstBad != 0 {
				t.Errorf("another log: %+v", r)
			}
			if err := c.accept(t, "vera", "why"); !errors.Is(err, ErrLocked) {
				t.Errorf("Accept = %v, want ErrLocked", err)
			}
			must(t, c.st.Close())
			b.sqlOn(t, qs[1]...)
			c = b.reopened(t)
			c.add(t, "o1", 1)
			c.intact(t, "back again", "o1", "o2")
		})
	}
	// Lost for good, the others can go on.
	b := attacked(t, true)
	must(t, b.st.Close())
	b.sqlOn(t, `DELETE FROM data_keys WHERE org_id='o1'`)
	b = b.reopened(t)
	must(t, b.acceptFor(ctx, "vera", "lost", true))
	b.add(t, "o2", 1)
	if r := b.verify(t, "o2"); r.FirstBad != 0 {
		t.Errorf("%+v", r)
	}
	b.found(t)
}

// sqlOnV3 gives org a log of v0.18.0 with one entry.
func (b box) sqlOnV3(t testing.TB, org string) {
	t.Helper()
	at := time.Unix(1700000000, 0)
	h, err := digest(DigestV3, GenesisHash, 1, org, "owner", SourceCLI, "a", "x", "", `{}`, at)
	must(t, err)
	must(t, execPlain(b, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,1,'owner','cli',3,'a','x','{}',?,?,?)`,
		org, at.UnixNano(), GenesisHash, h))
}

// A table that drops a row without an error: the action fails, for no entry may
// be lost without a word.
func TestEntryThatIsDroppedFailsItsAction(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 1)
	must(t, b.st.Close())
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(b.dir, "state.db")))
	must(t, err)
	var made string
	must(t, db.QueryRow(`SELECT sql FROM sqlite_schema WHERE name='audit'`).Scan(&made))
	made = strings.Replace(strings.Replace(made, "PRIMARY KEY (org_id, seq)", "PRIMARY KEY (org_id, seq), UNIQUE (action) ON CONFLICT IGNORE", 1), "audit", "audit_new", 1)
	for _, q := range []string{made, `INSERT INTO audit_new SELECT * FROM audit`, `DROP TABLE audit`, `ALTER TABLE audit_new RENAME TO audit`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("the attack: %v", err)
		}
	}
	must(t, db.Close())
	b = b.reopened(t)
	ctx := context.Background()
	if !b.act(t, "o1", "owner") {
		t.Fatal("the first action with a name of its own fails")
	}
	if _, err := b.l.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "member.add", Target: "mallory"}); !errors.Is(err, store.ErrNotStored) {
		t.Errorf("the second, whose entry is dropped: %v", err)
	}
	b.found(t)
}

// Between two keys, the older one missing for a moment: new entries could be
// encrypted, and the chain is not begun again all the same.
func TestMissingOlderKeyIsNoBreak(t *testing.T) {
	ctx := context.Background()
	b := openBox(t, t.TempDir())
	b.sqlOnV3(t, "o1")
	b.sqlOn(t, `UPDATE data_keys SET active=0 WHERE org_id='o1'`)
	must(t, b.st.Tx(ctx, func(tx *store.Store) error { // the next value makes the next key
		_, err := every(b.st, "o1").In(tx).Seal(ctx, "settings", "value_enc", []string{"k"}, []byte("v"))
		return err
	}))
	must(t, b.st.Close())
	b.sqlOn(t, `UPDATE data_keys SET id='0000000000000000' WHERE org_id='o1' AND active=0`)
	b = b.reopened(t)
	if b.act(t, "o1", "owner") {
		t.Error("the chain began again")
	}
	if err := b.accept(t, "vera", "why"); !errors.Is(err, ErrLocked) {
		t.Errorf("Accept = %v, want ErrLocked", err)
	}
}
