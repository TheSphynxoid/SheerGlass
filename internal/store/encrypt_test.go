package store

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// The fixtures are databases of v0.15.3, v0.17.4 and v0.18.0 in
// internal/api/testdata, each made once by a throwaway test of that release's
// code, never edited. The first is described in upgrade_compose_test.go there.
//
// The other two hold the default organisation (galerie on box, blog on far,
// person dana) and acme (shop and web), both on box, which has a key, and far,
// which has none; ingress, telemetry, and off-box targets with a password in
// their address; a queued run with env in each; a held run of galerie by
// dana's agent, whose token is sga_fixture and which, like the hold, ends in
// 2100; a device code; and rows of 2026-10-01 with old error texts. v0.18.0's
// also has an email code and the notification tables filled. Every sensitive
// column but approval_holds.summary has "marker-..." in it, with quotes and
// non-ASCII text. fillMarkers plants such markers in the first.
var fixtureVersions = []string{"v0_15_3", "v0_17_4", "v0_18_0"}

// fixtureOptions has the fixtures' master key: bytes 1 to 32.
var fixtureOptions = func() Options {
	m := make([]byte, atrest.KeySize)
	for i := range m {
		m[i] = byte(i + 1)
	}
	return Options{Master: m}
}()

// fixtureCopy is a copy of a fixture, in the WAL mode the server leaves it in.
func fixtureCopy(t testing.TB, version string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "api", "testdata", version, "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	onFile(t, p, func(db *sql.DB) {
		if version == "v0_15_3" {
			fillMarkers(t, db)
		}
		mustExec(t, db, `PRAGMA journal_mode=WAL`)
	})
	return p
}

func onFile(t testing.TB, path string, fn func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	fn(db)
}

func mustExec(t testing.TB, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// fillMarkers plants markers in every sensitive column a v0.15.3 database has.
func fillMarkers(t testing.TB, db *sql.DB) {
	t.Helper()
	const org, at = "default", int64(1790000000000000000)
	n := 0
	mark := func(what string) string {
		n++
		return fmt.Sprintf(`marker-%s-%d "it's" é✓`, what, n)
	}
	var node string
	if err := db.QueryRow(`SELECT id FROM nodes WHERE name='box'`).Scan(&node); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `UPDATE app_fragments SET fragment=json_set(fragment,'$.planted',?)`, mark("fragment"))
	mustExec(t, db, `UPDATE assignments SET body=json_set(body,'$.planted',?)`, mark("assignment"))
	mustExec(t, db, `INSERT OR REPLACE INTO node_reports(org_id,node_id,body,at) VALUES(?,?,json_object('planted',?),1)`, org, node, mark("report"))
	mustExec(t, db, `UPDATE specs SET raw=CAST(raw AS TEXT) || char(10) || '# ' || ?`, mark("spec"))
	mustExec(t, db, `INSERT INTO overrides(org_id,app,path,value,actor,at) VALUES(?,'shop','planted',?,'o',1)`, org, mark("override"))
	mustExec(t, db, `INSERT INTO settings(org_id,key,value,updated_at,updated_by) VALUES(?,'planted',json_quote(?),1,'o')`, org, mark("setting"))
	mustExec(t, db, `INSERT INTO runs(org_id,id,app,service,trigger,actor,image,command,pending_env,timeout_ns,state,error,output,created_at)
		VALUES(?,'r1','shop','web','manual','o','i',json_array(?),json_object('A',?),1,'queued',?,?,?)`,
		org, mark("command"), mark("env"), mark("run-error"), []byte(mark("output")+"\x00\xff"), at)
	mustExec(t, db, `INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,request_hash,summary,masked_request,state,created_at,expires_at)
		VALUES('h1',?,'g','a','Deploy','r',?,json_object('a',?),'pending',1,2)`, org, mark("summary"), mark("request"))
	mustExec(t, db, `UPDATE deployments SET error=?, warnings=json_array(?)`, mark("deploy-error"), mark("warning"))
	mustExec(t, db, `INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES(?,99,?,'shop','db','local','backup',0,?,0,1)`,
		org, node, mark("backup-error"))
	mustExec(t, db, `INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at,error,result) VALUES(?,'i1',?,'shop','db',?,'o',1,?,?)`,
		org, node, mark("import"), mark("import-error"), mark("import-result"))
	mustExec(t, db, `UPDATE audit SET data=json_set(data,'$.planted',?)`, mark("audit"))
	keys, err := oldVaultKeys(context.Background(), db, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		mustExec(t, db, `INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(?,'shop','PLANTED',?,'set','o',1)`,
			k.org, sealOld(t, k.secret, []byte(mark("secret")), k.org+"/shop/PLANTED"))
	}
}

// to23 applies every migration before 0024.
func to23(t testing.TB, path string) {
	t.Helper()
	migs, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	onFile(t, path, func(db *sql.DB) {
		s := &Store{db: db, q: db}
		if err := s.migrate(context.Background(), migs[:encryptMigration-1], fixtureOptions.withProgress(nil)); err != nil {
			t.Fatal(err)
		}
		if err := s.FillOrgPrefixes(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func (o Options) withProgress(f func(string, int64, int64)) Options {
	if f == nil {
		f = func(string, int64, int64) {}
	}
	o.Progress = f
	return o
}

// oldValues is every value of SealedColumns' old columns in a database
// before 0024, a secret's opened, by table, new column, organisation and key.
func oldValues(t testing.TB, db *sql.DB) map[string]string {
	t.Helper()
	ctx := context.Background()
	out := map[string]string{}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	keys, err := oldVaultKeys(ctx, tx, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	secret := map[string][]byte{}
	for _, k := range keys {
		secret[k.org] = k.secret
	}
	for _, c := range SealedColumns {
		old := `CAST(` + c.Old + ` AS BLOB)`
		if c.New == "old_hashes_enc" {
			old = `CAST(hash || char(0) || prev_hash AS BLOB)`
		} else if c.Old == "" {
			continue
		}
		eachRow(t, tx, c, old, func(key, org string, row []string, v []byte) {
			if c.Purpose == purposeVault {
				k, err := newGCM(secret[org])
				if err != nil {
					t.Fatal(err)
				}
				if v, err = openOld(k, v, []byte(org+"/"+strings.Join(row, "/"))); err != nil {
					t.Fatalf("%s: %v", key, err)
				}
			}
			out[key] = string(v)
		})
	}
	return out
}

// newValues is oldValues after 0024: every encrypted value, opened.
func newValues(t testing.TB, s *Store) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, c := range SealedColumns {
		if c.Old == "" && c.New != "old_hashes_enc" {
			continue
		}
		eachRow(t, s.db, c, c.New, func(key, org string, row []string, raw []byte) {
			var v atrest.Sealed
			if raw != nil {
				if err := v.Scan(raw); err != nil {
					t.Fatalf("%s: %v", key, err)
				}
			}
			b, err := s.unseal(context.Background(), c.Table, c.New, org, row, v)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) == 0 && !c.Required && raw != nil {
				t.Errorf("%s: an empty text is not NULL", key)
			}
			out[key] = string(b)
		})
	}
	return out
}

func eachRow(t testing.TB, q interface {
	Query(string, ...any) (*sql.Rows, error)
}, c SealedColumn, col string, fn func(key, org string, row []string, v []byte)) {
	t.Helper()
	org := c.Org
	if org == "" {
		org = "''"
	}
	rows, err := q.Query(`SELECT ` + col + `, ` + org + `, ` + strings.Join(c.Row, ", ") + ` FROM ` + c.Table)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		v   []byte
		org string
		key []string
	}
	var all []row
	for rows.Next() {
		r := row{key: make([]string, len(c.Row))}
		dest := []any{&r.v, &r.org}
		for i := range r.key {
			dest = append(dest, &r.key[i])
		}
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	for _, r := range all {
		fn(fmt.Sprintf("%s.%s %q %q", c.Table, c.New, r.org, r.key), r.org, r.key, r.v)
	}
}

// cellsWith is every column of every table with a value holding text.
func cellsWith(t testing.TB, db *sql.DB, text string) []string {
	t.Helper()
	var out []string
	for table, cols := range tableColumns(t, db) {
		for _, c := range cols {
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE instr(CAST(`+c+` AS BLOB), CAST(? AS BLOB))>0`, text).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				out = append(out, table+"."+c)
			}
		}
	}
	slices.Sort(out)
	return out
}

func tableColumns(t testing.TB, db *sql.DB) map[string][]string {
	t.Helper()
	rows, err := db.Query(`SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		out[table] = append(out[table], col)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// sameValues compares without showing a value.
func sameValues(t testing.TB, want, got map[string]string) {
	t.Helper()
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if g, ok := got[k]; !ok {
			t.Errorf("%s is gone", k)
		} else if g != want[k] {
			t.Errorf("%s: %d bytes that are not the old %d", k, len(g), len(want[k]))
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s was not there before", k)
		}
	}
}

func TestMigrationOpensEveryValue(t *testing.T) {
	for _, version := range fixtureVersions {
		t.Run(version, func(t *testing.T) {
			p := fixtureCopy(t, version)
			to23(t, p)
			var want map[string]string
			onFile(t, p, func(db *sql.DB) {
				want = oldValues(t, db)
				// A value of each column, and a marker in each that an older
				// release has.
				for _, c := range SealedColumns {
					if c.Old == "" || version != "v0_18_0" && (strings.HasPrefix(c.Table, "notify_") || c.Table == "cleanup_runs") {
						continue
					}
					marked := c.Table == "approval_holds" && c.Old == "summary"
					for k, v := range want {
						marked = marked || strings.HasPrefix(k, c.Table+"."+c.New+" ") && strings.Contains(v, "marker-")
					}
					if !marked {
						t.Errorf("the fixture has no marker in %s.%s", c.Table, c.Old)
					}
				}
				if len(cellsWith(t, db, "marker-")) < 15 {
					t.Error("the fixture's markers are not found where they are")
				}
			})
			s, err := Open(p, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			sameValues(t, want, newValues(t, s))
			if left := cellsWith(t, s.db, "marker-"); len(left) > 0 {
				t.Errorf("markers left in %v", left)
			}
			for k, v := range want {
				if strings.HasPrefix(k, "secrets.") && len(v) > 8 {
					if left := cellsWith(t, s.db, v); len(left) > 0 {
						t.Errorf("the value of %s is readable in %v", k, left)
					}
				}
			}
			var hashes, at int64
			if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM audit WHERE hash<>'' OR prev_hash<>''),
				(SELECT old_text_before FROM at_rest WHERE scrub='pending')`).Scan(&hashes, &at); err != nil || hashes != 0 || at == 0 {
				t.Errorf("audit entries with a plain hash = %d, old_text_before = %d, %v", hashes, at, err)
			}
			s.Close()
			// Opened again: nothing runs a second time.
			s, err = Open(p, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			sameValues(t, want, newValues(t, s))
		})
	}
}

// Open takes a database of each release straight to 0024.
func TestMigrationFromEachRelease(t *testing.T) {
	for _, version := range fixtureVersions {
		s, err := Open(fixtureCopy(t, version), fixtureOptions)
		if err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		newValues(t, s)
		if left := cellsWith(t, s.db, "marker-"); len(left) > 0 {
			t.Errorf("%s: markers left in %v", version, left)
		}
		s.Close()
	}
}

// untouched runs fn on a v0.18.0 database, and fails unless its file is then
// the same to the byte, with no WAL that says otherwise.
func untouched(t *testing.T, prepare func(*sql.DB), fn func(path string)) {
	t.Helper()
	p := fixtureCopy(t, "v0_18_0")
	if prepare != nil {
		onFile(t, p, prepare)
	}
	var was map[string]string
	onFile(t, p, func(db *sql.DB) { was = dumpTables(t, db) })
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	fn(p)
	onFile(t, p, func(db *sql.DB) {
		var v int
		if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil || v != 23 {
			t.Errorf("schema version = %d, %v; want 23", v, err)
		}
		for table, now := range dumpTables(t, db) {
			if now != was[table] {
				t.Errorf("%s changed", table)
			}
			delete(was, table)
		}
		for table := range was {
			t.Errorf("%s is gone", table)
		}
	})
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("the database file changed")
	}
}

// dumpTables is each table's definition and rows.
func dumpTables(t testing.TB, db *sql.DB) map[string]string {
	t.Helper()
	out := map[string]string{}
	for table, cols := range tableColumns(t, db) {
		q := make([]string, len(cols))
		for i, c := range cols {
			q[i] = `quote(` + c + `)`
		}
		var rows sql.NullString
		var def string
		if err := db.QueryRow(`SELECT (SELECT sql FROM sqlite_master WHERE name=?), (SELECT group_concat(r, char(10)) FROM (SELECT `+
			strings.Join(q, `||','||`)+` AS r FROM `+table+`))`, table).Scan(&def, &rows); err != nil {
			t.Fatal(err)
		}
		out[table] = def + "\n" + rows.String
	}
	return out
}

func TestMigrationStopsOnABadValue(t *testing.T) {
	for _, c := range []struct {
		name    string
		prepare func(*sql.DB)
		o       Options
		want    []string
		is      error
	}{
		{"a wrong master key", nil, testOptions, nil, ErrWrongMasterKey},
		{"a damaged vault key", func(db *sql.DB) {
			mustExec(t, db, `UPDATE secret_data_keys SET wrapped=zeroblob(60) WHERE org_id='default'`)
		}, fixtureOptions, []string{"secret_data_keys.wrapped", `"default"`}, nil},
		{"a vault key gone", func(db *sql.DB) {
			mustExec(t, db, `DELETE FROM secret_data_keys WHERE org_id='default'`)
		}, fixtureOptions, []string{"secrets.ciphertext", `"default"`, "no vault key"}, nil},
		{"a damaged secret", func(db *sql.DB) {
			mustExec(t, db, `UPDATE secrets SET ciphertext=zeroblob(60) WHERE org_id='default' AND app='galerie' AND name='SESSION_SECRET'`)
		}, fixtureOptions, []string{"secrets.ciphertext", `"default"`, "galerie", "SESSION_SECRET"}, nil},
		{"a secret of another row", func(db *sql.DB) {
			mustExec(t, db, `UPDATE secrets SET ciphertext=(SELECT ciphertext FROM secrets WHERE app='galerie' AND name='SESSION_SECRET') WHERE org_id='default' AND app='blog'`)
		}, fixtureOptions, []string{"secrets.ciphertext", "blog"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var secret string
			untouched(t, func(db *sql.DB) {
				if err := db.QueryRow(`SELECT hex(ciphertext) FROM secrets LIMIT 1`).Scan(&secret); err != nil {
					t.Fatal(err)
				}
				if c.prepare != nil {
					c.prepare(db)
				}
			}, func(p string) {
				s, err := Open(p, c.o)
				if err == nil {
					s.Close()
					t.Fatal("the database opened")
				}
				if c.is != nil && !errors.Is(err, c.is) {
					t.Errorf("err = %v, want %v", err, c.is)
				}
				for _, w := range c.want {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("err = %v, want %q in it", err, w)
					}
				}
				if strings.Contains(err.Error(), "marker-") || strings.Contains(strings.ToUpper(err.Error()), secret[:16]) {
					t.Error("the error holds a value")
				}
			})
		})
	}
}

// A failure at any point of 0024 undoes all of it.
func TestMigrationFailsWhole(t *testing.T) {
	TriggersForTest(t)
	// A trigger stops the step at a table's first row.
	for _, table := range sealedTables() {
		t.Run("at "+table.name, func(t *testing.T) {
			untouched(t, func(db *sql.DB) {
				mustExec(t, db, `CREATE TRIGGER stop_here BEFORE UPDATE ON `+table.name+` BEGIN SELECT RAISE(ABORT,'stopped here'); END`)
			}, func(p string) {
				s, err := Open(p, fixtureOptions)
				if err == nil {
					s.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "stopped here") || !strings.Contains(err.Error(), "encrypt "+table.name) {
					t.Errorf("err = %v", err)
				}
			})
		})
	}
	run := func(t *testing.T, o Options, edit func(*migrationBody), pragma string) error {
		var got error
		untouched(t, nil, func(p string) {
			migs, err := loadMigrations()
			if err != nil {
				t.Fatal(err)
			}
			if edit != nil {
				edit(&migs[encryptMigration-1].body)
			}
			db, err := openDB(p)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			if pragma != "" {
				mustExec(t, db, pragma)
			}
			s := &Store{db: db, q: db}
			got = s.migrate(context.Background(), migs, o)
			if got == nil {
				t.Error("the migration went through")
			}
		})
		return got
	}
	quiet := fixtureOptions.withProgress(nil)
	t.Run("in the SQL before the step", func(t *testing.T) {
		run(t, quiet, func(b *migrationBody) { b.before += "\nSELECT nothing;" }, "")
	})
	t.Run("in the SQL after the step", func(t *testing.T) {
		run(t, quiet, func(b *migrationBody) { b.after += "\nSELECT nothing;" }, "")
	})
	// A check that finds another value than the old one: a trigger moves a
	// row's value after it was encrypted.
	t.Run("in the check", func(t *testing.T) {
		untouched(t, func(db *sql.DB) {
			mustExec(t, db, `CREATE TRIGGER altered AFTER UPDATE ON specs BEGIN UPDATE specs SET raw='altered' WHERE rowid=new.rowid; END`)
		}, func(p string) {
			s, err := Open(p, fixtureOptions)
			if err == nil {
				s.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "check specs") || !strings.Contains(err.Error(), "is not the old one") || strings.Contains(err.Error(), "altered") {
				t.Errorf("err = %v", err)
			}
		})
	})
	// The check opens the keys as they were stored, not as they were made.
	t.Run("in the check, a key stored wrongly", func(t *testing.T) {
		untouched(t, func(db *sql.DB) {
			mustExec(t, db, `CREATE TRIGGER swapped AFTER UPDATE ON specs BEGIN
				UPDATE data_keys SET wrapped=(SELECT wrapped FROM data_keys WHERE purpose='box') WHERE purpose='records'; END`)
		}, func(p string) {
			s, err := Open(p, fixtureOptions)
			if err == nil {
				s.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "the records key") {
				t.Errorf("err = %v", err)
			}
		})
	})
	t.Run("in the check of a keyed hash", func(t *testing.T) {
		untouched(t, func(db *sql.DB) {
			mustExec(t, db, `CREATE TRIGGER altered AFTER UPDATE ON approval_holds WHEN new.request_hash LIKE 'h1.%' BEGIN
				UPDATE approval_holds SET request_hash='h1.another' WHERE rowid=new.rowid; END`)
		}, func(p string) {
			s, err := Open(p, fixtureOptions)
			if err == nil {
				s.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "approval_holds.request_hash") || !strings.Contains(err.Error(), "is not of the old one") {
				t.Errorf("err = %v", err)
			}
		})
	})
	t.Run("on a full disk", func(t *testing.T) {
		// SQLite's own limit gives the error a full disk gives. The pages
		// the migration adds, run out at the first one, part of the way and
		// at the last.
		p := fixtureCopy(t, "v0_18_0")
		pages := func() (n int) {
			onFile(t, p, func(db *sql.DB) {
				if err := db.QueryRow(`PRAGMA page_count`).Scan(&n); err != nil {
					t.Fatal(err)
				}
			})
			return n
		}
		least := pages()
		s, err := Open(p, quiet)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		most := pages()
		if most-least < 8 {
			t.Fatalf("the migration adds %d pages: too few for this test", most-least)
		}
		during := 0
		for k := 0; k < 8; k++ {
			limit := least + k*(most-1-least)/7
			encrypted := int64(0)
			o := fixtureOptions.withProgress(func(_ string, done, _ int64) { encrypted = max(encrypted, done) })
			if err := run(t, o, nil, fmt.Sprintf(`PRAGMA max_page_count=%d`, limit)); err == nil || !strings.Contains(err.Error(), "full") {
				t.Errorf("at %d of %d pages: err = %v, want a full database", limit, most, err)
			}
			if encrypted > 0 {
				during++
			}
		}
		if during == 0 {
			t.Error("no limit stopped the migration after it had encrypted a value")
		}
		t.Logf("%d to %d pages; %d of 8 limits stopped it after it had encrypted a value", least, most, during)
	})
}

// From a release before v0.18.0 a failed 0024 undoes 0023 too. That release
// goes on with the database, and what it writes then is an old text as well.
func TestFailedUpgradeLeavesTheOldRelease(t *testing.T) {
	TriggersForTest(t)
	for _, version := range []string{"v0_15_3", "v0_17_4"} {
		t.Run(version, func(t *testing.T) {
			p := fixtureCopy(t, version)
			onFile(t, p, func(db *sql.DB) {
				mustExec(t, db, `CREATE TRIGGER stop_here BEFORE UPDATE ON specs BEGIN SELECT RAISE(ABORT,'stopped here'); END`)
			})
			hidden := fixtureOptions
			hidden.OldText = func(table, column, text string) string {
				if table == "backup_runs" {
					return "hidden"
				}
				return text
			}
			s, err := Open(p, hidden)
			if err == nil {
				s.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "stopped here") || !strings.Contains(err.Error(), "migration 0024") {
				t.Fatalf("err = %v, want one that names 0024", err)
			}
			onFile(t, p, func(db *sql.DB) {
				var v, tables int
				if err := db.QueryRow(`SELECT (SELECT MAX(version) FROM schema_migrations),
					(SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'notify_%' AND type='table')`).Scan(&v, &tables); err != nil || v != 22 || tables != 0 {
					t.Errorf("schema version %d with %d tables of v0.18.0, %v; want 22 with none", v, tables, err)
				}
				mustExec(t, db, `INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at)
					VALUES('default',7000,'n','galerie','db','local','backup',0,'written after the failure',0,?)`, time.Now().UnixNano())
				mustExec(t, db, `DROP TRIGGER stop_here`)
			})
			s, err = Open(p, hidden)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if got := plainOf(t, s, "backup_runs", "error", "seq=7000"); len(got) != 1 || got[0] != "hidden" {
				t.Errorf("the text written after the failure = %q", got)
			}
		})
	}
}

// killStages are the moments the child of TestMigrationKilled waits at.
var killStages = []string{"migrating start", "migrating end", "checking start", "checking end"}

func TestMigrationKilled(t *testing.T) {
	if p := os.Getenv("SG_MIGRATE_CHILD"); p != "" {
		stage := os.Getenv("SG_MIGRATE_STAGE")
		_, err := Open(p, fixtureOptions.withProgress(func(phase string, done, total int64) {
			if phase+" start" == stage && done == 0 || phase+" end" == stage && done == total {
				fmt.Println("at the stage")
				select {} // until it is killed
			}
		}))
		fmt.Println("the migration ended:", err)
		return
	}
	for _, stage := range killStages {
		t.Run(stage, func(t *testing.T) {
			untouched(t, nil, func(p string) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMigrationKilled$")
				c.Env = append(os.Environ(), "SG_MIGRATE_CHILD="+p, "SG_MIGRATE_STAGE="+stage)
				out, err := c.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				line, err := bufio.NewReader(out).ReadString('\n')
				if err != nil || strings.TrimSpace(line) != "at the stage" {
					t.Errorf("the child said %q, %v", line, err)
				}
				if err := c.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, out)
				c.Wait()
			})
		})
	}
}

func TestMigrationReportsProgress(t *testing.T) {
	var phases []string
	var last [2]int64
	s, err := Open(fixtureCopy(t, "v0_18_0"), fixtureOptions.withProgress(func(phase string, done, total int64) {
		if len(phases) == 0 || phases[len(phases)-1] != phase {
			phases = append(phases, phase)
		}
		last = [2]int64{done, total}
	}))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if !slices.Equal(phases, []string{"migrating", "checking"}) || last[0] != last[1] || last[1] == 0 {
		t.Errorf("phases %v, last %v", phases, last)
	}
}

// A release before 0024 reads no encrypted column as if it were plain.
func TestV018SeesNoColumn(t *testing.T) {
	s := openTest(t)
	for _, c := range SealedColumns {
		if c.Old == "" {
			continue
		}
		_, err := s.db.Exec(`SELECT ` + c.Old + ` FROM ` + c.Table)
		if err == nil || !strings.Contains(err.Error(), "no such column") {
			t.Errorf("%s.%s: %v", c.Table, c.Old, err)
		}
	}
	if _, err := s.db.Exec(`SELECT 1 FROM secret_data_keys`); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Errorf("secret_data_keys: %v", err)
	}
}

// An entry of an organisation that is gone still opens.
func TestDeletedOrgAuditStillReads(t *testing.T) {
	ctx := context.Background()
	// One deleted before 0024.
	p := fixtureCopy(t, "v0_18_0")
	onFile(t, p, func(db *sql.DB) {
		mustExec(t, db, `DELETE FROM orgs WHERE id='default'`)
		mustExec(t, db, `DELETE FROM secrets WHERE org_id='default'`)
		mustExec(t, db, `DELETE FROM secret_data_keys WHERE org_id='default'`)
	})
	s, err := Open(p, fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := plainOf(t, s, "audit", "data", `org_id='default'`); len(got) == 0 {
		t.Error("no entry of the organisation")
	}
	// And one deleted after.
	o, err := s.CreateOrg(ctx, "gone", "Gone")
	if err != nil {
		t.Fatal(err)
	}
	if err := execPlain(s, `INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash) VALUES(?,1,'a','b','c','{"k":1}',?,'','')`,
		o.ID, time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOrg(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if got := plainOf(t, s, "audit", "data", `org_id=?`, o.ID); !slices.Equal(got, []string{`{"k":1}`}) {
		t.Errorf("%d entries", len(got))
	}
}

// With one organisation, a damaged vault key looks like a wrong master key,
// so the error says that it can be either.
func TestOnlyVaultKeyDamaged(t *testing.T) {
	p := fixtureCopy(t, "v0_15_3")
	onFile(t, p, func(db *sql.DB) {
		mustExec(t, db, `DELETE FROM secret_data_keys WHERE org_id<>'default'`)
		mustExec(t, db, `UPDATE secret_data_keys SET wrapped=`+flipLast("wrapped"))
	})
	err := CheckKey(context.Background(), p, fixtureOptions)
	if !errors.Is(err, ErrWrongMasterKey) || !strings.Contains(err.Error(), "or the only vault key is damaged") {
		t.Errorf("err = %v", err)
	}
}

// Rewriting an old text can be slow, and the server is down meanwhile: each
// text is rewritten once, however many rows have it, and the check doesn't do
// it again.
func TestOldTextIsRewrittenOnce(t *testing.T) {
	p := fixtureCopy(t, "v0_17_4")
	onFile(t, p, func(db *sql.DB) {
		for i := range 40 {
			mustExec(t, db, `INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at)
				VALUES('default',?,'galerie',1,'{}','failed',?,'o',1,1)`, fmt.Sprint("d-", i), fmt.Sprint("text ", i%4))
		}
		mustExec(t, db, `INSERT INTO runs(org_id,id,app,service,trigger,actor,image,command,timeout_ns,state,error,created_at)
			VALUES('default','r-0','galerie','web','manual','o','nginx','[]',1,'failed','text 0',1)`)
	})
	calls := map[string]int{}
	o := fixtureOptions
	o.OldText = func(table, column, text string) string {
		calls[table+"."+column+" "+text]++
		return "kept of " + table + " " + text
	}
	s, err := Open(p, o)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for text, n := range calls {
		if n != 1 {
			t.Errorf("%.80s was rewritten %d times", text, n)
		}
	}
	for _, c := range [][3]string{{"deployments", "d-5", "kept of deployments text 1"}, {"deployments", "d-8", "kept of deployments text 0"}, {"runs", "r-0", "kept of runs text 0"}} {
		if got := plainOf(t, s, c[0], "error", "id=?", c[1]); len(got) != 1 || got[0] != c[2] {
			t.Errorf("%s %s = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
