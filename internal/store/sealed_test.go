package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// openFixture is the migrated v0.18.0 fixture, which has a row in every table
// with an encrypted column.
func openFixture(t *testing.T) *Store {
	t.Helper()
	s, err := Open(fixtureCopy(t, "v0_18_0"), fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// flipLast is an expression: the BLOB in column with its last byte changed.
func flipLast(column string) string {
	return fmt.Sprintf(`CAST(substr(%[1]s,1,length(%[1]s)-1)||CASE WHEN substr(%[1]s,-1)=x'00' THEN x'01' ELSE x'00' END AS BLOB)`, column)
}

func TestSchemaRefusesPlaintext(t *testing.T) {
	s := openFixture(t)
	cols := tableColumns(t, s.db)
	for _, c := range SealedColumns {
		for _, v := range []string{`'plain text'`, `CAST('plain text that is longer than any header is' AS BLOB)`, `''`, `x''`, `1`} {
			res, err := s.db.Exec(`UPDATE ` + c.Table + ` SET ` + c.New + `=` + v)
			if err == nil {
				n, _ := res.RowsAffected()
				t.Errorf("%s.%s takes %s by UPDATE (%d rows)", c.Table, c.New, v, n)
			} else if !strings.Contains(err.Error(), "CHECK") {
				t.Errorf("%s.%s by UPDATE: %v", c.Table, c.New, err)
			}
			sel := slices.Clone(cols[c.Table])
			sel[slices.Index(sel, c.New)] = v
			_, err = s.db.Exec(`INSERT INTO ` + c.Table + `(` + strings.Join(cols[c.Table], ",") + `) SELECT ` + strings.Join(sel, ",") + ` FROM ` + c.Table + ` LIMIT 1`)
			if err == nil || !strings.Contains(err.Error(), "CHECK") {
				t.Errorf("%s.%s takes %s by INSERT: %v", c.Table, c.New, v, err)
			}
		}
	}
}

func TestSchemaTakesLaterFormats(t *testing.T) {
	s := openFixture(t)
	long := strings.Repeat("00", 40)
	for _, c := range SealedColumns {
		for v, ok := range map[string]bool{
			"NULL": true, "x'534701" + long + "'": true, "x'534702" + long + "'": true, "x'53471f" + long + "'": true,
			"x'534700" + long + "'": false, "x'534720" + long + "'": false, "x'5347'": false, "x'53470100'": false,
			"CAST(x'534701" + long + "' AS TEXT)": false,
		} {
			if _, err := s.db.Exec(`UPDATE ` + c.Table + ` SET ` + c.New + `=` + v); (err == nil) != ok {
				t.Errorf("%s.%s takes %.16s: %v, want %v", c.Table, c.New, v, err == nil, ok)
			}
		}
	}
}

func TestWrappedKeyCannotBeRelabelled(t *testing.T) {
	ctx := context.Background()
	for name, q := range map[string][]string{
		"another id":           {`UPDATE data_keys SET id='0011223344556677' WHERE org_id='default' AND purpose='records'`},
		"another organisation": {`DELETE FROM data_keys WHERE org_id='acme' AND purpose='records'`, `UPDATE data_keys SET org_id='acme' WHERE org_id='default' AND purpose='records'`},
		"another purpose":      {`DELETE FROM data_keys WHERE org_id='default' AND purpose='records'`, `UPDATE data_keys SET purpose='records' WHERE org_id='default' AND purpose='vault'`},
		"swapped": {`CREATE TEMP TABLE w AS SELECT org_id, wrapped FROM data_keys WHERE purpose='records'`,
			`UPDATE data_keys SET wrapped=(SELECT wrapped FROM w WHERE w.org_id<>data_keys.org_id) WHERE purpose='records'`},
	} {
		t.Run(name, func(t *testing.T) {
			p := fixtureCopy(t, "v0_18_0")
			onFile(t, p, func(db *sql.DB) {
				// A name for acme's id, which is random.
				mustExec(t, db, `UPDATE orgs SET id='acme' WHERE id<>'default'`)
				mustExec(t, db, `DELETE FROM secrets WHERE org_id<>'default'`)
				mustExec(t, db, `DELETE FROM secret_data_keys WHERE org_id<>'default'`)
			})
			s, err := Open(p, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			s.db.SetMaxOpenConns(1)
			mustExec(t, s.db, `DELETE FROM data_keys WHERE org_id NOT IN ('','default','acme')`)
			for _, q := range q {
				mustExec(t, s.db, q)
			}
			// As a new server sees it: nothing opened yet.
			if s.ring, err = newKeyring(fixtureOptions); err != nil {
				t.Fatal(err)
			}
			orgs := []string{"default", "acme"}
			if name == "another purpose" || name == "another id" {
				orgs = orgs[:1]
			} else if name == "another organisation" {
				orgs = orgs[1:]
			}
			for _, org := range orgs {
				err := s.Tx(ctx, func(tx *Store) error {
					_, err := tx.activeKey(ctx, org, purposeRecords)
					return err
				})
				if !errors.Is(err, atrest.ErrCannotOpen) {
					t.Errorf("%s: err = %v, want ErrCannotOpen", org, err)
				}
			}
			s.Close()
		})
	}
}

func TestStartNeedsTheHashKey(t *testing.T) {
	for _, purpose := range []string{purposeHash, purposeBox} {
		for name, c := range map[string]struct {
			q    string
			want string
		}{
			"missing": {`DELETE FROM data_keys WHERE purpose=?`, "is missing from the database"},
			"damaged": {`UPDATE data_keys SET wrapped=` + flipLast("wrapped") + ` WHERE purpose=?`, "cannot be opened"},
		} {
			t.Run(purpose+" "+name, func(t *testing.T) {
				p := filepath.Join(t.TempDir(), "state.db")
				s, err := Open(p, testOptions)
				if err != nil {
					t.Fatal(err)
				}
				mustExec(t, s.db, c.q, purpose)
				// What an open would change: an organisation without a prefix.
				mustExec(t, s.db, `INSERT INTO orgs(id,slug,name,created_at) VALUES('o','o','o',1)`)
				s.Close()
				var was map[string]string
				onFile(t, p, func(db *sql.DB) { was = dumpTables(t, db) })
				s, err = Open(p, testOptions)
				if err == nil {
					s.Close()
					t.Fatal("the database opened")
				}
				if !strings.Contains(err.Error(), "the "+purpose+" key") || !strings.Contains(err.Error(), c.want) || errors.Is(err, ErrWrongMasterKey) {
					t.Errorf("err = %v", err)
				}
				if _, err := OpenCurrent(context.Background(), p, testOptions); err == nil {
					t.Error("OpenCurrent opened it")
				}
				onFile(t, p, func(db *sql.DB) {
					for table, now := range dumpTables(t, db) {
						if now != was[table] {
							t.Errorf("%s changed", table)
						}
					}
				})
			})
		}
	}
}

// A wrong master key applies no migration of an older database, not even
// those before 0024.
func TestWrongMasterKeyMigratesNothing(t *testing.T) {
	for _, version := range fixtureVersions {
		p := fixtureCopy(t, version)
		before, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := Open(p, testOptions); !errors.Is(err, ErrWrongMasterKey) {
			if err == nil {
				s.Close()
			}
			t.Errorf("%s: %v", version, err)
		}
		after, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("%s: the database changed", version)
		}
	}
}

// A wrong master key is refused by every way in, before anything changes.
func TestWrongMasterKeyChangesNothing(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `INSERT INTO orgs(id,slug,name,created_at) VALUES('o','o','o',1)`)
	s.Close()
	if s, err := Open(p, fixtureOptions); !errors.Is(err, ErrWrongMasterKey) {
		if err == nil {
			s.Close()
		}
		t.Errorf("Open: %v", err)
	}
	if _, err := OpenCurrent(ctx, p, fixtureOptions); !errors.Is(err, ErrWrongMasterKey) {
		t.Errorf("OpenCurrent: %v", err)
	}
	if err := CheckKey(ctx, p, fixtureOptions); !errors.Is(err, ErrWrongMasterKey) {
		t.Errorf("CheckKey: %v", err)
	}
	if err := CheckKey(ctx, p, testOptions); err != nil {
		t.Errorf("CheckKey with the right key: %v", err)
	}
	onFile(t, p, func(db *sql.DB) {
		var prefix string
		if err := db.QueryRow(`SELECT COALESCE(prefix,'') FROM orgs WHERE id='o'`).Scan(&prefix); err != nil || prefix != "" {
			t.Errorf("the organisation has a prefix now (%v)", err)
		}
	})
}

func TestRowKeyText(t *testing.T) {
	a, err := RowKey("web", 7)
	if err != nil {
		t.Fatal(err)
	}
	b, err := RowKey("web", int64(7))
	if err != nil || !slices.Equal(a, b) || !slices.Equal(a, []string{"web", "7"}) {
		t.Errorf("RowKey = %q and %q, %v", a, b, err)
	}
	defer func() {
		if recover() == nil {
			t.Error("a bool is taken as a key")
		}
	}()
	RowKey(true)
}

// TestRowKeysSpelledOnce: outside the store's own two files nobody builds an
// atrest.Place, but for the audit log's signing key, which is a file and in no
// column, and the row given to Seal and Unseal comes from RowKey.
func TestRowKeysSpelledOnce(t *testing.T) {
	places := map[string]bool{"internal/store/sealed.go": true, "internal/store/keyring.go": true, "internal/audit/signer.go": true}
	rowArg := map[string]int{"Seal": 3, "SealBox": 3, "Unseal": 3, "UnsealBox": 3}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	built, calls := 0, 0
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "atrest") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fromRowKey := map[string]bool{}
			isRowKey := func(e ast.Expr) bool {
				c, ok := e.(*ast.CallExpr)
				if !ok {
					return false
				}
				switch f := c.Fun.(type) {
				case *ast.Ident:
					return f.Name == "RowKey"
				case *ast.SelectorExpr:
					return f.Sel.Name == "RowKey"
				}
				return false
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					if len(n.Lhs) > 0 && len(n.Rhs) == 1 {
						if id, ok := n.Lhs[0].(*ast.Ident); ok {
							if isRowKey(n.Rhs[0]) {
								fromRowKey[id.Name] = true
							} else if fromRowKey[id.Name] {
								t.Errorf("%s: %s is a row's key and then something else", fset.Position(n.Pos()), id.Name)
							}
						}
					}
				case *ast.CompositeLit:
					if s, ok := n.Type.(*ast.SelectorExpr); ok && s.Sel.Name == "Place" {
						built++
						if !places[rel] {
							t.Errorf("%s builds an atrest.Place: use the handle's Seal and Unseal", fset.Position(n.Pos()))
						}
					}
				}
				return true
			})
			if strings.HasPrefix(rel, "internal/store/") && !strings.Contains(rel, "storetest") {
				continue // place and sealText take the row from RowKey
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				s, ok := c.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				i, ok := rowArg[s.Sel.Name]
				if !ok || len(c.Args) < 5 {
					return true // another package's Seal
				}
				if len(c.Args) == 6 {
					i++ // a node handle's names the organisation first
				}
				calls++
				if id, ok := c.Args[i].(*ast.Ident); !ok || !fromRowKey[id.Name] {
					t.Errorf("%s: the row given to %s is not store.RowKey's", fset.Position(c.Pos()), s.Sel.Name)
				}
				return true
			})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if built == 0 || calls == 0 {
		t.Errorf("found %d places and %d calls: this test looks in the wrong place", built, calls)
	}
}

func TestSealNeedsATransaction(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	row, _ := RowKey("k")
	if _, err := scopeAll(s, "o").Seal(ctx, "settings", "value_enc", row, []byte("v")); !errors.Is(err, ErrNotInTx) {
		t.Errorf("Seal: %v", err)
	}
	if _, err := s.SealBox(ctx, "node_reports", "body_enc", row, []byte("v")); !errors.Is(err, ErrNotInTx) {
		t.Errorf("SealBox: %v", err)
	}
	if err := s.Tx(ctx, func(tx *Store) error {
		_, err := scopeAll(tx, "o").Seal(ctx, "settings", "value_enc", row, []byte("v"))
		return err
	}); err != nil {
		t.Error(err)
	}
}

func TestSealedIsBound(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	row, _ := RowKey("r1")
	other, _ := RowKey("r2")
	var v, empty atrest.Sealed
	if err := s.Tx(ctx, func(tx *Store) error {
		var err error
		if v, err = scopeAll(tx, "o1").Seal(ctx, "runs", "output_enc", row, []byte("text")); err != nil {
			return err
		}
		// o2 has its key.
		_, err = scopeAll(tx, "o2").Seal(ctx, "runs", "output_enc", row, []byte("text"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b, err := scopeAll(s, "o1").Unseal(ctx, "runs", "output_enc", row, v)
	if err != nil || !bytes.Equal(b, []byte("text")) {
		t.Fatalf("Unseal: %v", err)
	}
	for name, fn := range map[string]func() ([]byte, error){
		"another row":          func() ([]byte, error) { return scopeAll(s, "o1").Unseal(ctx, "runs", "output_enc", other, v) },
		"another column":       func() ([]byte, error) { return scopeAll(s, "o1").Unseal(ctx, "runs", "error_enc", row, v) },
		"another table":        func() ([]byte, error) { return scopeAll(s, "o1").Unseal(ctx, "deployments", "error_enc", row, v) },
		"another organisation": func() ([]byte, error) { return scopeAll(s, "o2").Unseal(ctx, "runs", "output_enc", row, v) },
		"the box":              func() ([]byte, error) { return s.UnsealBox(ctx, "cleanup_runs", "error_enc", row, v) },
		"a NULL that is required": func() ([]byte, error) {
			return scopeAll(s, "o1").Unseal(ctx, "runs", "command_enc", row, empty)
		},
	} {
		if b, err := fn(); !errors.Is(err, atrest.ErrCannotOpen) || b != nil {
			t.Errorf("%s: %d bytes, %v; want ErrCannotOpen", name, len(b), err)
		}
	}
	// The key itself is refused for another organisation or purpose.
	id, _ := v.KeyID()
	for _, c := range [][2]string{{"o2", purposeRecords}, {"o1", purposeVault}, {"", purposeBox}} {
		if _, err := s.keyByID(ctx, id, c[0], c[1]); !errors.Is(err, atrest.ErrCannotOpen) {
			t.Errorf("the key as the %s key of %q: %v", c[1], c[0], err)
		}
	}
	if b, err := scopeAll(s, "o1").Unseal(ctx, "runs", "output_enc", row, empty); err != nil || b != nil {
		t.Errorf("a NULL that is an empty text: %v", err)
	}
}

// An app-scoped handle neither seals nor opens another app's value.
func TestSealKeepsToTheHandlesApps(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ids := seedScoped(t, s)
	one := NewScope("o1", AppSet{IDs: []string{ids["a"]}})
	row, _ := RowKey("b", 1)
	var v atrest.Sealed
	if err := s.db.QueryRow(`SELECT raw_enc FROM specs WHERE org_id='o1' AND app='b'`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if b, err := s.For(one).Unseal(ctx, "specs", "raw_enc", row, v); !errors.Is(err, ErrOutOfScope) || b != nil {
		t.Errorf("Unseal of another app's: %v", err)
	}
	if err := s.Tx(ctx, func(tx *Store) error {
		_, err := tx.For(one).Seal(ctx, "specs", "raw_enc", row, []byte("x"))
		return err
	}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("Seal for another app: %v", err)
	}
}

// The hourly clean-up deletes by an index, for it holds the write lock.
func TestNotifySweepUsesAnIndex(t *testing.T) {
	s := openTest(t)
	for _, c := range [][3]string{{"notify_events", "at", "notify_events_at"}, {"notify_inbox", "at", "notify_inbox_at"},
		{"notify_deliveries", "created_at", "notify_deliveries_created"}} {
		rows, err := s.db.Query(`EXPLAIN QUERY PLAN DELETE FROM ` + c[0] + ` WHERE org_id='o' AND ` + c[1] + `<5`)
		if err != nil {
			t.Fatal(err)
		}
		var plan string
		for rows.Next() {
			var a, b, n int
			var d string
			if err := rows.Scan(&a, &b, &n, &d); err != nil {
				t.Fatal(err)
			}
			plan += d + "\n"
		}
		rows.Close()
		if !strings.Contains(plan, "INDEX "+c[2]+" (org_id=? AND "+c[1]+"<?)") {
			t.Errorf("%s: %s", c[0], plan)
		}
	}
}

// rewrap wraps every key of the database again with next, as a rotation of
// the master key does before it puts the new one in place.
func rewrap(t *testing.T, s *Store, next []byte) {
	t.Helper()
	m, err := atrest.MasterKey(next)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.Query(`SELECT id, org_id, purpose, wrapped FROM data_keys`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type row struct {
		id      string
		wrapped atrest.Sealed
	}
	var out []row
	for rows.Next() {
		var id, org, purpose string
		var w atrest.Sealed
		if err := rows.Scan(&id, &org, &purpose, &w); err != nil {
			t.Fatal(err)
		}
		key, err := atrest.ParseKeyID(id)
		if err != nil {
			t.Fatal(err)
		}
		p, err := wrappedPlace(key, org, purpose)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := s.ring.masters[0].Open(p, w)
		if err != nil {
			t.Fatal(err)
		}
		if w, err = m.Seal(p, secret); err != nil {
			t.Fatal(err)
		}
		out = append(out, row{id, w})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		mustExec(t, s.db, `UPDATE data_keys SET wrapped=? WHERE id=?`, r.wrapped, r.id)
	}
}

// A new key is wrapped by the master key the database's keys are under now,
// not by the one that is about to be thrown away.
func TestNewKeyUsesTheCurrentMaster(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	next := fixtureOptions.Master
	rewrap(t, s, next)

	newOrg := func(s *Store, id string) error {
		_, err := s.EnsureOrg(ctx, id)
		if err != nil {
			return err
		}
		return s.Tx(ctx, func(tx *Store) error {
			_, err := tx.activeKey(ctx, id, purposeRecords)
			return err
		})
	}
	// A server that has only the old key makes none.
	if err := newOrg(s, "o1"); !errors.Is(err, ErrWrongMasterKey) {
		t.Errorf("with the old key alone: %v", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM data_keys WHERE org_id='o1'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d keys stored for o1, %v", n, err)
	}
	// One that stopped between the two steps has both.
	both, err := Open(p, Options{Master: testOptions.Master, MasterNext: next})
	if err != nil {
		t.Fatal(err)
	}
	defer both.Close()
	if err := newOrg(both, "o2"); err != nil {
		t.Fatal(err)
	}
	after, err := Open(p, Options{Master: next})
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	if err := newOrg(after, "o2"); err != nil {
		t.Errorf("after the rotation o2's key doesn't open: %v", err)
	}
}

// Nor is one whose row was altered, so that it isn't found under its own
// organisation or purpose.
func TestAlteredKeyRowIsNotReplaced(t *testing.T) {
	ctx := context.Background()
	for _, purpose := range []string{purposeRecords, purposeVault} {
		for name, alter := range map[string]string{
			"the organisation": `UPDATE data_keys SET org_id='defaulu' WHERE org_id='default' AND purpose=?`,
			"the purpose":      `UPDATE data_keys SET purpose='box' WHERE org_id='default' AND purpose=?`,
		} {
			t.Run(purpose+", "+name, func(t *testing.T) {
				s := openFixture(t)
				mustExec(t, s.db, alter, purpose)
				ring, err := newKeyring(fixtureOptions)
				if err != nil {
					t.Fatal(err)
				}
				s.ring = ring
				err = s.Tx(ctx, func(tx *Store) error {
					_, err := tx.activeKey(ctx, "default", purpose)
					return err
				})
				if err == nil || !strings.Contains(err.Error(), keyName("default", purpose)) {
					t.Errorf("a new key was made: %v", err)
				}
			})
		}
	}
}

// A lost key isn't replaced while values still need it: a new one would hide
// the loss, and stop the old row from being put back.
func TestLostKeyIsNotReplaced(t *testing.T) {
	ctx := context.Background()
	s := openFixture(t)
	s.db.SetMaxOpenConns(1)
	mustExec(t, s.db, `CREATE TEMP TABLE lost AS SELECT * FROM data_keys WHERE org_id='default'`)
	mustExec(t, s.db, `DELETE FROM data_keys WHERE org_id='default'`)
	ring, err := newKeyring(fixtureOptions)
	if err != nil {
		t.Fatal(err)
	}
	s.ring = ring
	for _, purpose := range []string{purposeRecords, purposeVault} {
		err := s.Tx(ctx, func(tx *Store) error {
			_, err := tx.activeKey(ctx, "default", purpose)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), keyName("default", purpose)) || !strings.Contains(err.Error(), "missing") {
			t.Errorf("%s: %v", purpose, err)
		}
	}
	mustExec(t, s.db, `INSERT INTO data_keys SELECT * FROM lost`)
	if _, _, err := scopeAll(s, "default").LatestSpec(ctx, "galerie"); err != nil {
		t.Errorf("with the keys back: %v", err)
	}
}
