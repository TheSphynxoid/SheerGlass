package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// A deployment whose text can't be opened goes on, and the text stays as it
// is: what is shown in its place is never stored.
func TestDamagedDeploymentTextStaysAsItIs(t *testing.T) {
	ctx := context.Background()
	s := seedRehome(t)
	sc := scopeAll(s, "o1")
	ds, err := sc.Deployments(ctx, "shop")
	if err != nil || len(ds) == 0 {
		t.Fatal(ds, err)
	}
	d := ds[0]
	d.Error, d.Warnings = "why", []string{"careful"}
	if err := sc.PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	cells := func() (e, w []byte) {
		if err := s.db.QueryRow(`SELECT error_enc, warnings_enc FROM deployments WHERE id=?`, d.ID).Scan(&e, &w); err != nil {
			t.Fatal(err)
		}
		return e, w
	}
	mustExec(t, s.db, `UPDATE deployments SET error_enc=`+flipLast("error_enc")+`, warnings_enc=`+flipLast("warnings_enc")+` WHERE id=?`, d.ID)
	e0, w0 := cells()
	got, err := sc.Deployment(ctx, d.ID)
	if err != nil || got.Error != Unreadable || !slices.Equal(got.Warnings, []string{Unreadable}) {
		t.Fatalf("%q %q, %v", got.Error, got.Warnings, err)
	}
	got.State = "done"
	if err := sc.PutDeployment(ctx, got); err != nil {
		t.Fatal(err)
	}
	if e, w := cells(); !bytes.Equal(e, e0) || !bytes.Equal(w, w0) {
		t.Error("the damaged text was replaced")
	}
	got.Error, got.Warnings = "another", nil
	if err := sc.PutDeployment(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got, err = sc.Deployment(ctx, d.ID); err != nil || got.State != "done" || got.Error != "another" || got.Warnings != nil {
		t.Errorf("a new text: %+v, %v", got, err)
	}
}

// TestDamagedValueIsNeverWrittenBack damages a value and runs each path of
// the store that reads a value and writes it again: the path fails, and the
// cell stays as it is, for someone to put the row back from a backup.
// internal/api has the same test for its own paths.
func TestDamagedValueIsNeverWrittenBack(t *testing.T) {
	ctx := context.Background()
	s := seedRehome(t)
	for _, q := range []string{
		`UPDATE runs SET pending_env='{"A":"1"}', output='out', output_len=3, error='e' WHERE org_id='o1' AND app='shop'`,
		`UPDATE backup_runs SET error='e' WHERE org_id='o1' AND app='shop'`,
		`UPDATE imports SET error='e', result='{}' WHERE org_id='o1' AND app='shop'`,
	} {
		if err := execPlain(s, q); err != nil {
			t.Fatal(err)
		}
	}
	type writer struct {
		name, table, column, where string
		run                        func(tx *Store) error
	}
	rehome := func(to, newName string) func(tx *Store) error {
		return func(tx *Store) error {
			_, err := RehomeApp(ctx, scopeAll(tx, "o1"), scopeAll(tx, to), "shop", newName, rehomeCut, rawSecrets{})
			return err
		}
	}
	var writers []writer
	for _, c := range SealedColumns {
		if !slices.Contains(append([]string{"backup_runs", "secrets"}, rehomeByName...), c.Table) {
			continue
		}
		where := `org_id='o1' AND app='shop'`
		writers = append(writers, writer{"move", c.Table, c.New, where, rehome("o2", "x9")})
		if slices.Contains(c.Row, "app") {
			writers = append(writers, writer{"rename", c.Table, c.New, where, rehome("o1", "x9")})
		}
	}
	var run, node string
	if err := s.db.QueryRow(`SELECT id, node_id FROM runs WHERE org_id='o1' AND app='shop'`).Scan(&run, &node); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `INSERT INTO node_grants(node_id,org_id,created_at,created_by) VALUES(?,'o1',1,'x')`, node)
	writers = append(writers,
		writer{"RewriteSpecs", "specs", "raw_enc", `org_id='o1' AND app='shop'`, func(tx *Store) error {
			return scopeAll(tx, "o1").RewriteSpecs(ctx, "shop", func(raw []byte) ([]byte, error) { return append(raw, ' '), nil })
		}},
		writer{"AppendRunOutput", "runs", "output_enc", `id='` + run + `'`, func(tx *Store) error {
			var n int64
			if err := tx.q.QueryRowContext(ctx, `SELECT output_len FROM runs WHERE id=?`, run).Scan(&n); err != nil {
				return err
			}
			_, err := tx.ForNode(node).AppendRunOutput(ctx, run, n, []byte("more"))
			return err
		}})

	undo := errors.New("undo")
	for _, w := range writers {
		t.Run(fmt.Sprintf("%s %s.%s", w.name, w.table, w.column), func(t *testing.T) {
			// Undamaged, it works: the failure below is the damage's.
			if err := s.Tx(ctx, func(tx *Store) error {
				if err := w.run(tx); err != nil {
					return err
				}
				return undo
			}); !errors.Is(err, undo) {
				t.Fatalf("undamaged: %v", err)
			}
			var id int64
			var was, damaged, now []byte
			if err := s.db.QueryRow(`SELECT rowid, `+w.column+` FROM `+w.table+` WHERE `+w.where+` AND `+w.column+` IS NOT NULL LIMIT 1`).Scan(&id, &was); err != nil {
				t.Fatalf("no value to damage: %v", err)
			}
			mustExec(t, s.db, `UPDATE `+w.table+` SET `+w.column+`=`+flipLast(w.column)+` WHERE rowid=?`, id)
			defer mustExec(t, s.db, `UPDATE `+w.table+` SET `+w.column+`=? WHERE rowid=?`, was, id)
			cell := `SELECT ` + w.column + ` FROM ` + w.table + ` WHERE rowid=?`
			if err := s.db.QueryRow(cell, id).Scan(&damaged); err != nil || bytes.Equal(damaged, was) {
				t.Fatalf("not damaged: %v", err)
			}
			if err := s.Tx(ctx, w.run); !errors.Is(err, atrest.ErrCannotOpen) {
				t.Errorf("err = %v, want ErrCannotOpen", err)
			}
			if err := s.db.QueryRow(cell, id).Scan(&now); err != nil || !bytes.Equal(now, damaged) {
				t.Errorf("the damaged cell changed (%v)", err)
			}
		})
	}
}
