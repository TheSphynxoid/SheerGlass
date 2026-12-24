package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A lost key and a broken log have one way out: a person accepts it. The trace
// stays, and a later change is seen again.
func TestAcceptKeepsTheBreakVisible(t *testing.T) {
	ctx := context.Background()
	b := fivePeriods(t)
	before := b.checkAll(t)
	if _, err := b.l.Accept(ctx, Acceptance{By: "vera", Reason: "nothing happened", Seen: before.Fingerprint()}); !errors.Is(err, ErrIntact) {
		t.Fatalf("an intact log: Accept = %v", err)
	}
	// Both at once: an entry changed, a log cut, and the key lost.
	b.exec(t, `UPDATE audit SET actor='mallory' WHERE org_id='o1' AND seq=4`)
	b.exec(t, `DELETE FROM audit WHERE org_id='o2' AND seq=2`)
	must(t, os.Remove(filepath.Join(b.dir, KeyFile)))
	b = b.forgetful()
	b.add(t, "o1", 2) // not signed
	for _, who := range [][2]string{{"", "why"}, {"vera", " "}} {
		if _, err := b.l.Accept(ctx, Acceptance{By: who[0], Reason: who[1], Seen: b.checkAll(t).Fingerprint()}); err == nil {
			t.Errorf("Accept takes %q", who)
		}
	}
	must(t, b.acceptFor(ctx, "vera", "the disk broke", false))
	b.add(t, "o1", 1)
	b.add(t, "o2", 1)
	b.add(t, "o3", 1)
	b.move(t)
	b.add(t, "o1", 1)
	b = b.forgetful()
	b.intact(t, "accepted", "o1", "o2", "o3", platformLog)
	after := b.checkAll(t)
	if after.LogID == before.LogID || !isHash(after.LogID) {
		t.Errorf("the log id was %s and is %s", before.LogID, after.LogID)
	}
	if len(after.Breaks) != 1 || after.Breaks[0].By != "vera" || after.Breaks[0].Reason != "the disk broke" || after.Breaks[0].At.IsZero() {
		t.Errorf("breaks: %+v", after.Breaks)
	}
	if r := b.verify(t, "o1"); r.OldTo != 12 || r.SignedTo != 15 {
		t.Errorf("Verify = %+v, want the seal at 13", r)
	}
	es, err := b.l.List(ctx, every(b.st, platformLog), Filter{Action: AcceptAction})
	if err != nil || len(es) != 1 || es[0].Actor != "vera" || es[0].Data["old_log_id"] != before.LogID || len(es[0].Data["problems"].([]any)) < 3 {
		t.Errorf("the platform's log: %+v, %v", es, err)
	}

	// What changes after it, before or after the seal, is seen.
	for what, c := range map[string]struct{ org, sql, reason string }{
		"the same entry again":      {"o1", `UPDATE audit SET actor='nobody' WHERE org_id='o1' AND seq=4`, ReasonChanged},
		"an old entry":              {"o1", `UPDATE audit SET target='x' WHERE org_id='o1' AND seq=1`, ReasonChanged},
		"an old entry gone":         {"o1", `DELETE FROM audit WHERE org_id='o1' AND seq=2`, ReasonChanged},
		"the seal":                  {"o1", `UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=13`, ReasonAltered},
		"a new entry":               {"o1", `UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=14`, ReasonAltered},
		"the newest one gone":       {"o1", `DELETE FROM audit WHERE org_id='o1' AND seq=15`, ReasonMissing},
		"a period before the break": {"o1", `UPDATE audit_epochs SET started_at=1 WHERE epoch=2`, ReasonPeriods},
		"who accepted it":           {platformLog, `UPDATE audit SET actor='x' WHERE action='` + AcceptAction + `'`, ReasonAltered},
	} {
		d := b.copied(t)
		d.exec(t, c.sql)
		d.broken(t, what, c.org, c.reason)
	}
	// And can be accepted again; both breaks stay.
	b.exec(t, `UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=14`)
	must(t, b.acceptFor(ctx, "omar", "again", false))
	b.intact(t, "accepted twice", "o1", "o2", "o3")
	if r := b.checkAll(t); len(r.Breaks) != 2 || r.Breaks[0].By != "vera" || r.Breaks[1].By != "omar" || r.LogID == after.LogID {
		t.Errorf("after the second: %+v", r)
	}
	// Its entry gone, the break is still named.
	b.exec(t, `DELETE FROM audit WHERE org_id=?`, platformLog)
	if r := b.checkAll(t); len(r.Breaks) != 2 || r.Breaks[0].By != "" || r.Breaks[0].At.IsZero() || len(r.Problems) == 0 {
		t.Errorf("without the platform's log: %+v", r)
	}
}

// A database from before the signatures, put back on a box that has a key, is
// accepted too: that is how a rollback and a second upgrade end.
func TestAcceptADatabaseWithoutPeriods(t *testing.T) {
	ctx := context.Background()
	b := newBox(t)
	must(t, b.st.Close())
	must(t, os.Remove(filepath.Join(b.dir, "state.db")))
	b = b.reopened(t)
	insertV3(t, b.st, insertV3(t, b.st, GenesisHash, 1, "x"), 2, "x")
	if err := b.l.Start(ctx); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Start = %v", err)
	}
	b.add(t, "default", 1)
	must(t, b.acceptFor(ctx, "vera", "rolled back to v0.18.0 and upgraded again", false))
	b.add(t, "default", 1)
	b.intact(t, "accepted", "default")
	must(t, b.l.Start(ctx))
	b.intact(t, "the next start", "default")
}

// A check from a later period reads what was written since, and no more.
func TestCheckFromAPeriod(t *testing.T) {
	b := fivePeriods(t)
	for what, c := range map[string]struct {
		sql  string
		seen []int64 // the periods from which it is seen
	}{
		"nothing":          {`SELECT 1`, nil},
		"in period 2":      {`UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=3`, []int64{0, 1, 2}},
		"in period 5":      {`UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=9`, []int64{0, 1, 2, 3, 4, 5, 99}},
		"the head of 4":    {`UPDATE audit_heads SET signature=(SELECT signature FROM audit_heads WHERE org_id='o1' AND epoch=1) WHERE org_id='o1' AND epoch=4`, nil}, // the list that the fifth signed covers the head
		"the hash of 4":    {`UPDATE audit_heads SET hash=(SELECT hash FROM audit WHERE org_id='o1' AND seq=1) WHERE org_id='o1' AND epoch=4`, []int64{0, 1, 2, 3, 4, 5, 99}},
		"the newest added": {`INSERT INTO audit SELECT org_id, 11, actor, source, digest_version, action, target, app_id, data_enc, at, prev_hash, hash, old_hashes_enc FROM audit WHERE org_id='o1' AND seq=10`, nil},
	} {
		d := b.copied(t)
		if what == "the newest added" {
			var cols string
			must(t, store.Unscoped(d.st, "look").QueryRowContext(context.Background(), `SELECT group_concat(CASE name WHEN 'seq' THEN '11' ELSE name END) FROM pragma_table_info('audit')`).Scan(&cols))
			c.sql, c.seen = `INSERT INTO audit SELECT `+cols+` FROM audit WHERE org_id='o1' AND seq=10`, []int64{0, 1, 2, 3, 4, 5, 99}
		}
		d.exec(t, c.sql)
		for _, from := range []int64{0, 1, 2, 3, 4, 5, 99} {
			r, err := d.forgetful().l.CheckAll(context.Background(), from)
			must(t, err)
			if (len(r.Problems) > 0) != slices.Contains(c.seen, from) {
				t.Errorf("%s, from period %d: %+v", what, from, r.Problems)
			}
		}
	}
}

// A damaged row stops no entry and no check. What can't be read is named.
func TestDamagedRowsStopNothing(t *testing.T) {
	src := fivePeriods(t)
	for what, sql := range map[string]string{
		"a number that is text":      `UPDATE audit SET seq='x' WHERE org_id='o1' AND seq=10`,
		"an older one":               `UPDATE audit SET seq='x' WHERE org_id='o1' AND seq=3`,
		"a time that is text":        `UPDATE audit SET at='noon' WHERE org_id='o1' AND seq=10`,
		"a version that is text":     `UPDATE audit SET digest_version='four' WHERE org_id='o1' AND seq=10`,
		"an unknown version":         `UPDATE audit SET digest_version=9 WHERE org_id='o1' AND seq=10`,
		"a hash that is none":        `UPDATE audit SET hash='x' WHERE org_id='o1' AND seq=10`,
		"no hash":                    `UPDATE audit SET hash='', prev_hash='' WHERE org_id='o1' AND seq=10`,
		"hashes that don't open":     `UPDATE audit SET old_hashes_enc=data_enc WHERE org_id='o1' AND seq=10`,
		"data that doesn't open":     `UPDATE audit SET data_enc=(SELECT data_enc FROM audit WHERE org_id='o1' AND seq=1) WHERE org_id='o1' AND seq=10`,
		"a head with text":           `UPDATE audit_heads SET seq='x', hash=x'00', epoch='y' WHERE org_id='o1' AND epoch=5`,
		"a signature of text":        `UPDATE audit_heads SET signature=printf('%064d', 1) WHERE org_id='o1'`,
		"a head's period in the sky": `UPDATE audit_heads SET epoch=9000000000000000000 WHERE org_id='o1' AND epoch=5`,
	} {
		d := src.copied(t)
		d.exec(t, sql)
		d = d.forgetful()
		n := d.int(t, `SELECT COUNT(*) FROM audit WHERE org_id='o1'`)
		logged(t, func() {
			d.add(t, "o1", 2)
			d.add(t, "o2", 1)
		})
		if got := d.int(t, `SELECT COUNT(*) FROM audit WHERE org_id='o1'`); got != n+2 {
			t.Errorf("%s: %d entries, want %d", what, got, n+2)
		}
		if r := d.verify(t, "o1"); r.FirstBad == 0 {
			t.Errorf("%s: Verify says intact", what)
		}
		if r := d.checkAll(t); !slices.ContainsFunc(r.Problems, func(p Problem) bool { return p.Org == "o1" }) {
			t.Errorf("%s: CheckAll = %+v", what, r.Problems)
		}
		if es, err := d.l.List(context.Background(), every(d.st, "o1"), Filter{}); err != nil || len(es) != int(n)+2 {
			t.Errorf("%s: %d entries listed, %v", what, len(es), err)
		}
		// o2 is as it was, and its new entry signed.
		if r := d.verify(t, "o2"); r.SignedTo != 3 {
			t.Errorf("%s: o2's log: %+v", what, r)
		}
		// Accepted, it is over, whatever the damage.
		must(t, d.acceptFor(context.Background(), "vera", what, false))
		d.add(t, "o1", 1)
		d.forgetful().intact(t, what+", accepted", "o1", "o2")
	}
}

// The walk goes in batches. Entries written meanwhile are not its business.
func TestLongLog(t *testing.T) {
	b := newBox(t)
	ctx := context.Background()
	must(t, b.st.Tx(ctx, func(tx *store.Store) error {
		in := b.l.In(tx)
		for range 2*walkBatch + 1 {
			if _, err := in.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "a"}); err != nil {
				return err
			}
		}
		return nil
	}))
	b.intact(t, "two batches and one", "o1")
	if r := b.verify(t, "o1"); r.SignedTo != 2*walkBatch+1 {
		t.Errorf("Verify = %+v", r)
	}
	c, err := b.l.newCheck(ctx, 0)
	must(t, err)
	b.add(t, "o1", 1)
	must(t, c.walkAll(ctx))
	if p, ok := c.of("o1").first(); ok {
		t.Errorf("an entry written during the check: %+v", p)
	}
	for _, seq := range []int64{walkBatch, walkBatch + 1} {
		b.exec(t, `UPDATE audit SET actor='x' WHERE seq=?`, seq)
	}
	if r := b.checkAll(t); len(r.Problems) != 1 || r.Problems[0] != (Problem{"o1", walkBatch, walkBatch + 1, ReasonAltered}) {
		t.Errorf("at the edge of a batch: %+v", r.Problems)
	}
}
