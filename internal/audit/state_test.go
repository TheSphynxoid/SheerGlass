package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// What each finding is called, for the log it is in, for another log, and for
// the box, and which logs have findings of their own.
func TestStates(t *testing.T) {
	src := fivePeriods(t)
	dropPeriod := func(b box) {
		b.exec(t, `DELETE FROM audit_epochs WHERE epoch=5`)
		b.exec(t, `DELETE FROM audit_heads WHERE epoch=5`)
	}
	for what, c := range map[string]struct {
		spoil          func(b box)
		o1, other, all State
		orgs           []string
	}{
		"nothing":            {func(b box) {}, Intact, Intact, Intact, nil},
		"an entry changed":   {func(b box) { b.exec(t, `UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=3`) }, Broken, Intact, Broken, []string{"o1"}},
		"the newest cut off": {func(b box) { b.exec(t, `DELETE FROM audit WHERE org_id='o1' AND seq>8`) }, Broken, Intact, Broken, []string{"o1"}},
		"an entry that can't be opened": {func(b box) {
			// Never left as it was, also where the last byte is 00 already.
			b.exec(t, `UPDATE audit SET data_enc=CAST(substr(data_enc,1,length(data_enc)-1)||
				CASE WHEN substr(data_enc,-1)=x'00' THEN x'02' ELSE x'00' END AS BLOB) WHERE org_id='o1' AND seq=3`)
		}, Unknown, Intact, Unknown, []string{"o1"}},
		"the key lost, and entries since":         {func(b box) { must(t, os.Remove(filepath.Join(b.dir, KeyFile))); b.forgetful().add(t, "o1", 2) }, Unknown, Unknown, Unknown, nil},
		"another period's key, and entries since": {func(b box) { dropPeriod(b); b.forgetful().add(t, "o1", 2) }, Unknown, Unknown, Broken, nil},
		"the list of logs":                        {func(b box) { b.exec(t, `DELETE FROM audit_heads WHERE org_id='o2' AND epoch=1`) }, Unknown, Unknown, Broken, nil},
		"a trigger, and entries since":            {func(b box) { b.exec(t, `CREATE TRIGGER a AFTER INSERT ON runs BEGIN SELECT 1; END`); b.add(t, "o1", 1) }, Unknown, Unknown, Broken, nil},
		"false entries":                           {func(b box) { es := b.entries(t, "o1"); b.forge(t, "o1", append(es, es[0])) }, Broken, Intact, Broken, []string{"o1"}},
	} {
		t.Run(what, func(t *testing.T) {
			b := src.copied(t)
			logged(t, func() { c.spoil(b) })
			b = b.forgetful()
			all := b.checkAll(t)
			if o1, o2 := b.verify(t, "o1").State, b.verify(t, "o2").State; o1 != c.o1 || o2 != c.other || all.State() != c.all {
				t.Errorf("o1 is %s, o2 %s, the box %s; want %s, %s, %s (%+v)", o1, o2, all.State(), c.o1, c.other, c.all, all.Problems)
			}
			if !slices.Equal(all.Orgs(), c.orgs) {
				t.Errorf("findings in %q, want %q", all.Orgs(), c.orgs)
			}
		})
	}
}

// One break keeps its name while entries are written after it, so that nobody
// is told of it again; another break has another name. Its fingerprint, which a
// person accepts, doesn't change because work goes on either.
func TestABreakKeepsItsName(t *testing.T) {
	src := fivePeriods(t)
	for what, spoil := range map[string]string{
		"an entry changed":       `UPDATE audit SET actor='x' WHERE org_id='o1' AND seq=5`,
		"the newest cut off":     `DELETE FROM audit WHERE org_id='o1' AND seq>8`,
		"the head changed":       `UPDATE audit_heads SET signature=zeroblob(64) WHERE org_id='o1' AND epoch=5`,
		"a number that is text":  `UPDATE audit SET seq='x' WHERE org_id='o1' AND seq=10`,
		"an entry far above all": `UPDATE audit SET seq=9000 WHERE org_id='o1' AND seq=10`,
	} {
		t.Run(what, func(t *testing.T) {
			b := src.copied(t)
			b.exec(t, spoil)
			b = b.forgetful()
			name := Same(b.checkAll(t).Findings("o1"))
			for range 5 {
				logged(t, func() { b.add(t, "o1", 1) })
				if now := b.checkAll(t).Findings("o1"); Same(now) != name {
					t.Errorf("another name after an entry: %+v", now)
				}
			}
			seen := b.checkAll(t).Fingerprint()
			logged(t, func() { b.add(t, "o1", 2); b.add(t, "o2", 1) })
			if b.checkAll(t).Fingerprint() != seen {
				t.Error("entries written meanwhile changed the fingerprint")
			}
			b.exec(t, `UPDATE audit SET actor='y' WHERE org_id='o1' AND seq=2`)
			now := b.checkAll(t)
			if Same(now.Findings("o1")) == name || now.Fingerprint() == seen {
				t.Error("another break has the same name")
			}
			// It wasn't shown to the person, so nothing is accepted.
			if _, err := b.l.Accept(context.Background(), Acceptance{By: "vera", Reason: "why", Seen: seen}); !errors.Is(err, ErrOtherProblems) {
				t.Errorf("Accept = %v, want ErrOtherProblems", err)
			}
			if r := b.checkAll(t); len(r.Breaks) != 0 {
				t.Errorf("accepted all the same: %+v", r.Breaks)
			}
		})
	}
}

// Every 15 minutes the newest part is checked, also when the key can't move,
// and once a day more.
func TestKeepMovingChecks(t *testing.T) {
	b := newBox(t)
	clk := clock.NewFake(time.Unix(0, 0))
	ctx, cancel := context.WithCancel(context.Background())
	type call struct {
		from  int64
		daily bool
	}
	calls, done := make(chan call, 1), make(chan struct{})
	go func() {
		defer close(done)
		b.l.KeepMoving(ctx, clk, func(_ context.Context, from int64, daily bool) { calls <- call{from, daily} })
	}()
	tick := func() call {
		clk.BlockUntil(1)
		clk.Advance(15 * time.Minute)
		return <-calls
	}
	if c := tick(); c.from != 1 || c.daily { // the period that this move ended
		t.Errorf("the first check: %+v", c)
	}
	b.add(t, "o1", 1)
	b.exec(t, `DELETE FROM audit_heads`)
	logged(t, func() {
		for i := 2; i <= 97; i++ {
			if c := tick(); c.from != 2 || c.daily != (i == 96) {
				t.Fatalf("check %d: %+v", i, c)
			}
		}
	})
	cancel()
	<-done
}

// A check reads in batches and holds nothing between them.
func TestCheckHoldsUpNoWrite(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", walkBatch+walkBatch/2)
	written := 0
	betweenBatches = func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := b.l.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "during"}); err != nil {
			t.Errorf("an entry during the check: %v", err)
		}
		written++
	}
	defer func() { betweenBatches = func() {} }()
	if r := b.checkAll(t); len(r.Problems) != 0 || written < 2 {
		t.Errorf("%+v, after %d batches", r.Problems, written)
	}
}
