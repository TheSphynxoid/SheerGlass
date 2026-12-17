package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// fivePeriods is a box in its fifth period. o1's log changed in each, o2's in
// the first and the fourth.
func fivePeriods(t *testing.T) box {
	t.Helper()
	b := newBox(t)
	for p := 1; p <= 5; p++ {
		if p > 1 {
			b.move(t)
		}
		b.add(t, "o1", 2) // entries 2p-1 and 2p
		if p == 1 || p == 4 {
			b.add(t, "o2", 1)
		}
	}
	b.intact(t, "five periods", "o1", "o2")
	return b
}

// take makes the attacker the owner of a run of keys of their own: periods 1 to
// n as they were, but with new keys, signatures and log id, and heads as given.
// last is the public key that the last period keeps, if any.
type forgedHead struct {
	org         string
	period, seq int64
}

func (b box) rebuildPeriods(t testing.TB, n int, heads []forgedHead, last ed25519.PublicKey) (*heldKey, store.AuditPeriod) {
	t.Helper()
	ctx := context.Background()
	b.exec(t, `DELETE FROM audit_epochs`)
	b.exec(t, `DELETE FROM audit_heads`)
	var prev store.AuditPeriod
	var by *heldKey
	now := map[string]Head{}
	for i := 1; i <= n; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		k := &heldKey{pub: pub, priv: priv, run: Run{LogID: logID(pub), First: 1}}
		p := store.AuditPeriod{Number: int64(i), Kind: kindNext, PublicKey: pub, Started: decimal(time.Now().UnixNano())}
		if by == nil {
			p.Kind, p.PrevHash, by = kindFirst, make([]byte, sha256.Size), k
		} else {
			k.run = by.run
			p.PrevHash = periodHash(prev)
		}
		if i == n && last != nil {
			p.PublicKey = last
		}
		var list []Head
		for _, org := range []string{platformLog, "o1", "o2"} {
			if h, ok := now[org]; ok {
				list = append(list, h)
			}
		}
		if i == 1 { // the seals' list
			list = []Head{{Org: platformLog, Seq: 1, Hash: b.hashOf(t, platformLog, 1)}}
		}
		p.LogsHash = logsHash(list)
		p.Signature = ed25519.Sign(by.priv, periodText(p))
		k.row = sha256.Sum256(periodText(p))
		must(t, b.st.AddAuditPeriod(ctx, p))
		for _, f := range heads {
			if f.period != p.Number {
				continue
			}
			h := Head{LogID: k.run.LogID, Org: f.org, Seq: f.seq, Hash: b.hashOf(t, f.org, f.seq)}
			now[f.org] = h
			must(t, every(b.st, f.org).PutAuditHead(ctx, store.AuditHead{Period: f.period, Seq: h.Seq, Hash: h.Hash, Signature: ed25519.Sign(k.priv, headText(f.period, h))}))
		}
		prev, by = p, k
	}
	return by, prev
}

// signAgain signs o1's newest entry with the box's present key, as whoever
// controls the server can.
func (b box) signAgain(t testing.TB) {
	t.Helper()
	k, err := b.key()
	must(t, err)
	p, _, err := b.st.AuditPeriod(context.Background(), 0)
	must(t, err)
	seq := b.int(t, `SELECT MAX(seq) FROM audit WHERE org_id='o1'`)
	h := Head{LogID: k.run.LogID, Org: "o1", Seq: seq, Hash: b.hashOf(t, "o1", seq)}
	must(t, every(b.st, "o1").PutAuditHead(context.Background(), store.AuditHead{Period: p.Number, Seq: seq, Hash: h.Hash,
		Signature: ed25519.Sign(k.priv, headText(p.Number, h))}))
}

// Somebody took the whole state folder in period 5, with the master key and the
// present signing key, and wants to change what was logged in period 3.
func TestTakeoverCannotRewriteThePast(t *testing.T) {
	src := fivePeriods(t)
	id := src.checkAll(t).LogID
	changes := map[string]func(es []plain) []plain{
		"changed": func(es []plain) []plain { return changed(es, 4) },
		"cut":     func(es []plain) []plain { return slices.Delete(slices.Clone(es), 4, 5) },
		"added":   func(es []plain) []plain { return slices.Insert(slices.Clone(es), 4, es[0]) },
	}
	wantBroken := func(t *testing.T, c box) {
		t.Helper()
		r := c.forgetful().checkAll(t)
		if len(r.Problems) == 0 {
			t.Errorf("the check finds nothing")
		}
		if r.LogID != id && r.LogID != "" {
			t.Errorf("the log id changed: this is not the attack that the test means")
		}
	}
	for name, change := range changes {
		t.Run(name+" and signed again", func(t *testing.T) {
			c := src.copied(t)
			c.forge(t, "o1", change(c.entries(t, "o1")))
			c.signAgain(t)
			wantBroken(t, c)
		})
		t.Run(name+" with every head signed by the present key", func(t *testing.T) {
			c := src.copied(t)
			c.forge(t, "o1", change(c.entries(t, "o1")))
			k, err := c.key()
			must(t, err)
			for p := int64(3); p <= 5; p++ {
				h := Head{LogID: k.run.LogID, Org: "o1", Seq: 2 * p}
				if name == "cut" {
					h.Seq--
				}
				h.Hash = c.hashOf(t, "o1", h.Seq)
				must(t, every(c.st, "o1").PutAuditHead(context.Background(), store.AuditHead{Period: p, Seq: h.Seq, Hash: h.Hash,
					Signature: ed25519.Sign(k.priv, headText(p, h))}))
			}
			wantBroken(t, c)
		})
	}
	t.Run("the later periods dropped", func(t *testing.T) {
		c := src.copied(t)
		c.forge(t, "o1", changed(c.entries(t, "o1")[:6], 4))
		c.exec(t, `DELETE FROM audit_epochs WHERE epoch>3`)
		c.exec(t, `DELETE FROM audit_heads WHERE epoch>3`)
		wantBroken(t, c)
		// And a fourth one added, signed by the key of the fifth.
		k, err := c.key()
		must(t, err)
		p3, _, err := c.st.AuditPeriod(context.Background(), 3)
		must(t, err)
		p := store.AuditPeriod{Number: 4, Kind: kindNext, PublicKey: k.pub, PrevHash: periodHash(p3), LogsHash: make([]byte, 32), Started: "1"}
		p.Signature = ed25519.Sign(k.priv, periodText(p))
		k.row = sha256.Sum256(periodText(p))
		c.putKey(t, k)
		must(t, c.st.AddAuditPeriod(context.Background(), p))
		wantBroken(t, c)
	})
	t.Run("the public key of period 3 swapped", func(t *testing.T) {
		c := src.copied(t)
		c.forge(t, "o1", changed(c.entries(t, "o1"), 4))
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		c.exec(t, `UPDATE audit_epochs SET public_key=? WHERE epoch=3`, []byte(pub))
		h := Head{LogID: id, Org: "o1", Seq: 6, Hash: c.hashOf(t, "o1", 6)}
		c.exec(t, `UPDATE audit_heads SET hash=?, signature=? WHERE org_id='o1' AND epoch=3`, h.Hash, ed25519.Sign(priv, headText(3, h)))
		c.signAgain(t)
		wantBroken(t, c)
	})
	heads := []forgedHead{{platformLog, 1, 1}, {"o1", 1, 2}, {"o2", 1, 1}, {"o1", 2, 4}, {"o1", 3, 6}, {"o1", 4, 8}, {"o2", 4, 2}, {"o1", 5, 10}}
	t.Run("a whole new history", func(t *testing.T) {
		c := src.copied(t)
		c.forge(t, "o1", changed(c.entries(t, "o1"), 4))
		k, _ := c.rebuildPeriods(t, 5, heads, nil)
		c.putKey(t, k)
		f := c.forgetful()
		f.l.state.loaded, f.l.state.dirty = true, true
		f.keep(t) // they can write that file too
		r := c.forgetful().checkAll(t)
		if r.LogID == id {
			t.Error("the new history has the old log id")
		}
		// The server itself can't tell: only who remembers the log id can.
		if len(r.Problems) != 0 {
			t.Errorf("the forged history has faults, so the test proves too little: %+v", r.Problems)
		}
	})
	t.Run("a break accepted by nobody", func(t *testing.T) {
		c := src.copied(t)
		c.forge(t, "o1", changed(c.entries(t, "o1"), 4))
		must(t, c.acceptFor(context.Background(), "x", "y", false))
		r := c.forgetful().checkAll(t)
		if r.LogID == id || len(r.Breaks) != 1 {
			t.Errorf("CheckAll = %+v, want another log id and the break", r)
		}
	})
	// With the database alone, but every data key: all periods made again, up to
	// the last one, which keeps the server's own public key.
	t.Run("a new history under the server's own key", func(t *testing.T) {
		c := src.copied(t)
		c.forge(t, "o1", changed(c.entries(t, "o1"), 4))
		k, err := c.key()
		must(t, err)
		h := slices.Clone(heads)
		h[7].period = 4 // nothing of the fifth, which it can't sign
		h = slices.Delete(h, 5, 6)
		c.rebuildPeriods(t, 5, h, k.pub)
		r := c.forgetful().checkAll(t)
		if !slices.ContainsFunc(r.Problems, func(p Problem) bool { return p.Reason == ReasonOtherKey }) {
			t.Errorf("CheckAll = %+v, want %q", r.Problems, ReasonOtherKey)
		}
		for _, p := range r.Problems {
			if p.Reason != ReasonOtherKey {
				t.Errorf("the forged history has other faults, so the test proves too little: %+v", p)
			}
		}
		if err := c.reopened(t).l.MoveKey(context.Background()); !errors.Is(err, ErrNoKey) {
			t.Errorf("MoveKey = %v; the server must not sign over it", err)
		}
	})
}

// putKey makes k the box's signing key.
func (b box) putKey(t testing.TB, k *heldKey) {
	t.Helper()
	raw, err := FileSigner(b.dir, storetest.Master).(*fileSigner).encode(k)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(b.dir, KeyFile), raw, 0o600))
}

// The flaw of journald's sealing: a log cut back to an earlier seal, and
// continued with the present key, with everything else valid.
func TestCutAndContinueIsSeen(t *testing.T) {
	b := fivePeriods(t)
	b.exec(t, `DELETE FROM audit WHERE org_id='o1' AND seq>6`)
	b.exec(t, `DELETE FROM audit_heads WHERE org_id='o1' AND epoch>3`)
	must(t, os.Remove(filepath.Join(b.dir, HeadsFile))) // which would tell
	b = b.reopened(t)
	b.add(t, "o1", 2) // the server signs them: to the append the log looks right
	if r := b.verify(t, "o1"); r.SignedTo != 8 {
		t.Fatalf("Verify = %+v: the entries after the cut are not signed, so this is another attack", r)
	}
	b.broken(t, "cut and continued", "o1", ReasonLogs)
	if r := b.verify(t, "o1"); r.FirstBad > 7 {
		t.Errorf("Verify = %+v, want the first entry after the cut or before", r)
	}
	// The key signs no list over it.
	if err := b.l.MoveKey(context.Background()); !errors.Is(err, errHeadsChanged) {
		t.Errorf("MoveKey = %v", err)
	}
	if n := b.int(t, `SELECT MAX(epoch) FROM audit_epochs`); n != 5 {
		t.Errorf("the key moved to period %d", n)
	}
}

// Heads made to fit, without their signature: the key signs no list of them.
func TestMoveSignsNoChangedHead(t *testing.T) {
	for what, set := range map[string]string{
		"a head of this period":       `UPDATE audit_heads SET seq=seq-1, hash=(SELECT hash FROM audit WHERE org_id='o1' AND seq=9) WHERE org_id='o1' AND epoch=5`,
		"a head of an earlier period": `UPDATE audit_heads SET hash=(SELECT hash FROM audit WHERE org_id='o2' AND seq=1) WHERE org_id='o2' AND epoch=4`,
		"a head deleted":              `DELETE FROM audit_heads WHERE org_id='o2'`,
		"a head of nobody's":          `INSERT INTO audit_heads SELECT 'o3', epoch, seq, hash, signature FROM audit_heads WHERE org_id='o2' AND epoch=4`,
	} {
		b := fivePeriods(t)
		b.exec(t, set)
		b = b.reopened(t)
		if err := b.l.MoveKey(context.Background()); !errors.Is(err, errHeadsChanged) {
			t.Errorf("%s: MoveKey = %v", what, err)
		}
	}
	// In the first period, the seals take the place of the last list.
	b := openBox(t, t.TempDir())
	insertV3(t, b.st, GenesisHash, 1, "x")
	must(t, b.l.Start(context.Background()))
	b.exec(t, `DELETE FROM audit`)
	b.exec(t, `DELETE FROM audit_heads`)
	if err := b.l.MoveKey(context.Background()); !errors.Is(err, errHeadsChanged) {
		t.Errorf("a sealed log deleted: MoveKey = %v", err)
	}
}

func TestEveryPeriodFieldIsChecked(t *testing.T) {
	src := fivePeriods(t)
	other := make([]byte, 64)
	for what, sets := range map[string][]string{
		"number":    {`UPDATE audit_epochs SET epoch=7 WHERE epoch=5`, `UPDATE audit_heads SET epoch=7 WHERE epoch=5`},
		"kind":      {`UPDATE audit_epochs SET kind='accepted' WHERE epoch=3`},
		"kind back": {`UPDATE audit_epochs SET kind='first' WHERE epoch=3`},
		"first":     {`UPDATE audit_epochs SET kind='accepted' WHERE epoch=1`},
		"key":       {`UPDATE audit_epochs SET public_key=(SELECT public_key FROM audit_epochs WHERE epoch=2) WHERE epoch=3`},
		"previous":  {`UPDATE audit_epochs SET prev_hash=(SELECT prev_hash FROM audit_epochs WHERE epoch=2) WHERE epoch=3`},
		"list":      {`UPDATE audit_epochs SET logs_hash=(SELECT logs_hash FROM audit_epochs WHERE epoch=2) WHERE epoch=3`},
		"signature": {`UPDATE audit_epochs SET signature=(SELECT signature FROM audit_epochs WHERE epoch=2) WHERE epoch=3`},
		"start":     {`UPDATE audit_epochs SET started_at=started_at+1 WHERE epoch=3`},
		"missing":   {`DELETE FROM audit_epochs WHERE epoch=3`},
		"missing, the later ones moved up": {`DELETE FROM audit_epochs WHERE epoch=3`, `UPDATE audit_epochs SET epoch=3 WHERE epoch=4`,
			`UPDATE audit_epochs SET epoch=4 WHERE epoch=5`},
		"repeated": {`UPDATE audit_epochs SET (kind,public_key,prev_hash,logs_hash,signature,started_at)=
			(SELECT kind,public_key,prev_hash,logs_hash,signature,started_at FROM audit_epochs WHERE epoch=2) WHERE epoch=3`},
		"two swapped":              {`UPDATE audit_epochs SET epoch=99 WHERE epoch=3`, `UPDATE audit_epochs SET epoch=3 WHERE epoch=2`, `UPDATE audit_epochs SET epoch=2 WHERE epoch=99`},
		"the last signature":       {`UPDATE audit_epochs SET signature=x'` + fmt.Sprintf("%x", other) + `' WHERE epoch=5`},
		"the last key":             {`UPDATE audit_epochs SET public_key=x'` + fmt.Sprintf("%x", other[:32]) + `' WHERE epoch=5`},
		"the last one missing":     {`DELETE FROM audit_epochs WHERE epoch=5`, `DELETE FROM audit_heads WHERE epoch=5`, `DELETE FROM audit WHERE org_id='o1' AND seq>8`},
		"text for a key":           {`UPDATE audit_epochs SET public_key='` + strings.Repeat("k", 32) + `' WHERE epoch=3`},
		"text for a time":          {`UPDATE audit_epochs SET started_at='noon' WHERE epoch=3`},
		"every period":             {`DELETE FROM audit_epochs`},
		"every period and head":    {`DELETE FROM audit_epochs`, `DELETE FROM audit_heads`},
		"a head under each period": {`UPDATE audit_heads SET seq=seq+1 WHERE org_id='o1' AND epoch=3`},
	} {
		c := src.copied(t)
		for _, q := range sets {
			c.exec(t, q)
		}
		all := []string{ReasonPeriods, ReasonLogs, ReasonOtherKey, ReasonNeverSigned, ReasonSignature, ReasonUnsigned}
		c.broken(t, what, "o1", all...)
		// Work goes on over all of it.
		c = c.forgetful()
		c.add(t, "o1", 1)
		if err := c.l.MoveKey(context.Background()); err == nil && len(c.checkAll(t).Problems) == 0 {
			t.Errorf("%s: the key moved over it, and the check says intact", what)
		}
	}
}

func TestOlderDatabasePutBack(t *testing.T) {
	b := fivePeriods(t)
	old := b.copied(t)
	b.add(t, "o1", 2)
	same := b.copied(t) // the key file of the same period, but fewer entries in old
	copyKey := func(from, to box) {
		raw, err := os.ReadFile(filepath.Join(from.dir, KeyFile))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(to.dir, KeyFile), raw, 0o600))
	}
	copyKey(same, old)
	// From the same period the server does NOT see it: two entries are gone.
	// Only a head that another machine remembers shows that.
	if r := old.forgetful().checkAll(t); len(r.Problems) != 0 {
		t.Errorf("an older database of the same period: %+v. If the server can see it now, say so in docs/install.md", r.Problems)
	}
	// From an earlier one it does, alone.
	b.move(t)
	copyKey(b, old)
	c := old.reopened(t)
	c.broken(t, "an older database", "o1", ReasonOtherKey)
	if err := c.l.Start(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Errorf("Start = %v", err)
	}
	c.add(t, "o1", 1)
	c.broken(t, "and an entry", "o1", ReasonOtherKey, ReasonUnsigned)
	// Nothing was erased: with its own database, the key fits again.
	copyKey(c, b)
	b.reopened(t).intact(t, "its own database", "o1", "o2")
}

// Stopped after each file operation and each statement, every change of the key
// leaves one key that fits the database, and a log that checks out.
func TestMoveKilledAnywhere(t *testing.T) {
	steps := []string{"next written", "period added", "committed", "old erased", "renamed", "heads written"}
	for _, op := range []string{"start", "move", "accept"} {
		for _, step := range steps {
			t.Run(op+", "+step, func(t *testing.T) {
				dir := t.TempDir()
				b := openBox(t, dir)
				if op == "start" {
					insertV3(t, b.st, GenesisHash, 1, "x")
				} else {
					must(t, b.l.Start(context.Background()))
					b.add(t, "default", 2)
				}
				if op == "accept" {
					b.exec(t, `UPDATE audit SET actor='mallory' WHERE org_id='default' AND seq=1`)
				}
				b.st.Close()
				out, _ := helper(t, "kill "+op+" "+step, dir).CombinedOutput()
				if !strings.Contains(string(out), "killed between "+step) {
					t.Fatalf("the process was not stopped there:\n%s", out)
				}
				committed := slices.Index(steps, step) >= 2
				b = b.reopened(t)
				// Another command writes first, as box-token may.
				if op != "start" || committed {
					b.add(t, "default", 1)
				}
				must(t, b.reopened(t).l.Start(context.Background()))
				b.add(t, "default", 1)
				if op == "accept" && !committed {
					if r := b.checkAll(t); len(r.Problems) != 1 || len(r.Breaks) != 0 {
						t.Errorf("a break that was not accepted yet: %+v", r)
					}
					must(t, operation(b, op))
				}
				b.reopened(t).intact(t, "after it", "default")
				if r := b.checkAll(t); (op == "accept") != (len(r.Breaks) == 1) {
					t.Errorf("breaks: %+v", r.Breaks)
				}
				if _, err := os.Stat(filepath.Join(dir, NextKeyFile)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is left: %v", NextKeyFile, err)
				}
			})
		}
	}
	// Stopped twice: the first time only audit.key.next fits the database, and
	// the second time another one was about to take its place.
	for _, step := range []string{"next written", "period added"} {
		dir := t.TempDir()
		b := openBox(t, dir)
		must(t, b.l.Start(context.Background()))
		b.add(t, "o1", 1)
		for _, at := range []string{"old erased", step} {
			if out, _ := helper(t, "kill move "+at, dir).CombinedOutput(); !strings.Contains(string(out), "killed between "+at) {
				t.Fatalf("the process was not stopped there:\n%s", out)
			}
		}
		b = b.forgetful()
		must(t, b.l.Start(context.Background()))
		b.add(t, "o1", 1)
		b.forgetful().intact(t, "stopped twice", "o1")
	}
	// A file cut short, as a power cut leaves one.
	b := newBox(t)
	b.add(t, "o1", 1)
	must(t, os.WriteFile(filepath.Join(b.dir, NextKeyFile), []byte("SGAK"), 0o600))
	c := b.reopened(t)
	must(t, c.l.Start(context.Background()))
	c.intact(t, "half a next key", "o1")
}

// What the database commits before the old key is erased survives a power cut.
func TestMoveIsDurable(t *testing.T) {
	b := newBox(t)
	ctx := context.Background()
	level := func(q store.Querier) (n int) {
		must(t, q.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&n))
		return n
	}
	before := level(store.Unscoped(b.st, "look"))
	must(t, b.st.DurableTx(ctx, func(tx *store.Store) error {
		if n := level(store.Unscoped(tx, "look")); n != 2 {
			t.Errorf("synchronous is %d in the transaction, want 2 (FULL)", n)
		}
		return nil
	}))
	if n := level(store.Unscoped(b.st, "look")); n != before {
		t.Errorf("synchronous is %d after it, and was %d", n, before)
	}
	if err := b.st.Tx(ctx, func(tx *store.Store) error { return b.l.In(tx).MoveKey(ctx) }); err == nil {
		t.Error("the key moved inside another transaction, which may yet be rolled back")
	}
}

// A check that runs while the key moves finds nothing wrong, in the server's own
// process and in another one's.
func TestCheckWhileTheKeyMoves(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 3)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	logs := []*Log{b.l}
	if runtime.GOOS != "windows" { // which renames over no file that another process reads
		logs = append(logs, b.reopened(t).l)
	}
	for _, l := range logs {
		wg.Go(func() {
			for ctx.Err() == nil {
				if r, err := l.CheckAll(context.Background(), 0); err != nil || len(r.Problems) > 0 {
					t.Errorf("CheckAll = %+v, %v", r, err)
					return
				}
			}
		})
	}
	defer wg.Wait()
	defer cancel()
	for range 40 {
		b.add(t, "o1", 1)
		b.move(t)
	}
}

func TestOldKeyIsGone(t *testing.T) {
	b := newBox(t)
	k, err := b.key()
	must(t, err)
	seed := bytes.Clone(k.priv.Seed())
	raw, err := os.ReadFile(filepath.Join(b.dir, KeyFile))
	must(t, err)
	var held *os.File
	if runtime.GOOS != "windows" { // which renames over no open file
		held, err = os.Open(filepath.Join(b.dir, KeyFile))
		must(t, err)
		defer held.Close()
	}
	b.move(t)
	files, err := os.ReadDir(b.dir)
	must(t, err)
	for _, f := range files {
		now, err := os.ReadFile(filepath.Join(b.dir, f.Name()))
		must(t, err)
		if bytes.Contains(now, raw[keyHeadSize:]) || bytes.Contains(now, seed) {
			t.Errorf("%s still holds the old key", f.Name())
		}
	}
	if held != nil {
		now, err := io.ReadAll(held)
		must(t, err)
		if len(now) != len(raw) || bytes.Contains(now, raw[keyHeadSize:keyHeadSize+40]) {
			t.Error("the old file still holds the old key")
		}
	}
	if got := b.l.signer.(*fileSigner).held().priv.Seed(); bytes.Equal(got, seed) {
		t.Error("the old key is still the one in memory")
	}
	next, err := b.key()
	must(t, err)
	if bytes.Equal(next.pub, k.pub) || next.run != k.run {
		t.Errorf("the key after the move: %v, %+v", next.pub, next.run)
	}
}

func TestClockDoesNotMatter(t *testing.T) {
	defer func() { timeNow = time.Now }()
	b := newBox(t)
	ctx := context.Background()
	for i, at := range []time.Time{time.Now(), time.Now().AddDate(-1, 0, 0), time.Now().AddDate(5, 0, 0), time.Unix(0, 1), time.Now()} {
		timeNow = func() time.Time { return at }
		for range 2 {
			if _, err := b.l.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "a", At: at}); err != nil {
				t.Fatal(err)
			}
		}
		b.move(t)
		b.intact(t, fmt.Sprintf("clock %d", i), "o1")
	}
}

func TestIdleServerMovesDaily(t *testing.T) {
	b := newBox(t)
	b.move(t) // the first period has the platform's seal in it
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.l.KeepMoving(ctx, clk, nil) }()
	period := func() int64 { return b.int(t, `SELECT MAX(epoch) FROM audit_epochs`) }
	wait := func(times int) {
		for range times {
			clk.BlockUntil(1)
			clk.Advance(15 * time.Minute)
		}
		clk.BlockUntil(1)
	}
	wait(95)
	if p := period(); p != 2 {
		t.Errorf("after 23:45 without an entry: period %d, want 2", p)
	}
	wait(1)
	if p := period(); p != 3 {
		t.Errorf("after a day: period %d, want 3", p)
	}
	b.add(t, "o1", 1)
	wait(1)
	if p := period(); p != 4 {
		t.Errorf("15 minutes after an entry: period %d, want 4", p)
	}
	wait(95)
	if p := period(); p != 4 {
		t.Errorf("idle again: period %d, want 4", p)
	}
	wait(1)
	if p := period(); p != 5 {
		t.Errorf("a day later: period %d, want 5", p)
	}
	cancel()
	<-done
	b.intact(t, "after it", "o1")
}

// While there is no key yet, the proof says when the first one is about to be
// made, so that a reader can say "not signed yet, until about then"; once it is
// made, the proof has its log id, and no such time.
func TestProofSaysWhenTheFirstKeyComes(t *testing.T) {
	b := openBox(t, t.TempDir())
	b.add(t, "o1", 2)
	ctx := context.Background()
	sc := b.st.For(store.NewScope("o1", store.AppSet{All: true}))
	proof := func() Proof {
		t.Helper()
		p, err := b.l.Proof(ctx, sc, 0, 10, false)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := proof(); p.LogID != "" || !p.SignsAt.IsZero() || p.Seq != 2 {
		t.Fatalf("before the loop: %+v", p)
	}
	start := time.Date(2026, 12, 17, 17, 35, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); b.l.KeepMoving(lctx, clk, nil) }()
	clk.BlockUntil(1)
	if p := proof(); p.LogID != "" || !p.SignsAt.Equal(start.Add(moveEvery)) {
		t.Errorf("no key yet: log id %q, signs at %v", p.LogID, p.SignsAt)
	}
	clk.Advance(moveEvery)
	clk.BlockUntil(1)
	if p := proof(); p.LogID == "" || !p.SignsAt.IsZero() {
		t.Errorf("signed: log id %q, signs at %v", p.LogID, p.SignsAt)
	}
	cancel()
	<-done
}
