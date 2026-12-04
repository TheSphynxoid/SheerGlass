package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func newLog(t *testing.T) (*Log, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st), st
}

func add(t *testing.T, l *Log, org, action string) Entry {
	t.Helper()
	e, err := l.Append(context.Background(), Entry{OrgID: org, Actor: "owner", Action: action, Target: "app/x", Data: map[string]any{"n": 1, "k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestChainLinks(t *testing.T) {
	l, _ := newLog(t)
	e1 := add(t, l, "default", "spec.put")
	e2 := add(t, l, "default", "deploy.start")
	if e1.Seq != 1 || e2.Seq != 2 {
		t.Fatalf("seqs %d %d", e1.Seq, e2.Seq)
	}
	if e1.PrevHash != "0000000000000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("genesis prev %q", e1.PrevHash)
	}
	if e2.PrevHash != e1.Hash {
		t.Fatal("entry 2 not linked to entry 1")
	}
	o := add(t, l, "other", "spec.put")
	if o.Seq != 1 {
		t.Fatalf("other org seq %d", o.Seq)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 0 {
		t.Fatalf("verify %d %v", bad, err)
	}
	got, err := l.List(context.Background(), "default", Filter{Action: "deploy.start"})
	if err != nil || len(got) != 1 || got[0].Hash != e2.Hash || got[0].Data["k"] != "v" {
		t.Fatalf("list %v %v", got, err)
	}
}

func TestVerifyDetectsEditedEntry(t *testing.T) {
	l, st := newLog(t)
	for i := 0; i < 3; i++ {
		add(t, l, "default", "spec.put")
	}
	if _, err := st.DB().Exec(`UPDATE audit SET data='{"n":2}' WHERE org_id='default' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 2 {
		t.Fatalf("firstBad=%d err=%v", bad, err)
	}
}

func TestVerifyDetectsDeletedEntry(t *testing.T) {
	l, st := newLog(t)
	for i := 0; i < 3; i++ {
		add(t, l, "default", "spec.put")
	}
	if _, err := st.DB().Exec(`DELETE FROM audit WHERE org_id='default' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 2 {
		t.Fatalf("firstBad=%d err=%v", bad, err)
	}
}

func TestConcurrentAppendsStayLinked(t *testing.T) {
	l, _ := newLog(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Append(context.Background(), Entry{OrgID: "default", Actor: "a", Action: "spec.put", Target: "t"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 0 {
		t.Fatalf("firstBad=%d err=%v", bad, err)
	}
	all, _ := l.List(context.Background(), "default", Filter{})
	if len(all) != 50 {
		t.Fatalf("got %d", len(all))
	}
}

func TestInJoinsTx(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := l.In(tx).Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "a.commit"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err = st.Tx(ctx, func(tx *store.Store) error {
		if _, err := l.In(tx).Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "a.rollback"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx err = %v", err)
	}
	all, err := l.List(ctx, "default", Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Action != "a.commit" {
		t.Fatalf("entries = %+v", all)
	}
}

// v1Digest is the digest of entries written before v2.
func v1Digest(t *testing.T, prev string, seq int64, org, actor, action, target, data string, at time.Time) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"seq": seq, "org_id": org, "actor": actor, "action": action,
		"target": target, "data": json.RawMessage(data), "at": at.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	return hex.EncodeToString(sum[:])
}

// insertV1 writes a v1 row with raw SQL, the way an old binary did, and
// returns its hash.
func insertV1(t *testing.T, st *store.Store, prev string, seq int64, actor, target string) string {
	t.Helper()
	at := time.Unix(1700000000+seq, 0)
	h := v1Digest(t, prev, seq, "default", actor, "spec.put", target, `{}`, at)
	if _, err := st.DB().Exec(`INSERT INTO audit(org_id, seq, actor, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?)`,
		"default", seq, actor, "spec.put", target, `{}`, at.UnixNano(), prev, h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestOldChainStillVerifies(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	h := GenesisHash
	for i, a := range []string{"owner", "node:box", "sheerglass"} {
		h = insertV1(t, st, h, int64(i+1), a, "galerie")
	}
	add(t, l, "default", "deploy.start")
	add(t, l, "default", "deploy.done")
	if bad, err := l.Verify(ctx, "default"); err != nil || bad != 0 {
		t.Fatalf("verify %d %v", bad, err)
	}
	es, err := l.List(ctx, "default", Filter{})
	if err != nil || len(es) != 5 {
		t.Fatalf("list %d %v", len(es), err)
	}
	for i, want := range []string{SourceCLI, SourceAgent, SourceSystem, SourceCLI, SourceCLI} {
		if es[i].Source != want {
			t.Errorf("entry %d source %q, want %q", i+1, es[i].Source, want)
		}
		wantVer := DigestV1
		if i >= 3 {
			wantVer = DigestV2
		}
		if es[i].DigestVersion != wantVer {
			t.Errorf("entry %d digest version %d, want %d", i+1, es[i].DigestVersion, wantVer)
		}
	}
}

func TestSourceIsHashed(t *testing.T) {
	l, st := newLog(t)
	e, err := l.Append(WithSource(context.Background(), SourceUI), Entry{OrgID: "default", Actor: "owner", Action: "spec.put", Target: "x"})
	if err != nil || e.Source != SourceUI || e.DigestVersion != DigestV2 {
		t.Fatalf("append %+v %v", e, err)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 0 {
		t.Fatalf("verify before tamper %d %v", bad, err)
	}
	if _, err := st.DB().Exec(`UPDATE audit SET source='cli' WHERE org_id='default' AND seq=1`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 1 {
		t.Fatalf("verify after tamper %d %v", bad, err)
	}
}

func TestDowngradeDetected(t *testing.T) {
	l, st := newLog(t)
	for i := 0; i < 3; i++ {
		add(t, l, "default", "spec.put")
	}
	if _, err := st.DB().Exec(`UPDATE audit SET digest_version=1 WHERE org_id='default' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 2 {
		t.Fatalf("downgrade: %d %v", bad, err)
	}
	// A genuine v1 row (hash valid) after a v2 row is reported as well.
	l2, st2 := newLog(t)
	e := add(t, l2, "default", "spec.put")
	insertV1(t, st2, e.Hash, 2, "owner", "x")
	if bad, err := l2.Verify(context.Background(), "default"); err != nil || bad != 2 {
		t.Fatalf("v1 after v2: %d %v", bad, err)
	}
}

func TestV1RowWithSourceDetected(t *testing.T) {
	l, st := newLog(t)
	insertV1(t, st, GenesisHash, 1, "owner", "x")
	if _, err := st.DB().Exec(`UPDATE audit SET source='ui' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), "default"); err != nil || bad != 1 {
		t.Fatalf("v1 with source: %d %v", bad, err)
	}
}

func TestFilterBySourceAppNewest(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	// A v1 owner row: stored source '' but derived cli.
	h := insertV1(t, st, GenesisHash, 1, "owner", "galerie")
	_ = h
	app := func(source, actor, target string) {
		c := ctx
		if source != "" {
			c = WithSource(ctx, source)
		}
		if _, err := l.Append(c, Entry{OrgID: "default", Actor: actor, Action: "a", Target: target}); err != nil {
			t.Fatal(err)
		}
	}
	app("", "owner", "galerie")                // 2 cli
	app("", "owner", "galerie/SESSION_SECRET") // 3 cli
	app("", "owner", "galerie2")               // 4 cli
	app(SourceUI, "owner", "galerie")          // 5 ui
	app("", "node:box", "box")                 // 6 agent
	app("", "sheerglass", "x_y")               // 7 system
	app("", "sheerglass", "xz/a")              // 8 system

	seqs := func(f Filter) []int64 {
		es, err := l.List(ctx, "default", f)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, e := range es {
			out = append(out, e.Seq)
		}
		return out
	}
	eq := func(name string, got []int64, want ...int64) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	eq("app galerie", seqs(Filter{App: "galerie"}), 1, 2, 3, 5)
	eq("app newest", seqs(Filter{App: "galerie", Newest: true}), 5, 3, 2, 1)
	eq("newest limit", seqs(Filter{Newest: true, Limit: 2}), 8, 7)
	eq("before", seqs(Filter{Newest: true, Before: 6, Limit: 2}), 5, 4)
	eq("cli incl. v1", seqs(Filter{Source: SourceCLI}), 1, 2, 3, 4)
	eq("ui", seqs(Filter{Source: SourceUI}), 5)
	eq("agent", seqs(Filter{Source: SourceAgent}), 6)
	eq("system", seqs(Filter{Source: SourceSystem}), 7, 8)
	eq("like wildcard is literal", seqs(Filter{App: "x_"}))
	eq("percent is literal", seqs(Filter{App: "%"}))
}
