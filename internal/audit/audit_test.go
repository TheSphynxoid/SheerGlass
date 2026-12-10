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

// every is a handle on every app of org.
func every(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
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
	l, st := newLog(t)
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
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 0 {
		t.Fatalf("verify %d %v", bad, err)
	}
	got, err := l.List(context.Background(), every(st, "default"), Filter{Action: "deploy.start"})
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
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 2 {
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
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 2 {
		t.Fatalf("firstBad=%d err=%v", bad, err)
	}
}

func TestConcurrentAppendsStayLinked(t *testing.T) {
	l, st := newLog(t)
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
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 0 {
		t.Fatalf("firstBad=%d err=%v", bad, err)
	}
	all, _ := l.List(context.Background(), every(st, "default"), Filter{})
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
	all, err := l.List(ctx, every(st, "default"), Filter{})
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
	if bad, err := l.Verify(ctx, every(st, "default")); err != nil || bad != 0 {
		t.Fatalf("verify %d %v", bad, err)
	}
	es, err := l.List(ctx, every(st, "default"), Filter{})
	if err != nil || len(es) != 5 {
		t.Fatalf("list %d %v", len(es), err)
	}
	for i, want := range []string{SourceCLI, SourceAgent, SourceSystem, SourceCLI, SourceCLI} {
		if es[i].Source != want {
			t.Errorf("entry %d source %q, want %q", i+1, es[i].Source, want)
		}
		wantVer := DigestV1
		if i >= 3 {
			wantVer = DigestV3
		}
		if es[i].DigestVersion != wantVer {
			t.Errorf("entry %d digest version %d, want %d", i+1, es[i].DigestVersion, wantVer)
		}
	}
}

func TestSourceIsHashed(t *testing.T) {
	l, st := newLog(t)
	e, err := l.Append(WithSource(context.Background(), SourceUI), Entry{OrgID: "default", Actor: "owner", Action: "spec.put", Target: "x"})
	if err != nil || e.Source != SourceUI || e.DigestVersion != DigestV3 {
		t.Fatalf("append %+v %v", e, err)
	}
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 0 {
		t.Fatalf("verify before tamper %d %v", bad, err)
	}
	if _, err := st.DB().Exec(`UPDATE audit SET source='cli' WHERE org_id='default' AND seq=1`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 1 {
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
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 2 {
		t.Fatalf("downgrade: %d %v", bad, err)
	}
	// A genuine v1 row (hash valid) after a v2 row is reported as well.
	l2, st2 := newLog(t)
	e := add(t, l2, "default", "spec.put")
	insertV1(t, st2, e.Hash, 2, "owner", "x")
	if bad, err := l2.Verify(context.Background(), every(st2, "default")); err != nil || bad != 2 {
		t.Fatalf("v1 after v2: %d %v", bad, err)
	}
}

func TestV1RowWithSourceDetected(t *testing.T) {
	l, st := newLog(t)
	insertV1(t, st, GenesisHash, 1, "owner", "x")
	if _, err := st.DB().Exec(`UPDATE audit SET source='ui' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if bad, err := l.Verify(context.Background(), every(st, "default")); err != nil || bad != 1 {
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
		es, err := l.List(ctx, every(st, "default"), f)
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

// insertV2 writes a v2 row with raw SQL, the way v0.14 did (no app_id),
// and returns its hash.
func insertV2(t *testing.T, st *store.Store, prev string, seq int64, target string) string {
	t.Helper()
	at := time.Unix(1700000000+seq, 0)
	h, err := digest(DigestV2, prev, seq, "default", "owner", SourceCLI, "spec.put", target, "", `{}`, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"default", seq, "owner", SourceCLI, DigestV2, "spec.put", target, `{}`, at.UnixNano(), prev, h); err != nil {
		t.Fatal(err)
	}
	return h
}

// A v3 entry carries its app's id, and the digest covers it: an edited
// app_id is reported, and so is an app_id given to an older entry (which
// its digest does not cover). v1 and v2 entries before it still verify.
func TestDigestV3CoversAppID(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	x, err := every(st, "default").EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	h := insertV1(t, st, GenesisHash, 1, "owner", "x")
	insertV2(t, st, h, 2, "x")
	e, err := l.Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "deploy.start", Target: "x", App: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if e.Seq != 3 || e.DigestVersion != DigestV3 || e.AppID != x.ID {
		t.Fatalf("appended %+v, want seq 3, v3, app_id %s", e, x.ID)
	}
	for _, app := range []string{"nope", "_platform", ""} {
		e, err := l.Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "a", Target: app, App: app})
		if err != nil || e.AppID != "" {
			t.Fatalf("app %q: app_id %q, %v; want none", app, e.AppID, err)
		}
	}
	verify := func(want int64) {
		t.Helper()
		if bad, err := l.Verify(ctx, every(st, "default")); err != nil || bad != want {
			t.Fatalf("Verify = %d, %v; want %d", bad, err, want)
		}
	}
	verify(0)
	es, err := l.List(ctx, every(st, "default"), Filter{})
	if err != nil || len(es) != 6 || es[2].AppID != x.ID || es[0].DigestVersion != DigestV1 || es[1].DigestVersion != DigestV2 {
		t.Fatalf("List = %+v, %v", es, err)
	}

	if _, err := st.DB().Exec(`UPDATE audit SET app_id='other' WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	verify(3)
	if _, err := st.DB().Exec(`UPDATE audit SET app_id=? WHERE seq=3`, x.ID); err != nil {
		t.Fatal(err)
	}
	verify(0)
	if _, err := st.DB().Exec(`UPDATE audit SET app_id=? WHERE seq=2`, x.ID); err != nil {
		t.Fatal(err)
	}
	verify(2)
	if _, err := st.DB().Exec(`UPDATE audit SET app_id='' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	// A v2 entry after a v3 one is a downgrade.
	l2, st2 := newLog(t)
	e2 := add(t, l2, "default", "spec.put")
	insertV2(t, st2, e2.Hash, 2, "x")
	if bad, err := l2.Verify(ctx, every(st2, "default")); err != nil || bad != 2 {
		t.Fatalf("v2 after v3: %d %v", bad, err)
	}
}

// Verify walks the whole chain: a handle on some apps is refused.
func TestVerifyNeedsEveryApp(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	x, err := every(st, "default").EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	add(t, l, "default", "spec.put")
	some := st.For(store.NewScope("default", store.AppSet{IDs: []string{x.ID}}))
	if _, err := l.Verify(ctx, some); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("Verify on an app handle = %v, want ErrOutOfScope", err)
	}
}

// With joins the handle's transaction, and the handle decides what may be
// written: an app-scoped handle appends only its apps' entries, never one
// about the organisation or another app, and the chain stays whole.
func TestWithAppendsThroughTheHandle(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	all := every(st, "default")
	x, err := all.EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all.EnsureApp(ctx, "y"); err != nil {
		t.Fatal(err)
	}
	add(t, l, "default", "member.role") // seq 1, the organisation's
	onX := st.For(store.NewScope("default", store.AppSet{IDs: []string{x.ID}}))
	boom := errors.New("boom")
	err = onX.Tx(ctx, func(tx *store.Scoped) error {
		if _, err := l.With(tx).Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "env.set", Target: "x/K", App: "x"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Tx err = %v", err)
	}
	err = onX.Tx(ctx, func(tx *store.Scoped) error {
		e, err := l.With(tx).Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "env.set", Target: "x/K", App: "x"})
		if err == nil && (e.Seq != 2 || e.AppID != x.ID) {
			t.Errorf("appended %+v", e)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Entry{
		{OrgID: "default", Actor: "owner", Action: "member.role", Target: "dee"},
		{OrgID: "default", Actor: "owner", Action: "env.set", Target: "y/K", App: "y"},
		{OrgID: "default", Actor: "owner", Action: "secret.set", Target: "_platform/K", App: "_platform"},
	} {
		if _, err := l.With(onX).Append(ctx, e); !errors.Is(err, store.ErrOutOfScope) {
			t.Errorf("an app handle appended %s %s: %v", e.Action, e.Target, err)
		}
	}
	if _, err := l.With(onX).Append(ctx, Entry{OrgID: "other", Actor: "owner", Action: "env.set", Target: "x/K", App: "x"}); err == nil {
		t.Error("a handle appended to another organisation's chain")
	}
	es, err := l.List(ctx, all, Filter{})
	if err != nil || len(es) != 2 {
		t.Fatalf("List = %+v, %v; want 2 entries", es, err)
	}
	if bad, err := l.Verify(ctx, all); err != nil || bad != 0 {
		t.Fatalf("Verify = %d, %v", bad, err)
	}
}

// An app-scoped handle lists its apps' entries: those with their ids, and
// those from before app ids (app_id ”) whose target is one of its apps'
// names, current or former (an app.rename's from), or below one. Entries
// about the organisation and other apps never show.
func TestListOnAnAppHandle(t *testing.T) {
	l, st := newLog(t)
	ctx := context.Background()
	all := every(st, "default")
	x, err := all.EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all.EnsureApp(ctx, "y"); err != nil {
		t.Fatal(err)
	}
	h := insertV1(t, st, GenesisHash, 1, "owner", "x") // 1 x (v1)
	h = insertV2(t, st, h, 2, "x/KEY")                 // 2 x/KEY
	h = insertV2(t, st, h, 3, "y")                     // 3 y
	h = insertV2(t, st, h, 4, "xy")                    // 4 xy
	insertV2(t, st, h, 5, "old/KEY")                   // 5 old/KEY
	for _, e := range []Entry{
		{Action: "app.rename", Target: "x", App: "x", Data: map[string]any{"from": "old", "to": "x"}}, // 6
		{Action: "deploy.start", Target: "x", App: "x"},                                               // 7
		{Action: "deploy.start", Target: "y", App: "y"},                                               // 8
		{Action: "member.role", Target: "dee"},                                                        // 9
		{Action: "settings.save", Target: "general"},                                                  // 10
		{Action: "secret.set", Target: "_platform/T", App: "_platform"},                               // 11
		{Action: "dns.change", Target: "x.example.net"},                                               // 12
	} {
		e.OrgID, e.Actor = "default", "owner"
		if _, err := l.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	onX := st.For(store.NewScope("default", store.AppSet{IDs: []string{x.ID}}))
	seqs := func(sc *store.Scoped, f Filter) string {
		t.Helper()
		es, err := l.List(ctx, sc, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, e := range es {
			out = append(out, e.Seq)
		}
		return fmt.Sprint(out)
	}
	for _, c := range []struct {
		name string
		f    Filter
		want string
	}{
		{"all", Filter{}, "[1 2 5 6 7]"},
		{"newest", Filter{Newest: true}, "[7 6 5 2 1]"},
		{"newest limit", Filter{Newest: true, Limit: 3}, "[7 6 5]"},
		{"oldest limit", Filter{Limit: 3}, "[1 2 5]"},
		{"before", Filter{Newest: true, Before: 6, Limit: 2}, "[5 2]"},
		{"action", Filter{Action: "deploy.start"}, "[7]"},
		{"app y", Filter{App: "y"}, "[]"},
		{"app x", Filter{App: "x"}, "[1 2 6 7]"},
	} {
		if got := seqs(onX, c.f); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	none := st.For(store.NewScope("default", store.AppSet{}))
	if got := seqs(none, Filter{}); got != "[]" {
		t.Errorf("a handle on no app lists %s", got)
	}
	if got := seqs(all, Filter{}); got != "[1 2 3 4 5 6 7 8 9 10 11 12]" {
		t.Errorf("every app lists %s", got)
	}
	// Another organisation's handle on its own app named x sees nothing here.
	ox, err := every(st, "other").EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	if got := seqs(st.For(store.NewScope("other", store.AppSet{IDs: []string{ox.ID}})), Filter{}); got != "[]" {
		t.Errorf("another organisation's x lists %s", got)
	}
}
