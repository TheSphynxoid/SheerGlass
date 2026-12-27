package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

func newLog(t *testing.T) (*Log, *store.Store) {
	t.Helper()
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), "state.db"))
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

// firstBad is Verify's first bad entry.
func firstBad(l *Log, ctx context.Context, sc *store.Scoped) (int64, error) {
	r, err := l.Verify(ctx, sc)
	if (r.FirstBad == 0) != (r.Reason == "") {
		return r.FirstBad, fmt.Errorf("first bad entry %d, with the reason %q", r.FirstBad, r.Reason)
	}
	return r.FirstBad, err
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
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 0 {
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
	if err := storetest.Exec(context.Background(), st, `UPDATE audit SET data='{"n":2}' WHERE org_id='default' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 2 {
		t.Fatalf("firstBad=%d err=%v", bad, err)
	}
}

func TestVerifyDetectsDeletedEntry(t *testing.T) {
	l, st := newLog(t)
	for i := 0; i < 3; i++ {
		add(t, l, "default", "spec.put")
	}
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `DELETE FROM audit WHERE org_id='default' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 2 {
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
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 0 {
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
	if err := storetest.Exec(context.Background(), st, `INSERT INTO audit(org_id, seq, actor, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?)`,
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
	if bad, err := firstBad(l, ctx, every(st, "default")); err != nil || bad != 0 {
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
			wantVer = DigestV4
		}
		if es[i].DigestVersion != wantVer {
			t.Errorf("entry %d digest version %d, want %d", i+1, es[i].DigestVersion, wantVer)
		}
	}
}

func TestSourceIsHashed(t *testing.T) {
	l, st := newLog(t)
	e, err := l.Append(WithSource(context.Background(), SourceUI), Entry{OrgID: "default", Actor: "owner", Action: "spec.put", Target: "x"})
	if err != nil || e.Source != SourceUI || e.DigestVersion != DigestV4 {
		t.Fatalf("append %+v %v", e, err)
	}
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 0 {
		t.Fatalf("verify before tamper %d %v", bad, err)
	}
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET source='cli' WHERE org_id='default' AND seq=1`); err != nil {
		t.Fatal(err)
	}
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 1 {
		t.Fatalf("verify after tamper %d %v", bad, err)
	}
}

func TestDowngradeDetected(t *testing.T) {
	l, st := newLog(t)
	for i := 0; i < 3; i++ {
		add(t, l, "default", "spec.put")
	}
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET digest_version=1 WHERE org_id='default' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 2 {
		t.Fatalf("downgrade: %d %v", bad, err)
	}
	// A genuine v1 row (hash valid) after a v2 row is reported as well.
	l2, st2 := newLog(t)
	e := add(t, l2, "default", "spec.put")
	insertV1(t, st2, e.Hash, 2, "owner", "x")
	if bad, err := firstBad(l2, context.Background(), every(st2, "default")); err != nil || bad != 2 {
		t.Fatalf("v1 after v2: %d %v", bad, err)
	}
}

func TestV1RowWithSourceDetected(t *testing.T) {
	l, st := newLog(t)
	insertV1(t, st, GenesisHash, 1, "owner", "x")
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET source='ui' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if bad, err := firstBad(l, context.Background(), every(st, "default")); err != nil || bad != 1 {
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
	if err := storetest.Exec(context.Background(), st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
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
	if e.Seq != 3 || e.DigestVersion != DigestV4 || e.AppID != x.ID {
		t.Fatalf("appended %+v, want seq 3, v4, app_id %s", e, x.ID)
	}
	for _, app := range []string{"nope", "_platform", ""} {
		e, err := l.Append(ctx, Entry{OrgID: "default", Actor: "owner", Action: "a", Target: app, App: app})
		if err != nil || e.AppID != "" {
			t.Fatalf("app %q: app_id %q, %v; want none", app, e.AppID, err)
		}
	}
	verify := func(want int64) {
		t.Helper()
		if bad, err := firstBad(l, ctx, every(st, "default")); err != nil || bad != want {
			t.Fatalf("Verify = %d, %v; want %d", bad, err, want)
		}
	}
	verify(0)
	es, err := l.List(ctx, every(st, "default"), Filter{})
	if err != nil || len(es) != 6 || es[2].AppID != x.ID || es[0].DigestVersion != DigestV1 || es[1].DigestVersion != DigestV2 {
		t.Fatalf("List = %+v, %v", es, err)
	}

	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET app_id='other' WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	verify(3)
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET app_id=? WHERE seq=3`, x.ID); err != nil {
		t.Fatal(err)
	}
	verify(0)
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET app_id=? WHERE seq=2`, x.ID); err != nil {
		t.Fatal(err)
	}
	verify(2)
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE audit SET app_id='' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	// A v2 entry after a v3 one is a downgrade.
	l2, st2 := newLog(t)
	e2 := add(t, l2, "default", "spec.put")
	insertV2(t, st2, e2.Hash, 2, "x")
	if bad, err := firstBad(l2, ctx, every(st2, "default")); err != nil || bad != 2 {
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
	if bad, err := firstBad(l, ctx, all); err != nil || bad != 0 {
		t.Fatalf("Verify = %d, %v", bad, err)
	}
}

// insertOld writes a row of org's chain as a binary before v3 did (v1: no
// source, no version; v2: no app_id), with raw SQL, and returns its hash.
func insertOld(t *testing.T, st *store.Store, org string, ver int, prev string, seq int64, action, target string) string {
	t.Helper()
	at := time.Unix(1700000000+seq, 0)
	source := SourceCLI
	if ver == DigestV1 {
		source = ""
	}
	h, err := digest(ver, prev, seq, org, "owner", source, action, target, "", `{}`, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(context.Background(), st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		org, seq, "owner", source, ver, action, target, `{}`, at.UnixNano(), prev, h); err != nil {
		t.Fatal(err)
	}
	return h
}

// An app's handle lists its entries: those with its id, and those from
// before app ids (v1, v2) that name it now, unless their action is the
// organisation's; a former name (an app.rename's from) is never read. An entry written after the upgrade with
// no app id is the organisation's, whatever its target. Two
// organisations, each with an app x, see only their own.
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
	oall := every(st, "other")
	ox, err := oall.EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	// The apps existed before app ids (as 0022 records them).
	predate(t, st)
	old := func(org string, rows []Entry) {
		t.Helper()
		h := GenesisHash
		for i, e := range rows {
			h = insertOld(t, st, org, e.DigestVersion, h, int64(i+1), e.Action, e.Target)
		}
	}
	appendAll := func(org string, es []Entry) {
		t.Helper()
		for _, e := range es {
			e.OrgID, e.Actor = org, "owner"
			if _, err := l.Append(ctx, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	old("default", []Entry{
		{DigestVersion: DigestV1, Action: "spec.put", Target: "x"},         // 1 x
		{DigestVersion: DigestV1, Action: "ui.sign_in", Target: "x"},       // 2 the organisation's
		{DigestVersion: DigestV2, Action: "secret.set", Target: "x/KEY"},   // 3 x/KEY
		{DigestVersion: DigestV2, Action: "spec.put", Target: "y"},         // 4 y
		{DigestVersion: DigestV2, Action: "spec.put", Target: "xy"},        // 5 xy
		{DigestVersion: DigestV2, Action: "secret.set", Target: "old/KEY"}, // 6 old/KEY
		{DigestVersion: DigestV2, Action: "token.create", Target: "x"},     // 7 the organisation's
		{DigestVersion: DigestV2, Action: "signin", Target: "x"},           // 8 the organisation's
	})
	appendAll("default", []Entry{
		{Action: "app.rename", Target: "x", App: "x", Data: map[string]any{"from": "old", "to": "x"}}, // 9
		{Action: "deploy.start", Target: "x", App: "x"},                                               // 10
		{Action: "deploy.start", Target: "y", App: "y"},                                               // 11
		{Action: "member.role", Target: "dee"},                                                        // 12
		{Action: "settings.save", Target: "general"},                                                  // 13
		{Action: "secret.set", Target: "_platform/T", App: "_platform"},                               // 14
		{Action: "dns.change", Target: "x.example.net"},                                               // 15
		{Action: "ui.sign_in", Target: "x"},                                                           // 16 after the upgrade, no app
		{Action: "token.create", Target: "x"},                                                         // 17 after the upgrade, no app
		{Action: "spec.put", Target: "x/KEY"},                                                         // 18 after the upgrade, no app
	})
	old("other", []Entry{
		{DigestVersion: DigestV1, Action: "spec.put", Target: "x"},       // 1 other's x
		{DigestVersion: DigestV2, Action: "secret.set", Target: "x/KEY"}, // 2 other's x/KEY
		{DigestVersion: DigestV2, Action: "ui.sign_in", Target: "x"},     // 3 other's organisation
	})
	appendAll("other", []Entry{
		{Action: "deploy.start", Target: "x", App: "x"}, // 4 other's x
		{Action: "ui.sign_in", Target: "x"},             // 5 other's organisation
	})

	onX := st.For(store.NewScope("default", store.AppSet{IDs: []string{x.ID}}))
	onOX := st.For(store.NewScope("other", store.AppSet{IDs: []string{ox.ID}}))
	seqs := func(sc *store.Scoped, f Filter) string {
		t.Helper()
		es, err := l.List(ctx, sc, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, e := range es {
			if e.OrgID != sc.Org() {
				t.Errorf("%s's handle lists %s's entry %d", sc.Org(), e.OrgID, e.Seq)
			}
			out = append(out, e.Seq)
		}
		return fmt.Sprint(out)
	}
	for _, c := range []struct {
		name string
		f    Filter
		want string
	}{
		{"all", Filter{}, "[1 3 9 10]"},
		{"newest", Filter{Newest: true}, "[10 9 3 1]"},
		{"newest limit", Filter{Newest: true, Limit: 3}, "[10 9 3]"},
		{"oldest limit", Filter{Limit: 3}, "[1 3 9]"},
		{"before", Filter{Newest: true, Before: 9, Limit: 2}, "[3 1]"},
		{"action", Filter{Action: "deploy.start"}, "[10]"},
		{"organisation's action", Filter{Action: "ui.sign_in"}, "[]"},
		{"app y", Filter{App: "y"}, "[]"},
		{"app x", Filter{App: "x"}, "[1 3 9 10]"},
	} {
		if got := seqs(onX, c.f); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	none := st.For(store.NewScope("default", store.AppSet{}))
	if got := seqs(none, Filter{}); got != "[]" {
		t.Errorf("a handle on no app lists %s", got)
	}
	if got := seqs(all, Filter{}); got != "[1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18]" {
		t.Errorf("every app lists %s", got)
	}
	// The other organisation's x sees its own x, and nothing of default's.
	if got := seqs(onOX, Filter{}); got != "[1 2 4]" {
		t.Errorf("other's x lists %s, want [1 2 4]", got)
	}
	if got := seqs(oall, Filter{}); got != "[1 2 3 4 5]" {
		t.Errorf("every app of other lists %s", got)
	}
	for _, sc := range []*store.Scoped{all, oall} {
		if bad, err := firstBad(l, ctx, sc); err != nil || bad != 0 {
			t.Errorf("%s's chain: Verify = %d, %v", sc.Org(), bad, err)
		}
	}
}

// OrgActionFamilies is one list: an action is the organisation's when its
// family is on it, and an app's otherwise. Every family the code writes
// is classified, so a new family is a decision, not an accident.
func TestOrgActionFamilies(t *testing.T) {
	isOrg := func(action string) bool {
		for _, f := range OrgActionFamilies {
			if action == f || strings.HasPrefix(action, f+".") {
				return true
			}
		}
		return false
	}
	for _, a := range []string{"ui.sign_in", "token.create", "signin", "signin.refuse", "member.role",
		"account.create", "org.rename", "settings.refused", "node.key_rotate", "upgrade.requested", "tunnel.change"} {
		if !isOrg(a) {
			t.Errorf("%s is the organisation's, but no family on OrgActionFamilies takes it", a)
		}
	}
	for _, a := range []string{"spec.put", "deploy.start", "secret.set", "env.set", "uix.set", "signing.x", "tokens.x"} {
		if isOrg(a) {
			t.Errorf("%s is an app's, but OrgActionFamilies takes it", a)
		}
	}
	// The app families: an entry of these, from before app ids, is matched
	// to an app by its target.
	appFamilies := map[string]bool{"access": true, "app": true, "backup": true, "db": true, "deploy": true, "env": true, "import": true,
		"override": true, "run": true, "secret": true, "secrets": true, "spec": true, "volume": true}
	org := map[string]bool{}
	for _, f := range OrgActionFamilies {
		if org[f] || appFamilies[f] {
			t.Errorf("family %s is listed twice", f)
		}
		org[f] = true
	}
	// Every action literal the code writes: an Action field, an action
	// variable or constant, and the helpers that take an action.
	line := regexp.MustCompile(`Action:|\baction\b *:?=|Action\w* *= *"|auditSystem\(|\baudit\("|createToken\(|putInvite\(|removeMember\(|accountWrite\(|endGrant\(|\.decide\(`)
	lit := regexp.MustCompile(`"([a-z_]+)(\.[a-z_]+)*\.?"`)
	root := filepath.Join("..", "..")
	seen := map[string]string{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, "_templ.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, l := range strings.Split(string(b), "\n") {
				if c := strings.Index(l, "//"); c >= 0 {
					l = l[:c]
				}
				if !line.MatchString(l) {
					continue
				}
				for _, m := range lit.FindAllStringSubmatch(l, -1) {
					if m[2] == "" && !strings.HasSuffix(m[0], `."`) && m[1] != "signin" {
						continue // not an action: no family
					}
					seen[m[1]] = p
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"ui", "token", "spec", "deploy"} {
		if seen[f] == "" {
			t.Fatalf("the scan found no %s action: it is broken (found %v)", f, seen)
		}
	}
	for f, p := range seen {
		if !org[f] && !appFamilies[f] {
			t.Errorf("%s writes actions of family %s, on neither OrgActionFamilies nor the app families", p, f)
		}
	}
}

// predate marks every app as created before app ids (created_at 0), as
// migration 0022 records the apps that existed then.
func predate(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE apps SET created_at=0`); err != nil {
		t.Fatal(err)
	}
}

// noSecrets moves no secret: the apps renamed here hold none.
type noSecrets struct{}

func (noSecrets) Rehome(context.Context, *store.Scoped, *store.Scoped, string, string) ([]string, error) {
	return nil, nil
}

// rename renames org's app to name through store.RehomeApp, and appends
// app.rename as Task 7 writes it.
func rename(t *testing.T, l *Log, st *store.Store, org, app, name string) {
	t.Helper()
	ctx := context.Background()
	err := every(st, org).Tx(ctx, func(tx *store.Scoped) error {
		if _, err := store.RehomeApp(ctx, tx, tx, app, name, time.Now().Add(-time.Hour), noSecrets{}); err != nil {
			return err
		}
		_, err := l.With(tx).Append(ctx, Entry{OrgID: org, Actor: "owner", Action: RenameAction, Target: name, App: name,
			Data: map[string]any{"from": app, "to": name}})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// appWorld is two organisations, o1 and o2, each with the apps galerie and
// shop, which existed before app ids. Each organisation's log begins with
// entries from before app ids (v2), then entries with ids:
//
//	o1: 1 spec.put galerie (v2)   2 secret.set galerie/KEY (v2)
//	    3 spec.put perline (v2, an older app of that name, long gone)
//	    4 spec.put shop (v2)      5 deploy.start galerie (id1)
//	    6 env.set galerie/web.X (id1)   7 deploy.start shop
//	    8 app.rename galerie -> perline (id1)   9 deploy.start perline (id1)
//	o2: 1 spec.put galerie (v2)   2 spec.put perline (v2)
//	    3 deploy.start galerie    4 deploy.start shop
type appWorld struct {
	l                *Log
	st               *store.Store
	id1, shop1, gal2 string
}

func newAppWorld(t *testing.T) appWorld {
	t.Helper()
	l, st := newLog(t)
	ctx := context.Background()
	w := appWorld{l: l, st: st}
	for _, org := range []string{"o1", "o2"} {
		for _, app := range []string{"galerie", "shop"} {
			a, err := every(st, org).EnsureApp(ctx, app)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case org == "o1" && app == "galerie":
				w.id1 = a.ID
			case org == "o1":
				w.shop1 = a.ID
			case app == "galerie":
				w.gal2 = a.ID
			}
		}
	}
	predate(t, st)
	old := func(org string, rows [][2]string) {
		t.Helper()
		h := GenesisHash
		for i, r := range rows {
			h = insertOld(t, st, org, DigestV2, h, int64(i+1), r[0], r[1])
		}
	}
	app := func(org, action, target, app string) {
		t.Helper()
		if _, err := l.Append(ctx, Entry{OrgID: org, Actor: "owner", Action: action, Target: target, App: app}); err != nil {
			t.Fatal(err)
		}
	}
	old("o1", [][2]string{{"spec.put", "galerie"}, {"secret.set", "galerie/KEY"}, {"spec.put", "perline"}, {"spec.put", "shop"}})
	app("o1", "deploy.start", "galerie", "galerie")
	app("o1", "env.set", "galerie/web.X", "galerie")
	app("o1", "deploy.start", "shop", "shop")
	rename(t, l, st, "o1", "galerie", "perline")
	app("o1", "deploy.start", "perline", "perline")
	old("o2", [][2]string{{"spec.put", "galerie"}, {"spec.put", "perline"}})
	app("o2", "deploy.start", "galerie", "galerie")
	app("o2", "deploy.start", "shop", "shop")
	return w
}

// seqsOf lists sc's entries under f as seqs, failing on an entry of
// another organisation.
func (w appWorld) seqsOf(t *testing.T, sc *store.Scoped, f Filter) string {
	t.Helper()
	es, err := w.l.List(context.Background(), sc, f)
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for _, e := range es {
		if e.OrgID != sc.Org() {
			t.Errorf("%s's handle lists %s's entry %d", sc.Org(), e.OrgID, e.Seq)
		}
		out = append(out, e.Seq)
	}
	return fmt.Sprint(out)
}

// An app's history follows its id through a rename: its entries with ids
// from before and after, and none from before app ids under its old name
// (no former name is read) or its new one (another app's then). The other
// organisation's galerie and perline entries never show.
func TestAuditFilterByAppID(t *testing.T) {
	w := newAppWorld(t)
	o1, o2 := every(w.st, "o1"), every(w.st, "o2")
	on1 := w.st.For(store.NewScope("o1", store.AppSet{IDs: []string{w.id1}}))
	for _, c := range []struct {
		name string
		sc   *store.Scoped
		f    Filter
		want string
	}{
		{"perline by id", o1, Filter{App: "perline", AppID: w.id1}, "[5 6 8 9]"},
		{"by id alone", o1, Filter{AppID: w.id1}, "[5 6 8 9]"},
		{"newest", o1, Filter{AppID: w.id1, Newest: true, Limit: 2}, "[9 8]"},
		{"action", o1, Filter{AppID: w.id1, Action: "deploy.start"}, "[5 9]"},
		{"the app's handle", on1, Filter{}, "[5 6 8 9]"},
		{"the app's handle by id", on1, Filter{AppID: w.id1}, "[5 6 8 9]"},
		// An app never renamed keeps its entries from before app ids.
		{"shop", o1, Filter{AppID: w.shop1}, "[4 7]"},
		{"shop on perline's handle", on1, Filter{AppID: w.shop1}, "[]"},
		{"o2's galerie", o2, Filter{AppID: w.gal2}, "[1 3]"},
		// Another organisation's id matches nothing here.
		{"o1's id on o2", o2, Filter{AppID: w.id1}, "[]"},
		{"o2's id on o1", o1, Filter{AppID: w.gal2}, "[]"},
		// By name alone, without an id: what the targets say.
		{"name perline", o1, Filter{App: "perline"}, "[3 8 9]"},
	} {
		if got := w.seqsOf(t, c.sc, c.f); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	for _, sc := range []*store.Scoped{o1, o2} {
		if bad, err := firstBad(w.l, context.Background(), sc); err != nil || bad != 0 {
			t.Errorf("%s's chain: Verify = %d, %v", sc.Org(), bad, err)
		}
	}
}

// A new app given a freed name starts clean: o1's new galerie, created
// after the rename, lists its own entries alone, none of the renamed
// app's and none from before app ids under its name.
func TestNewAppOnFreedNameAuditClean(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	o1 := every(w.st, "o1")
	g, err := o1.EnsureApp(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if g.ID == w.id1 {
		t.Fatal("the new galerie took the renamed app's id")
	}
	if _, err := w.l.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "deploy.start", Target: "galerie", App: "galerie"}); err != nil {
		t.Fatal(err)
	}
	onNew := w.st.For(store.NewScope("o1", store.AppSet{IDs: []string{g.ID}}))
	onOld := w.st.For(store.NewScope("o1", store.AppSet{IDs: []string{w.id1}}))
	for _, c := range []struct {
		name string
		sc   *store.Scoped
		f    Filter
		want string
	}{
		{"the new galerie by id", o1, Filter{App: "galerie", AppID: g.ID}, "[10]"},
		{"the new galerie's handle", onNew, Filter{}, "[10]"},
		{"its handle, filtered by its id", onNew, Filter{AppID: g.ID}, "[10]"},
		{"its handle, the old id", onNew, Filter{AppID: w.id1}, "[]"},
		{"the renamed app keeps its own", onOld, Filter{}, "[5 6 8 9]"},
	} {
		if got := w.seqsOf(t, c.sc, c.f); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Entries written by v0.18.0 and by this version verify as one chain. What
// is encrypted can't be changed, moved to another entry or put back in the
// clear unseen: Verify reports the entry.
func TestAuditChainOverEncryptedData(t *testing.T) {
	master := make([]byte, 32) // the fixture's: bytes 1 to 32
	for i := range master {
		master[i] = byte(i + 1)
	}
	b, err := os.ReadFile(filepath.Join("..", "api", "testdata", "v0_18_0", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(p, store.Options{Master: master})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l, ctx := New(st), context.Background()
	q := store.Unscoped(st, "test")
	old, err := l.List(ctx, every(st, "default"), Filter{})
	if err != nil || len(old) < 4 {
		t.Fatalf("%d old entries, %v", len(old), err)
	}
	last := old[len(old)-1]
	var first Entry
	for i := range 3 {
		e := add(t, l, "default", "spec.put")
		if i == 0 {
			first = e
		}
	}
	var lastHash string
	if err := storetest.Read(t, st).QueryRowContext(ctx, `SELECT hash FROM audit WHERE org_id='default' AND seq=?`, last.Seq).Scan(&lastHash); err != nil {
		t.Fatal(err)
	}
	if first.Seq != last.Seq+1 || first.PrevHash != lastHash {
		t.Fatalf("entry %d doesn't follow entry %d", first.Seq, last.Seq)
	}
	check := func(what string, want int64) {
		t.Helper()
		if bad, err := firstBad(l, ctx, every(st, "default")); err != nil || bad != want {
			t.Errorf("%s: Verify = %d, %v; want %d", what, bad, err, want)
		}
	}
	check("old and new entries", 0)
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE digest_version<4 AND (hash<>'' OR prev_hash<>'' OR old_hashes_enc IS NULL)
		OR digest_version=4 AND (prev_hash='')<>(old_hashes_enc IS NOT NULL) OR old_hashes_enc IS NOT NULL AND seq>?`, first.Seq).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d entries have a hash without a salt in the clear, or a salted one that is not, %v", n, err)
	}
	// Nor does the list have one.
	es, err := l.List(ctx, every(st, "default"), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if (e.Hash != "") != (e.Seq >= first.Seq) || (e.PrevHash != "") != (e.Seq > first.Seq) {
			t.Errorf("entry %d is listed with the hashes %q and %q", e.Seq, e.PrevHash, e.Hash)
		}
	}

	boom := errors.New("rolled back")
	const flip = `CAST(substr(%[1]s,1,length(%[1]s)-1)||CASE WHEN substr(%[1]s,-1)=x'00' THEN x'01' ELSE x'00' END AS BLOB)`
	for _, at := range []int64{2, first.Seq} { // an old entry and the first new one
		for _, col := range []string{"data_enc", "old_hashes_enc"} {
			for what, set := range map[string]string{
				"altered": col + `=` + fmt.Sprintf(flip, col),
				"moved":   col + `=(SELECT ` + col + ` FROM audit WHERE org_id='default' AND seq=` + fmt.Sprint(at-1) + `)`,
			} {
				err := st.Tx(ctx, func(tx *store.Store) error {
					if _, err := store.Unscoped(tx, "test").ExecContext(ctx, `UPDATE audit SET `+set+` WHERE org_id='default' AND seq=?`, at); err != nil {
						return err
					}
					sc := every(st, "default").In(tx)
					if bad, err := firstBad(l.With(sc), ctx, sc); err != nil || bad != at {
						t.Errorf("%s %s of entry %d: Verify = %d, %v", what, col, at, bad, err)
					}
					// The list still holds every entry, the damaged one marked.
					es, err := l.With(sc).List(ctx, sc, Filter{})
					if err != nil || len(es) != len(old)+3 {
						t.Errorf("%s %s of entry %d: %d entries listed, %v", what, col, at, len(es), err)
						return boom
					}
					for _, e := range es {
						if e.Unreadable != (e.Seq == at) {
							t.Errorf("%s %s of entry %d: entry %d unreadable = %v", what, col, at, e.Seq, e.Unreadable)
						}
						if e.Seq == at && (e.Actor == "" || e.Action == "" || e.At.IsZero() || e.Data != nil || e.Hash != "" || e.PrevHash != "") {
							t.Errorf("%s %s: entry %d listed as %+v", what, col, at, e)
						}
					}
					return boom
				})
				if !errors.Is(err, boom) {
					t.Fatal(err)
				}
			}
		}
	}
	check("after the roll-backs", 0)

	// The last entry damaged: work goes on, and Verify names the entry.
	if _, err := q.ExecContext(ctx, `UPDATE audit SET hash='x' WHERE org_id='default' AND seq=?`, first.Seq+2); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(prev)
	if e := add(t, l, "default", "spec.put"); e.Seq != first.Seq+3 || e.PrevHash != GenesisHash {
		t.Errorf("the entry after a damaged one is %d, after %q", e.Seq, e.PrevHash)
	}
	want := fmt.Sprintf("audit: organisation default: entry %d can't be opened, so the hash chain starts again at entry %d", first.Seq+2, first.Seq+3)
	if n := strings.Count(logged.String(), "\n"); n != 1 || !strings.Contains(logged.String(), want) {
		t.Errorf("logged %q, want one line with %q", logged.String(), want)
	}
	add(t, l, "default", "spec.put")
	if n := strings.Count(logged.String(), "\n"); n != 1 {
		t.Errorf("%d lines logged after the next entry, want 1", n)
	}
	check("a damaged last entry", first.Seq+2)
}

// execPlain plants a row under the plain names of the encrypted columns.
func execPlain(b box, q string, args ...any) error {
	return storetest.Exec(context.Background(), b.st, q, args...)
}
