package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A damaged setting of the default organisation keeps the server from
// starting; clear-setting names it, asks, clears it while the server is
// stopped, and the next start records it in the audit log, once.
func TestClearSetting(t *testing.T) {
	b := newBox(t)
	ctx := context.Background()
	state := filepath.Join(b.dir, "state")
	log := audit.New(b.st)
	ss := settings.NewStore(secrets.New(log), log)
	sc := b.st.For(store.NewScope("default", store.AppSet{All: true}))
	raw := func(v string) json.RawMessage { return json.RawMessage(`"` + v + `"`) }
	if _, _, err := ss.Commit(ctx, "owner", sc, map[string]json.RawMessage{"domain": raw("example.net"), "registry": raw("ghcr.io/example")}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(b.st, "the test damages a setting").ExecContext(ctx,
		`UPDATE settings SET value_enc=CAST(x'534701' || randomblob(60) AS BLOB) WHERE org_id='default' AND key='domain'`); err != nil {
		t.Fatal(err)
	}
	clear := func(typed string, args ...string) (string, error) {
		stdin = strings.NewReader(typed)
		var out bytes.Buffer
		err := run(append([]string{"clear-setting", "-config", b.cfg}, args...), &out)
		return out.String(), err
	}
	// Without a key: the damaged ones are named, nothing changes.
	out, err := clear("")
	if err == nil || !strings.Contains(err.Error(), "domain") {
		t.Errorf("without a key: %v\n%s", err, out)
	}
	// A setting that opens is refused.
	if _, err := clear("yes\n", "registry"); !errors.Is(err, settings.ErrNotDamaged) {
		t.Errorf("a setting that opens: %v", err)
	}
	// Not confirmed: nothing changes.
	if _, err := clear("no\n", "domain"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("not confirmed: %v", err)
	}
	if d, err := ss.Damaged(ctx, sc); err != nil || len(d) != 1 {
		t.Fatalf("after a refusal: %v %v", d, err)
	}
	out, err = clear("yes\n", "domain")
	if err != nil || !strings.Contains(out, "domain") || !strings.Contains(out, "start") {
		t.Fatalf("clear: %v\n%s", err, out)
	}
	if _, _, err := ss.Load(ctx, sc); err != nil {
		t.Errorf("the settings still don't load: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, clearedNote)); err != nil {
		t.Fatalf("no note for the next start: %v", err)
	}
	// The next start records it, once.
	var logw bytes.Buffer
	for range 2 {
		recordClearedSettings(ctx, b.st, audit.New(b.st), state, &logw)
	}
	es, err := log.List(ctx, sc, audit.Filter{Action: "settings.cleared"})
	if err != nil || len(es) != 1 || es[0].Target != "domain" {
		t.Fatalf("entries = %+v %v\n%s", es, err, logw.String())
	}
	if _, err := os.Stat(filepath.Join(state, clearedNote)); !os.IsNotExist(err) {
		t.Errorf("the note stays: %v", err)
	}
}

// damageDomain stores domain and registry, then damages domain.
func damageDomain(t *testing.T, st *store.Store) (*settings.Store, *store.Scoped) {
	t.Helper()
	ctx := context.Background()
	log := audit.New(st)
	ss := settings.NewStore(secrets.New(log), log)
	sc := st.For(store.NewScope("default", store.AppSet{All: true}))
	raw := func(v string) json.RawMessage { return json.RawMessage(`"` + v + `"`) }
	if _, _, err := ss.Commit(ctx, "owner", sc, map[string]json.RawMessage{"domain": raw("example.net"), "registry": raw("ghcr.io/example")}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(st, "the test damages a setting").ExecContext(ctx,
		`UPDATE settings SET value_enc=CAST(x'534701' || randomblob(60) AS BLOB) WHERE org_id='default' AND key='domain'`); err != nil {
		t.Fatal(err)
	}
	return ss, sc
}

// The note is written before the row goes: a note of a setting that still
// can't be opened (the command stopped between the two) is no clear, and
// writes no entry.
func TestClearedNoteOnlyForAClear(t *testing.T) {
	b := newBox(t)
	ctx := context.Background()
	state := filepath.Join(b.dir, "state")
	damageDomain(t, b.st)
	if err := noteCleared(state, clearedSetting{Org: "default", Key: "domain", By: "dana"}); err != nil {
		t.Fatal(err)
	}
	var logw bytes.Buffer
	recordClearedSettings(ctx, b.st, audit.New(b.st), state, &logw)
	es, err := audit.New(b.st).List(ctx, b.st.For(store.NewScope("default", store.AppSet{All: true})), audit.Filter{Action: "settings.cleared"})
	if err != nil || len(es) != 0 || !strings.Contains(logw.String(), "stopped before it cleared domain") {
		t.Errorf("entries %v %v\n%s", es, err, logw.String())
	}
	if _, err := os.Stat(filepath.Join(state, clearedNote)); !os.IsNotExist(err) {
		t.Errorf("the note stays: %v", err)
	}
}

// A note that can't be read is set aside once, and named once.
func TestUnreadableNoteSetAside(t *testing.T) {
	b := newBox(t)
	state := filepath.Join(b.dir, "state")
	if err := os.WriteFile(filepath.Join(state, clearedNote), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logw bytes.Buffer
	for range 2 {
		recordClearedSettings(context.Background(), b.st, audit.New(b.st), state, &logw)
	}
	if n := strings.Count(logw.String(), "can't be read"); n != 1 {
		t.Errorf("said %d times:\n%s", n, logw.String())
	}
	aside, _ := filepath.Glob(filepath.Join(state, clearedNote+".unreadable-*"))
	if len(aside) != 1 {
		t.Errorf("set aside: %v", aside)
	}
}

// With the key bound to the TPM, only root opens it: scrub and clear-setting
// run as root then, and a box whose damaged setting keeps it from starting
// gets it cleared.
func TestBoundBoxScrubAndClearAsRoot(t *testing.T) {
	b := newBindBox(t)
	ctx := context.Background()
	ss, sc := damageDomain(t, b.st)
	if _, err := store.Unscoped(b.st, "the test gives the scrub up").ExecContext(ctx, `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	b.typed(b.master)
	if _, err := b.bind(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ss.Load(ctx, sc); err == nil {
		t.Fatal("the damaged setting loads: the server would start")
	}
	b.st.Close()
	old := rotateAsRoot
	rotateAsRoot = func() bool { return true }
	t.Cleanup(func() { rotateAsRoot = old })
	var out bytes.Buffer
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err != nil {
		t.Fatalf("scrub as root, bound: %v\n%s", err, out.String())
	}
	stdin = strings.NewReader("yes\n")
	if err := run([]string{"clear-setting", "-config", b.cfg, "domain"}, &out); err != nil {
		t.Fatalf("clear-setting as root, bound: %v\n%s", err, out.String())
	}
	_, st, _, err := openState(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.New(st)
	if _, _, err := settings.NewStore(secrets.New(log), log).Load(ctx, st.For(store.NewScope("default", store.AppSet{All: true}))); err != nil {
		t.Errorf("after the clear: %v", err)
	}
	if s, err := st.ScrubState(ctx); err != nil || s.Pending {
		t.Errorf("scrub state %+v %v", s, err)
	}
}
