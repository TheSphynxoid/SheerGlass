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
		recordClearedSettings(ctx, b.st, state, &logw)
	}
	es, err := log.List(ctx, sc, audit.Filter{Action: "settings.cleared"})
	if err != nil || len(es) != 1 || es[0].Target != "domain" {
		t.Fatalf("entries = %+v %v\n%s", es, err, logw.String())
	}
	if _, err := os.Stat(filepath.Join(state, clearedNote)); !os.IsNotExist(err) {
		t.Errorf("the note stays: %v", err)
	}
}
