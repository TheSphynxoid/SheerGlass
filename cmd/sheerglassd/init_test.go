package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const autoPatchKey = "updates.auto_patch"

// storedAutoPatch is the stored row of updates.auto_patch, "" when there is
// none, and what the server makes of it.
func storedAutoPatch(t *testing.T, st *store.Store) (row string, on bool) {
	t.Helper()
	log := audit.New(st)
	snap, rows, err := settings.NewStore(secrets.New(log, make([]byte, secrets.KeySize)), log).Load(context.Background(), systemSettings(st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	return string(rows[autoPatchKey].Value), snap.AutoPatchUpdates
}

// A new server installs patches by itself: init stores and audits that, and
// says how to turn it off. The first start leaves it so.
func TestInitTurnsPatchesOn(t *testing.T) {
	b := newBox(t)
	if row, on := storedAutoPatch(t, b.st); row != "true" || !on {
		t.Errorf("after init: row %q, on %v", row, on)
	}
	es, err := audit.New(b.st).List(context.Background(), allApps(b.st, "default"), audit.Filter{Action: settings.ActionChange})
	if err != nil || len(es) != 1 {
		t.Fatalf("audit = %+v, %v", es, err)
	}
	data, _ := json.Marshal(es[0].Data)
	if es[0].Actor != "sheerglass" || es[0].Source != audit.SourceSystem ||
		!strings.Contains(string(data), `"key":"`+autoPatchKey+`"`) || !strings.Contains(string(data), `"new":true`) {
		t.Errorf("audit = %+v", es[0])
	}
	if !strings.Contains(b.initOut, "sheerglass settings set "+autoPatchKey+"=false") {
		t.Errorf("init does not say how to turn it off:\n%s", b.initOut)
	}
	s, err := openServer(context.Background(), b.cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	if row, on := storedAutoPatch(t, s.st); row != "true" || !on {
		t.Errorf("after the first start: row %q, on %v", row, on)
	}
}

// autoPatchChoices are the states an existing server can be in: the owner
// never chose, or chose either.
var autoPatchChoices = map[string]string{"absent": "", "off": "false", "on": "true"}

// Only init turns automatic patches on. A server that was set up before
// keeps what it has, and off where nobody chose: the upgrade's migrations
// and the first start of the new version don't touch it.
func TestUpgradeNeverTurnsPatchesOn(t *testing.T) {
	if e, _ := settings.Lookup(autoPatchKey); e.Default != false {
		t.Errorf("the default is %v", e.Default)
	}
	fixture, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", "v0_15_3", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range autoPatchChoices {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := writeConfig(t, dir)
			state := filepath.Join(dir, "state")
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			db := filepath.Join(state, stateDB)
			if err := os.WriteFile(db, fixture, 0o600); err != nil {
				t.Fatal(err)
			}
			master := make([]byte, secrets.KeySize)
			for i := range master {
				master[i] = byte(i + 1)
			}
			if err := secrets.WriteMasterKey(filepath.Join(state, masterKeyFile), master); err != nil {
				t.Fatal(err)
			}
			// As v0.15.3 stored it: before any later migration.
			raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(db))
			if err != nil {
				t.Fatal(err)
			}
			_, err = raw.Exec(`DELETE FROM settings WHERE org_id='default' AND key=?`, autoPatchKey)
			if err == nil && value != "" {
				_, err = raw.Exec(`INSERT INTO settings(org_id, key, value, updated_at, updated_by) VALUES('default', ?, ?, 1, 'owner')`, autoPatchKey, value)
			}
			if cerr := raw.Close(); err != nil || cerr != nil {
				t.Fatal(err, cerr)
			}
			for range 2 {
				s, err := openServer(context.Background(), cfg, &bytes.Buffer{})
				if err != nil {
					t.Fatal(err)
				}
				snap, err := s.holder.For(context.Background(), "default")
				row, _ := storedAutoPatch(t, s.st)
				s.st.Close()
				if err != nil || row != value || snap.AutoPatchUpdates != (value == "true") {
					t.Errorf("after a start: row %q, on %v, %v; want row %q", row, snap.AutoPatchUpdates, err, value)
				}
			}
		})
	}
}

// Nor does a restored backup: it brings back what the lost server had.
func TestRestoreNeverTurnsPatchesOn(t *testing.T) {
	restic := writeFakeRestic(t)
	for name, value := range autoPatchChoices {
		t.Run(name, func(t *testing.T) {
			repo := filepath.Join(t.TempDir(), "repo")
			recovery := lostBoxWith(t, restic, repo, "0wner-p4ss", func(st *store.Store) {
				log := audit.New(st)
				v := json.RawMessage(value)
				if value == "" {
					v = json.RawMessage("null")
				}
				if _, _, err := settings.NewStore(secrets.New(log, make([]byte, secrets.KeySize)), log).Commit(context.Background(), "owner",
					systemSettings(st, "default"), map[string]json.RawMessage{autoPatchKey: v}); err != nil {
					t.Fatal(err)
				}
				if row, _ := storedAutoPatch(t, st); row != value {
					t.Fatalf("before the backup: row %q, want %q", row, value)
				}
			})
			b := newRestoreBox(t, restic)
			if out, err := b.restore(t, recovery, "-repo", repo); err != nil {
				t.Fatalf("restore: %v\n%s", err, out)
			}
			s, err := openServer(context.Background(), b.cfg, &bytes.Buffer{})
			if err != nil {
				t.Fatal(err)
			}
			defer s.st.Close()
			if row, on := storedAutoPatch(t, s.st); row != value || on != (value == "true") {
				t.Errorf("after the restore: row %q, on %v; want row %q", row, on, value)
			}
		})
	}
}

// The server reads the root side's list of releases on a box, and nowhere
// else.
func TestServerReadsTheRootChecksList(t *testing.T) {
	if p := serverUpdatePaths("/var/lib/sheerglassd/"); p.Security != "/var/lib/sheerglass-update/security.json" || p.Latest == "" {
		t.Errorf("on a box: %+v", p)
	}
	if p := serverUpdatePaths("/tmp/state"); p.Security != "" || p.Latest != "" {
		t.Errorf("elsewhere: %+v", p)
	}
	b := newBox(t)
	s, err := newServer(context.Background(), &config.Server{StateDir: "/var/lib/sheerglassd", OrgDefault: "default"}, b.st,
		make([]byte, secrets.KeySize), nil, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if p := s.opts.UpdatePaths; p != serverUpdatePaths("/var/lib/sheerglassd") {
		t.Errorf("the server uses %+v", p)
	}
}

// A second init is refused and changes nothing, also where only the database
// is left of the first one, as on a restored server.
func TestInitAgainLeavesPatchesAlone(t *testing.T) {
	for name, value := range autoPatchChoices {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			v := json.RawMessage(value)
			if value == "" {
				v = json.RawMessage("null")
			}
			log := audit.New(b.st)
			if _, _, err := settings.NewStore(secrets.New(log, make([]byte, secrets.KeySize)), log).Commit(context.Background(), "owner",
				systemSettings(b.st, "default"), map[string]json.RawMessage{autoPatchKey: v}); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				err := run([]string{"init", "-config", b.cfg, "-invite-file", b.invite, "-box-token-file", b.boxToken}, &bytes.Buffer{})
				if err == nil || !strings.Contains(err.Error(), "already initialised") {
					t.Errorf("init again: %v", err)
				}
				if row, on := storedAutoPatch(t, b.st); row != value || on != (value == "true") {
					t.Errorf("after init again: row %q, on %v; want row %q", row, on, value)
				}
				os.Remove(b.invite)
				os.Remove(b.boxToken)
			}
		})
	}
}
