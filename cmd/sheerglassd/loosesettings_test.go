package main

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

// A v0.19.1 database whose settings were saved with a field's name in
// another case, a key given twice and a backup schedule that never fires, as
// that release took them: the
// upgraded server starts, uses the values as v0.19.1 read them, logs each
// setting at every start and audits it once.
func TestStartsWithSettingsStoredLoosely(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", "v0_19_1", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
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
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(db))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"sizes":           `{"small":{"CPUs":1,"memory_mb":512,"memory_mb":768}}`,
		"backup.targets":  `[{"name":"offsite","repo":"/srv/first","REPO":"/srv/second","password_secret":"OFFSITE_PW","Offbox":true}]`,
		"backup.schedule": `"0 3 30 2 *"`,
	} {
		if _, err = raw.Exec(`DELETE FROM settings WHERE org_id='default' AND key=?`, k); err != nil {
			break
		}
		if _, err = raw.Exec(`INSERT INTO settings(org_id, key, value, updated_at, updated_by) VALUES('default', ?, ?, 1, 'owner')`, k, v); err != nil {
			break
		}
	}
	if cerr := raw.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	for start := range 2 {
		var out bytes.Buffer
		s, err := openServer(context.Background(), cfg, &out)
		if err != nil {
			t.Fatalf("start %d: %v\n%s", start, err, out.String())
		}
		snap, err := s.holder.For(context.Background(), "default")
		if err != nil {
			s.st.Close()
			t.Fatalf("start %d: %v", start, err)
		}
		if small := snap.Sizes["small"]; small.CPUs != 1 || small.MemoryMB != 768 {
			t.Errorf("start %d: small = %+v", start, small)
		}
		if ts := snap.Backup.Targets; len(ts) != 1 || ts[0].Repo != "/srv/second" || !ts[0].Offbox {
			t.Errorf("start %d: targets = %+v", start, ts)
		}
		if snap.Backup.Schedule != "0 3 30 2 *" {
			t.Errorf("start %d: schedule %q", start, snap.Backup.Schedule)
		}
		for _, k := range []string{"sizes", "backup.targets", "backup.schedule"} {
			if !strings.Contains(out.String(), "setting "+k+" is stored in a form a save now refuses") {
				t.Errorf("start %d: %s is not logged:\n%s", start, k, out.String())
			}
		}
		es, err := audit.New(s.st).List(context.Background(), systemSettings(s.st, "default"), audit.Filter{Action: LooseSettingAction})
		s.st.Close()
		if err != nil || len(es) != 3 {
			t.Errorf("start %d: %d audit entries, %v", start, len(es), err)
		}
		for _, e := range es {
			if strings.Contains(e.Actor+e.Target, "/srv/") {
				t.Errorf("an entry names the value: %+v", e)
			}
		}
	}
}

// A v0.19.1 database whose backup target's repo URL has a port and an @ in
// its path, which that release took and a save now reads as a password
// holding a /: the upgraded server starts, uses the URL byte for byte, and
// names the setting to operators.
func TestStartsWithARepoPathHoldingAnAt(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", "v0_19_1", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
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
	const repo = "rest:http://backup.lan:8000/alice@example.com/sg"
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(db))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = raw.Exec(`DELETE FROM settings WHERE org_id='default' AND key='backup.targets'`); err == nil {
		_, err = raw.Exec(`INSERT INTO settings(org_id, key, value, updated_at, updated_by) VALUES('default', 'backup.targets', ?, 1, 'owner')`,
			`[{"name":"offsite","repo":"`+repo+`","password_secret":"OFFSITE_PW","offbox":true}]`)
	}
	if cerr := raw.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	var out bytes.Buffer
	s, err := openServer(context.Background(), cfg, &out)
	if err != nil {
		t.Fatalf("start: %v\n%s", err, out.String())
	}
	defer s.st.Close()
	snap, err := s.holder.For(context.Background(), "default")
	if err != nil {
		t.Fatal(err)
	}
	if ts := snap.Backup.Targets; len(ts) != 1 || ts[0].Repo != repo || !ts[0].Offbox {
		t.Errorf("targets = %+v", ts)
	}
	if !strings.Contains(out.String(), "setting backup.targets is stored in a form a save now refuses") {
		t.Errorf("backup.targets is not logged:\n%s", out.String())
	}
}
