package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// reapply0013 puts rows into a migrated database, forgets migration 13 and
// opens the database again, so 0013 runs over those rows as it would on a
// box upgraded from before it.
func reapply0013(t *testing.T, rows map[string]map[string]string) *Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	for org, kv := range rows {
		for k, v := range kv {
			if _, err := s.db.Exec(`INSERT INTO settings(org_id,key,value,updated_at,updated_by) VALUES(?,?,?,1,'owner')`, org, k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.db.Exec(`DELETE FROM schema_migrations WHERE version=13`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func settingValue(t *testing.T, s *Store, org, key string) (string, bool) {
	t.Helper()
	var v string
	err := s.db.QueryRowContext(context.Background(), `SELECT value FROM settings WHERE org_id=? AND key=?`, org, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return v, true
}

func TestMigrationCarriesZoneID(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	s := reapply0013(t, map[string]map[string]string{
		"default": {"cloudflare.zone_id": `"` + id + `"`, "domain": `"example.net"`, "cloudflare.enabled": "true"},
		"other":   {"cloudflare.zone_id": `"fedcba9876543210fedcba9876543210"`, "domain": `"example.org"`},
	})
	got, ok := settingValue(t, s, "default", "cloudflare.zones")
	if want := `[{"id":"` + id + `","name":"example.net"}]`; !ok || got != want {
		t.Errorf("default zones = %s (%v), want %s", got, ok, want)
	}
	if got, _ := settingValue(t, s, "other", "cloudflare.zones"); got != `[{"id":"fedcba9876543210fedcba9876543210","name":"example.org"}]` {
		t.Errorf("other zones = %s", got)
	}
	for _, org := range []string{"default", "other"} {
		if v, ok := settingValue(t, s, org, "cloudflare.zone_id"); ok {
			t.Errorf("%s: cloudflare.zone_id is still there: %s", org, v)
		}
	}
	if v, _ := settingValue(t, s, "default", "cloudflare.enabled"); v != "true" {
		t.Errorf("cloudflare.enabled = %s, want it left on", v)
	}
}

func TestMigrationWithoutZoneID(t *testing.T) {
	s := reapply0013(t, map[string]map[string]string{
		"default": {"domain": `"example.net"`},
	})
	if v, ok := settingValue(t, s, "default", "cloudflare.zones"); ok {
		t.Errorf("zones = %s, want no row", v)
	}
	if v, _ := settingValue(t, s, "default", "domain"); v != `"example.net"` {
		t.Errorf("domain = %s", v)
	}
}

// A zone id with no domain to name it cannot become a zone: the id goes,
// and Cloudflare is turned off rather than left on with no zone (which
// would stop the server from starting). Deploys were refused anyway while
// the domain was unset.
func TestMigrationZoneIDWithoutDomain(t *testing.T) {
	s := reapply0013(t, map[string]map[string]string{
		"default": {"cloudflare.zone_id": `"0123456789abcdef0123456789abcdef"`, "cloudflare.enabled": "true"},
	})
	if v, ok := settingValue(t, s, "default", "cloudflare.zones"); ok {
		t.Errorf("zones = %s, want no row", v)
	}
	if _, ok := settingValue(t, s, "default", "cloudflare.zone_id"); ok {
		t.Error("cloudflare.zone_id is still there")
	}
	if v, _ := settingValue(t, s, "default", "cloudflare.enabled"); v != "false" {
		t.Errorf("cloudflare.enabled = %s, want false", v)
	}
}
