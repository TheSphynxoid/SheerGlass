package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
)

const legacyFile = "testdata/legacy-sheerglassd.yaml"

// legacyToken is the content of testdata/cloudflare.token.
const legacyToken = "legacy-cf-token-from-file-9d2b"

func loadLegacy(t *testing.T) *config.Legacy {
	t.Helper()
	l, err := config.LoadLegacy(legacyFile)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// importedKeys are the keys an import of the testdata file writes: every
// key the file sets, plus the two switches derived from it.
var importedKeys = []string{
	"domain", "registry",
	"cloudflare.enabled", "cloudflare.account_id", "cloudflare.zones", "cloudflare.api_token",
	"ingress.node", "ingress.edge_subnet", "ingress.local_port", "ingress.caddy_image", "ingress.cloudflared_image",
	"backup.schedule", "backup.targets", "backup.self_target",
	"telemetry.enabled", "telemetry.node", "telemetry.images", "telemetry.metrics_retention", "telemetry.logs_retention",
	"telemetry.vm_port", "telemetry.vl_port",
	"sizes",
}

func TestLegacyKeysAreSettings(t *testing.T) {
	for _, k := range loadLegacy(t).Keys {
		if _, ok := Lookup(k); !ok {
			t.Errorf("LoadLegacy lists %q, which is not a setting", k)
		}
	}
}

func TestImportLegacyYAML(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	res, err := Import(ctx, f.s, allApps(f.st, "default"), loadLegacy(t), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Imported || !slices.Equal(res.Keys, importedKeys) || len(res.Warnings) != 0 {
		t.Fatalf("result = %+v", res)
	}
	snap, rows, err := f.s.Load(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	want := &Snapshot{
		Domain: "example.test", Registry: "registry.example.test/team",
		Cloudflare: Cloudflare{Enabled: true, AccountID: "0123456789abcdef0123456789abcdef",
			Zones: []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "example.test"}}, TokenSet: true},
		Ingress: config.IngressConf{Node: "box", EdgeSubnet: "10.9.9.0/24", LocalPort: 18081,
			CaddyImage: "caddy:2.9", CloudflaredImage: "cloudflare/cloudflared:2025.1.0",
			VerifyPort: config.DefaultVerifyPort},
		Public: Public{Mode: PublicOff},
		Sizes: map[string]config.Size{"small": {CPUs: 0.5, MemoryMB: 768}, "medium": {CPUs: 1, MemoryMB: 1024},
			"large": {CPUs: 4, MemoryMB: 4096}},
		Backup: config.BackupConf{SelfTarget: "offsite", Schedule: "30 2 * * *", Targets: []config.TargetConf{{
			Name: "offsite", Repo: "sftp:backup@backup.example.test:/srv/restic",
			PasswordSecret: "RESTIC_OFFSITE_PASSWORD", Offbox: true, PricePerGBMonth: 0.006}}},
		Telemetry: config.TelemetryConf{Node: "box", Images: map[string]string{
			"otel":            "otel/opentelemetry-collector-contrib:0.120.0",
			"victoriametrics": "victoriametrics/victoria-metrics:v1.110.0",
			"victorialogs":    "victoriametrics/victoria-logs:v1.10.0"},
			MetricsRetention: "90d", LogsRetention: "4w", VMPort: 28428, VLPort: 29428},
		TelemetryEnabled:          true,
		ListenPlainHTTP:           true,
		ChecklistDismissed:        []string{},
		AgentMaxGrantDays:         DefaultMaxGrantDays,
		AgentExtraRisky:           []string{},
		SMTP:                      SMTP{Port: DefaultSMTPPort, TLS: SMTPStartTLS},
		NotifyAllowedPrivateHosts: []string{},
		Cleanup:                   Cleanup{Time: "04:00", Threshold: 80, Keep: 3},
		Tailnet:                   Tailnet{Image: DefaultTailnetImage, Subnet: DefaultTailnetSubnet},
	}
	if !reflect.DeepEqual(snap, want) {
		t.Errorf("snapshot =\n%+v\nwant\n%+v", snap, want)
	}
	for k, r := range rows {
		if r.UpdatedBy != importActor {
			t.Errorf("row %s updated by %q", k, r.UpdatedBy)
		}
	}
	es := f.entries(t, "default", ActionImported)
	if len(es) != 1 {
		t.Fatalf("%s entries = %d, want 1", ActionImported, len(es))
	}
	e := es[0]
	if e.Actor != importActor || e.Source != audit.SourceSystem || e.Target != "settings" {
		t.Errorf("entry = %+v", e)
	}
	var keys []string
	remarshal(t, e.Data["keys"], &keys)
	if !slices.Equal(keys, importedKeys) {
		t.Errorf("entry keys = %q", keys)
	}
	if n := len(f.entries(t, "default", ActionChange)); n != 0 {
		t.Errorf("%s entries = %d, want none", ActionChange, n)
	}
	if ok, err := f.s.Imported(ctx, allApps(f.st, "default")); err != nil || !ok {
		t.Errorf("Imported = %v, %v", ok, err)
	}
}

func remarshal(t *testing.T, in, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
}

// importLeaks reports where value appears in the store's settings rows, its audit
// entries and res. It names places, never the value.
func importLeaks(t *testing.T, f storeFixture, res ImportResult, value string) []string {
	t.Helper()
	var where []string
	rs, err := storetest.Read(t, f.st).QueryContext(context.Background(), `SELECT key, value, updated_by FROM settings`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var k, v, by string
		if err := rs.Scan(&k, &v, &by); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(k+v+by, value) {
			where = append(where, "settings row "+k)
		}
	}
	for _, e := range f.entries(t, "default", "") {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), value) {
			where = append(where, fmt.Sprintf("audit entry #%d (%s)", e.Seq, e.Action))
		}
	}
	if strings.Contains(fmt.Sprintf("%#v", res), value) {
		where = append(where, "the ImportResult")
	}
	return where
}

func TestImportTokenFileToVault(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	res, err := Import(ctx, f.s, allApps(f.st, "default"), loadLegacy(t), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := Lookup("cloudflare.api_token")
	got, err := f.vault.Resolve(ctx, allApps(f.st, "default"), PlatformApp, e.VaultName)
	if err != nil {
		t.Fatal(err)
	}
	if got != legacyToken {
		t.Error("the vault does not hold the token file's content (trimmed)")
	}
	if where := importLeaks(t, f, res, legacyToken); len(where) > 0 {
		t.Errorf("the token appears in %s", strings.Join(where, ", "))
	}
}

func TestImportRunsOnceDatabaseWins(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	l := loadLegacy(t)
	if _, err := Import(ctx, f.s, allApps(f.st, "default"), l, os.ReadFile); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "registry", "registry.example.test/new")); err != nil {
		t.Fatal(err)
	}
	res, err := Import(ctx, f.s, allApps(f.st, "default"), loadLegacy(t), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported {
		t.Errorf("second import ran: %+v", res)
	}
	snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Registry != "registry.example.test/new" {
		t.Errorf("registry = %q, want registry.example.test/new", snap.Registry)
	}
	if !slices.Contains(IgnoredKeys(l), "registry") {
		t.Errorf("IgnoredKeys = %v, want registry listed", IgnoredKeys(l))
	}
	if n := len(f.entries(t, "default", ActionImported)); n != 1 {
		t.Errorf("%s entries = %d, want 1", ActionImported, n)
	}
}

// Resetting every key empties the settings table; the import marker still
// keeps a restart with the old file from importing it again.
func TestImportAfterResetImportsNothing(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, err := Import(ctx, f.s, allApps(f.st, "default"), loadLegacy(t), os.ReadFile); err != nil {
		t.Fatal(err)
	}
	_, rows, err := f.s.Load(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	byGroup := map[Group]map[string]json.RawMessage{}
	for k := range rows {
		e, _ := Lookup(k)
		if byGroup[e.Group] == nil {
			byGroup[e.Group] = map[string]json.RawMessage{}
		}
		byGroup[e.Group][k] = json.RawMessage("null")
	}
	// One null save per group: each group's switch resets with its keys.
	for _, g := range Groups() {
		if byGroup[g] == nil {
			continue
		}
		if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), byGroup[g]); err != nil {
			t.Fatalf("reset %s: %v", g, err)
		}
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows after reset = %d", n)
	}
	if empty, _ := f.s.Empty(ctx, allApps(f.st, "default")); !empty {
		t.Fatal("table not empty after reset")
	}

	// Restart: a fresh Store over the same database, the same file.
	s2 := NewStore(f.vault, f.log)
	res, err := Import(ctx, s2, allApps(f.st, "default"), loadLegacy(t), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported || len(res.Keys) != 0 {
		t.Errorf("import after reset = %+v", res)
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Errorf("rows after restart = %d, want 0", n)
	}
	if n := len(f.entries(t, "default", ActionImported)); n != 1 {
		t.Errorf("%s entries = %d, want 1", ActionImported, n)
	}
}

func TestImportMissingTokenFileLeavesCloudflareOff(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.token")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(t.TempDir(), "missing.token"), empty} {
		f := newStoreFixture(t)
		ctx := context.Background()
		l := loadLegacy(t)
		l.Cloudflare.APITokenFile = file
		res, err := Import(ctx, f.s, allApps(f.st, "default"), l, os.ReadFile)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(file), err)
		}
		if !res.Imported || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], file) ||
			!strings.Contains(res.Warnings[0], "cloudflare.api_token") {
			t.Errorf("%s: result = %+v", filepath.Base(file), res)
		}
		if slices.Contains(res.Keys, "cloudflare.api_token") || slices.Contains(res.Keys, "cloudflare.enabled") {
			t.Errorf("%s: keys = %v", filepath.Base(file), res.Keys)
		}
		snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
		if err != nil {
			t.Fatal(err)
		}
		cf := snap.Cloudflare
		if cf.Enabled || cf.TokenSet || cf.AccountID != "0123456789abcdef0123456789abcdef" ||
			!slices.Equal(cf.Zones, []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "example.test"}}) {
			t.Errorf("%s: cloudflare = %+v", filepath.Base(file), cf)
		}
	}
}

// An invalid legacy value fails the import with the key, the file and the
// rule; nothing is written.
func TestImportInvalidValueWritesNothing(t *testing.T) {
	for _, c := range []struct {
		name  string
		edit  func(*config.Legacy)
		wants []string
	}{
		{"uppercase domain", func(l *config.Legacy) { l.Domain = "Example.TEST" }, []string{"domain", "lowercase"}},
		{"registry without namespace", func(l *config.Legacy) { l.Registry = "registry.example.test" },
			[]string{"registry", "host and namespace"}},
		{"unknown telemetry image", func(l *config.Legacy) { l.Telemetry.Images["grafana"] = "grafana/grafana:11" },
			[]string{"telemetry.images", "not a telemetry image"}},
		{"cloudflare without zone", func(l *config.Legacy) { l.Cloudflare.ZoneID = "" },
			[]string{"cloudflare.enabled", "cloudflare.zones"}},
	} {
		f := newStoreFixture(t)
		ctx := context.Background()
		l := loadLegacy(t)
		c.edit(l)
		res, err := Import(ctx, f.s, allApps(f.st, "default"), l, os.ReadFile)
		if err == nil {
			t.Errorf("%s: import succeeded: %+v", c.name, res)
			continue
		}
		for _, w := range append(c.wants, legacyFile) {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error lacks %q: %v", c.name, w, err)
			}
		}
		if strings.Contains(err.Error(), legacyToken) {
			t.Errorf("%s: the error carries the token", c.name)
		}
		if res.Imported {
			t.Errorf("%s: result = %+v", c.name, res)
		}
		if n := f.rowCount(t, "default"); n != 0 {
			t.Errorf("%s: rows = %d", c.name, n)
		}
		if es := f.entries(t, "default", ""); len(es) != 0 {
			t.Errorf("%s: audit entries = %d", c.name, len(es))
		}
		if ms, _ := f.vault.List(ctx, allApps(f.st, "default"), PlatformApp); len(ms) != 0 {
			t.Errorf("%s: vault holds %d secrets", c.name, len(ms))
		}
	}
}

func TestImportSkipsFileWithoutLegacyKeys(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	res, err := Import(ctx, f.s, allApps(f.st, "default"), &config.Legacy{Path: "sheerglassd.yaml"}, os.ReadFile)
	if err != nil || res.Imported {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if es := f.entries(t, "default", ""); len(es) != 0 {
		t.Errorf("audit entries = %d, want none (no marker either)", len(es))
	}
	if IgnoredKeys(&config.Legacy{}) != nil {
		t.Error("IgnoredKeys of a bootstrap-only file is not empty")
	}
}

// Keys the database already holds win over the file even on the first
// import.
func TestImportKeepsStoredValues(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "domain", "db.example.test")); err != nil {
		t.Fatal(err)
	}
	res, err := Import(ctx, f.s, allApps(f.st, "default"), loadLegacy(t), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Imported || slices.Contains(res.Keys, "domain") || !slices.Contains(res.Keys, "registry") {
		t.Errorf("result = %+v", res)
	}
	snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Domain != "db.example.test" || snap.Registry != "registry.example.test/team" {
		t.Errorf("domain %q, registry %q", snap.Domain, snap.Registry)
	}
	// The imported zone is named by the domain that is kept.
	if want := []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "db.example.test"}}; !slices.Equal(snap.Cloudflare.Zones, want) {
		t.Errorf("zones = %+v, want %+v", snap.Cloudflare.Zones, want)
	}
}

// A first import whose every value the database already holds still writes
// the marker, so a later reset is not undone by the next start.
func TestImportMarkerWhenDatabaseHoldsEveryKey(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "domain", "db.example.test")); err != nil {
		t.Fatal(err)
	}
	l := &config.Legacy{Path: "sheerglassd.yaml", Domain: "file.example.test", Keys: []string{"domain"}}
	res, err := Import(ctx, f.s, allApps(f.st, "default"), l, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Imported || len(res.Keys) != 0 {
		t.Errorf("first import = %+v, want the marker with no keys", res)
	}
	if ok, _ := f.s.Imported(ctx, allApps(f.st, "default")); !ok {
		t.Fatal("no import marker")
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"domain": json.RawMessage("null")}); err != nil {
		t.Fatal(err)
	}
	res, err = Import(ctx, f.s, allApps(f.st, "default"), l, os.ReadFile)
	if err != nil || res.Imported {
		t.Errorf("second import = %+v, %v", res, err)
	}
	snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
	if err != nil || snap.Domain != "" {
		t.Errorf("domain after reset and restart = %q, %v", snap.Domain, err)
	}
}

// M1 read "" and 0 as "use the default" for these keys, and never looked
// at the Cloudflare ids while api_token_file was empty. A config M1 ran
// must import: those values count as unset.
func TestImportSkipsM1Defaults(t *testing.T) {
	const head = "domain: example.test\nregistry: registry.example.test/team\n"
	for _, c := range []struct {
		name, yaml string
		skipped    []string
	}{
		{"empty edge subnet", head + "ingress:\n  node: box\n  edge_subnet: \"\"\n",
			[]string{"ingress.edge_subnet"}},
		{"zero local port", head + "ingress:\n  local_port: 0\n  caddy_image: \"\"\n  cloudflared_image: \"\"\n",
			[]string{"ingress.local_port", "ingress.caddy_image", "ingress.cloudflared_image"}},
		{"placeholder cloudflare ids without a token file",
			head + "cloudflare:\n  account_id: \"<cloudflare-account-id>\"\n  zone_id: \"<cloudflare-zone-id>\"\n  api_token_file: \"\"\n",
			[]string{"cloudflare.account_id", "cloudflare.zones", "cloudflare.api_token"}},
		{"empty backup schedule", head + "backup:\n  schedule: \"\"\n  self_target: \"\"\n",
			[]string{"backup.schedule", "backup.self_target"}},
		{"zero telemetry values",
			head + "telemetry:\n  node: \"\"\n  metrics_retention: \"\"\n  logs_retention: \"\"\n  vm_port: 0\n  vl_port: 0\n",
			[]string{"telemetry.node", "telemetry.metrics_retention", "telemetry.logs_retention", "telemetry.vm_port", "telemetry.vl_port"}},
		{"empty registry", "domain: example.test\nregistry: \"\"\n", []string{"registry"}},
	} {
		f := newStoreFixture(t)
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "sheerglassd.yaml")
		if err := os.WriteFile(path, []byte(c.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := config.LoadLegacy(path)
		if err != nil {
			t.Fatal(err)
		}
		res, err := Import(ctx, f.s, allApps(f.st, "default"), l, os.ReadFile)
		if err != nil {
			t.Errorf("%s: import failed: %v", c.name, err)
			continue
		}
		if !res.Imported || !slices.Contains(res.Keys, "domain") {
			t.Errorf("%s: result = %+v", c.name, res)
		}
		for _, k := range c.skipped {
			if slices.Contains(res.Keys, k) {
				t.Errorf("%s: imported %s", c.name, k)
			}
		}
		if len(res.Warnings) != 0 {
			t.Errorf("%s: warnings = %q", c.name, res.Warnings)
		}
		if _, _, err := f.s.Load(ctx, allApps(f.st, "default")); err != nil {
			t.Errorf("%s: load after import: %v", c.name, err)
		}
	}
}
