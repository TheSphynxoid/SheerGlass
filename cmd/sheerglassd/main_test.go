package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/ui"
)

func writeConfig(t *testing.T, dir string) string {
	t.Helper()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	body := "listen: 127.0.0.1:7700\nstate_dir: " + filepath.ToSlash(filepath.Join(dir, "state")) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// defaultHolder is a settings holder whose every org has the default
// settings.
func defaultHolder() *settings.Holder {
	return settings.NewHolder("default", func(context.Context, string) (*settings.Snapshot, error) {
		return settings.Build(nil, nil)
	})
}

// The data driver is managed PostgreSQL with the small size's limits and
// its password generated once in the vault.
func TestDataDriverIsPostgres(t *testing.T) {
	dir := t.TempDir()
	st, err := storetest.Open(t, filepath.Join(dir, stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.New(st)
	vault := secrets.New(log)
	ctx := context.Background()
	sizes := config.DefaultSizes()
	if _, err := allApps(st, "default").EnsureApp(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	cs, _, err := newDataDriver(systemVault(st, vault), defaultHolder()).Containers(ctx, names.NewLegacyTable("a", nil), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db", spec.Resource{Postgres: "17"})
	if err != nil {
		t.Fatal(err)
	}
	small := sizes["small"]
	if c := cs[0]; c.Image != "postgres:17-alpine" || c.CPUs != small.CPUs || c.MemoryMB != small.MemoryMB {
		t.Errorf("container image %s cpus %v memory %d", c.Image, c.CPUs, c.MemoryMB)
	}
	pw, err := vault.Resolve(ctx, allApps(st, "default"), "a", "DB_PASSWORD")
	if err != nil || pw != cs[0].Env["POSTGRES_PASSWORD"] {
		t.Errorf("stored password does not match the container's (err %v)", err)
	}
}

// A sizes setting without small (validation requires it, so only a
// holder serving such a snapshot) is a clear error, not unlimited limits.
func TestDataDriverNeedsSmallSize(t *testing.T) {
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	vault := secrets.New(audit.New(st))
	h := settings.NewHolder("default", func(context.Context, string) (*settings.Snapshot, error) {
		return &settings.Snapshot{Sizes: map[string]config.Size{"medium": {CPUs: 1, MemoryMB: 1024}}}, nil
	})
	_, _, err = newDataDriver(systemVault(st, vault), h).Containers(context.Background(), names.NewLegacyTable("a", nil), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db", spec.Resource{Postgres: "17"})
	if err == nil || !strings.Contains(err.Error(), "setting sizes has no small entry") {
		t.Errorf("err = %v", err)
	}
}

func TestServeRefusesWildcardListen(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, bytes.Replace(b, []byte("127.0.0.1:7700"), []byte("0.0.0.0:7700"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"serve", "-config", cfgPath}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "all interfaces") {
		t.Errorf("serve err = %v", err)
	}
}

// join-token mints a single-use join token over the configured state and
// prints it; --replace mints one that may re-bind a registered node name.
func TestJoinTokenCommand(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := openBoxState(t, cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	hs := httptest.NewServer(api.New(api.Options{Store: st, Audit: audit.New(st)}).Handler())
	defer hs.Close()
	c := api.NewClient(hs.URL, "")
	ctx := context.Background()

	mint := func(extra ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"join-token", "-config", cfgPath}, extra...), &out); err != nil {
			t.Fatalf("join-token %v: %v", extra, err)
		}
		fields := strings.Fields(out.String())
		if len(fields) == 0 {
			t.Fatalf("join-token printed nothing")
		}
		if !strings.Contains(out.String(), "expires 24 hours after it is minted") {
			t.Errorf("join-token %v does not say when the token expires: %q", extra, out.String())
		}
		tok := fields[len(fields)-1]
		if strings.Count(out.String(), tok) != 1 {
			t.Errorf("token printed %d times", strings.Count(out.String(), tok))
		}
		return tok
	}

	first, err := c.Register(ctx, mint(), api.NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Register(ctx, mint(), api.NodeInfo{Name: "box", Arch: "amd64"}, ""); err == nil {
		t.Error("a plain join token re-bound a registered name")
	}
	if err := run([]string{"join-token", "-config", cfgPath, "-replace", "nosuch"}, &bytes.Buffer{}); err == nil {
		t.Error("join-token --replace accepted an unknown node")
	}
	again, err := c.Register(ctx, mint("--replace", "box"), api.NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if again.NodeID != first.NodeID {
		t.Errorf("replaced node id %s, want %s", again.NodeID, first.NodeID)
	}
	if err := run([]string{"join-token", "-config", cfgPath, "extra"}, &bytes.Buffer{}); err == nil {
		t.Error("join-token accepted a stray argument")
	}
	// Minted on the box, the audit entries name sheerglass, not the owner.
	es, err := audit.New(st).List(ctx, allApps(st, "default"), audit.Filter{Action: "token.join.create"})
	if err != nil || len(es) == 0 {
		t.Fatalf("token.join.create entries: %v, %v", es, err)
	}
	for _, e := range es {
		if e.Actor != "sheerglass" {
			t.Errorf("token.join.create actor %q, want sheerglass", e.Actor)
		}
	}
}

// init needs only the bootstrap keys and seeds no settings: the first
// `serve` imports a legacy file, or the owner sets them.
func TestInitWithBootstrapOnlyConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	st, err := openBoxState(t, filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	if err := store.Unscoped(st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 { // updates.auto_patch (TestInitTurnsPatchesOn)
		t.Errorf("init stored %d settings, want 1", n)
	}
	es, err := audit.New(st).List(context.Background(), allApps(st, "default"), audit.Filter{Action: settings.ActionImported})
	if err != nil || len(es) != 0 {
		t.Errorf("init wrote an import marker: %v, %v", es, err)
	}
}

// legacyConfig writes a pre-settings sheerglassd.yaml: the bootstrap keys
// plus settings, the Cloudflare token in a file.
func legacyConfig(t *testing.T, dir, extra string) string {
	t.Helper()
	tok := filepath.Join(dir, "cf.token")
	if err := os.WriteFile(tok, []byte("serve-test-cf-t0ken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, dir)
	body := `domain: example.test
registry: registry.example.test/team
cloudflare:
  account_id: 0123456789abcdef0123456789abcdef
  zone_id: fedcba9876543210fedcba9876543210
  api_token_file: ` + filepath.ToSlash(tok) + `
ingress:
  node: box
` + extra
	f, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(body); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The first start imports the legacy keys (no warning about them); every
// later start serves the database's values and says the file's are ignored.
func TestServeWarnsAboutIgnoredKeys(t *testing.T) {
	dir := t.TempDir()
	cfgPath := legacyConfig(t, dir, "")
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	const ignored = "sheerglassd: values in sheerglassd.yaml are ignored; remove them: "
	ctx := context.Background()

	var first bytes.Buffer
	s, err := openServer(ctx, cfgPath, &first)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(first.String(), ignored) {
		t.Errorf("first start warned about ignored keys: %s", first.String())
	}
	snap, err := s.opts.Settings.For(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Domain != "example.test" || snap.Registry != "registry.example.test/team" ||
		snap.Ingress.Node != "box" || !snap.Cloudflare.Enabled || !snap.Cloudflare.TokenSet || snap.Sizes["small"].MemoryMB != 512 {
		t.Errorf("imported settings: domain %q registry %q ingress %+v cloudflare %+v",
			snap.Domain, snap.Registry, snap.Ingress, snap.Cloudflare)
	}
	if s.opts.SettingsStore == nil || s.opts.NewCloudflare == nil || s.opts.NewCloudflare(snap.Cloudflare, "default") == nil {
		t.Error("serve's options save no settings or build no Cloudflare client")
	}
	// The API serves the imported settings.
	info, err := api.NewService(s.opts).Info(ctx, api.OwnerActor("default", api.SourceCLI))
	if err != nil || info.Domain != "example.test" || info.Registry != "registry.example.test/team" {
		t.Errorf("info = %+v, %v", info, err)
	}
	s.st.Close()

	var second bytes.Buffer
	s, err = openServer(ctx, cfgPath, &second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	want := ignored + "domain, registry, cloudflare.account_id, cloudflare.zone_id, cloudflare.api_token_file, ingress.node\n"
	if !strings.Contains(second.String(), want) {
		t.Errorf("second start log = %q, want %q", second.String(), want)
	}
	if strings.Contains(first.String()+second.String(), "serve-test-cf-t0ken") {
		t.Error("the Cloudflare token was logged")
	}
}

// A legacy value the settings registry refuses stops serve, naming the key,
// the file and the rule; nothing is imported.
func TestServeRefusesInvalidLegacyValue(t *testing.T) {
	dir := t.TempDir()
	cfgPath := legacyConfig(t, dir, "sizes:\n  tiny:\n    cpus: 0\n    memory_mb: 64\n")
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"serve", "-config", cfgPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("serve started with an invalid legacy value")
	}
	for _, w := range []string{"sizes", filepath.Base(cfgPath), "cpus must be more than 0"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error lacks %q: %v", w, err)
		}
	}
	st, err := openBoxState(t, filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	if err := store.Unscoped(st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM settings WHERE key<>?`, autoPatchKey).Scan(&n); err != nil || n != 0 {
		t.Errorf("settings rows beside init's = %d, %v", n, err)
	}
}

// With a key that isn't the database's, serve and every command on the box
// stop, say what to do, and change nothing.
func TestAnotherMasterKeyIsRefused(t *testing.T) {
	b := newBox(t)
	if err := b.st.Close(); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadServer(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, dbPath := filepath.Join(cfg.StateDir, masterKeyFile), filepath.Join(cfg.StateDir, stateDB)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.InitMasterKey(keyPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	box := b.readFile(t, b.boxToken)
	asRoot(t, true)
	for _, args := range [][]string{
		{"serve", "-config", b.cfg},
		{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken},
		{"revoke-legacy-tokens", "-config", b.cfg, "-box-token-file", b.boxToken},
		{"join-token", "-config", b.cfg},
	} {
		err := run(args, &bytes.Buffer{})
		if !errors.Is(err, store.ErrWrongMasterKey) {
			t.Errorf("%s with another key: %v", args[0], err)
			continue
		}
		for _, want := range []string{keyPath, "nothing was changed", "The master key is missing"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the error lacks %q: %v", args[0], want, err)
			}
		}
	}
	if after, err := os.ReadFile(dbPath); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the database changed (%v)", err)
	}
	if fi, err := os.Stat(dbPath + "-wal"); err == nil && fi.Size() > 0 {
		t.Error("something was written to the write-ahead log")
	}
	if b.readFile(t, b.boxToken) != box {
		t.Error("box.token changed")
	}
}

// The self-backup loop takes a new schedule without a restart, refuses an
// invalid one and keeps the running schedule, and reads the self target at
// each run. It runs on a fake clock, stepped to each due time.
func TestSelfBackupLoopRestart(t *testing.T) {
	var target atomic.Value
	target.Store("b2")
	ran := make(chan string, 16)
	l, err := newSelfBackupLoop("0 0 1 1 *",
		func(context.Context) string { return target.Load().(string) },
		func(_ context.Context, name string) { ran <- name })
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 11, 10, 0, 0, 0, time.Local)
	fk := clock.NewFake(start)
	l.clk = fk
	// The constructor's own Restart leaves a change pending. Left there,
	// the loop's first wait could end in the first step's Advance with
	// both its timer and that change ready, and a pick of the change would
	// skip New Year's run. Taken here, the loop starts on its one wait.
	<-l.changed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)
	fk.BlockUntil(1) // waiting for New Year

	if err := l.Restart("not a cron"); err == nil || !strings.Contains(err.Error(), "not a cron") {
		t.Errorf("invalid schedule: err = %v", err)
	}
	if got := l.Schedule(); got != "0 0 1 1 *" {
		t.Errorf("schedule after a refused restart = %q", got)
	}
	// step runs the loop to its next due time, d from now, and returns the
	// target of every run that happened up to the loop's next wait.
	step := func(d time.Duration) []string {
		t.Helper()
		mark := fk.Mark()
		fk.Advance(d)
		fk.BlockUntilNew(mark, 1) // the run ended: the loop waits again
		var got []string
		for {
			select {
			case name := <-ran:
				got = append(got, name)
			default:
				return got
			}
		}
	}
	// Nothing ran before its schedule: New Year's run is the first.
	newYear := time.Date(2027, 1, 1, 0, 0, 0, 0, time.Local)
	if got := step(newYear.Sub(start)); len(got) != 1 || got[0] != "b2" {
		t.Errorf("runs up to New Year: %q, want one, to b2", got)
	}

	mark := fk.Mark()
	if err := l.Restart("@every 1s"); err != nil {
		t.Fatal(err)
	}
	fk.BlockUntilNew(mark, 1) // the loop took the new schedule
	if got := step(time.Second); len(got) != 1 || got[0] != "b2" {
		t.Errorf("restarted loop ran %q, want once to b2", got)
	}
	target.Store("offsite")
	if got := step(time.Second); len(got) != 1 || got[0] != "offsite" {
		t.Errorf("after the target changed, ran %q, want once to offsite", got)
	}
	if err := l.Restart("0 0 1 1 *"); err != nil {
		t.Fatal(err)
	}
	if got := l.Schedule(); got != "0 0 1 1 *" {
		t.Errorf("schedule = %q", got)
	}
}

// A save of the Backups settings restarts serve's self-backup loop on the
// new schedule.
func TestServeReschedulesSelfBackup(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	var logw bytes.Buffer
	srv, loop, err := s.start(ctx, &logw)
	if err != nil {
		t.Fatal(err)
	}
	if got := loop.Schedule(); got != config.DefaultBackupSchedule {
		t.Errorf("schedule = %q, want %q", got, config.DefaultBackupSchedule)
	}
	res, err := srv.Service().SaveSettings(ctx, api.OwnerActor("default", api.SourceCLI),
		api.SettingsRequest{Values: map[string]json.RawMessage{"backup.schedule": json.RawMessage(`"0 4 * * *"`)}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 || len(res.Effects) == 0 || !strings.HasPrefix(res.Effects[0], "Next state backup ") {
		t.Errorf("result = %+v", res)
	}
	if got := loop.Schedule(); got != "0 4 * * *" {
		t.Errorf("schedule after the save = %q", got)
	}
	if strings.Contains(logw.String(), "recomposed at start") {
		t.Errorf("a fresh start recomposed: %s", logw.String())
	}
}

// A recompose that fails at start does not stop serve: it is logged and
// Status warns of it.
func TestServeStartsWhenStartupRecomposeFails(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	// A node holding an app whose stored spec no longer parses: composing
	// its backup jobs fails.
	for _, q := range []string{
		`INSERT INTO nodes(id, name, arch, location, availability, cpus, memory_mb, disks, gpus, last_seen)
			VALUES('n-1', 'box', 'amd64', 'datacenter', 'always-on', 4, 8192, '[]', '[]', 0)`,
		`INSERT INTO node_grants(node_id, org_id, created_at, created_by) VALUES('n-1', 'default', 0, 'test')`,
		`INSERT INTO specs(org_id, app, version, raw, created_at) VALUES('default', 'blog', 1, 'name: [broken', 0)`,
		`INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation) VALUES('default', 'blog', 'n-1', '{}', 'd-1', 1)`,
	} {
		if err := storetest.Exec(ctx, s.st, q); err != nil {
			t.Fatal(err)
		}
	}
	var logw bytes.Buffer
	srv, _, err := s.start(ctx, &logw)
	if err != nil {
		t.Fatalf("a failed startup recompose stopped serve: %v", err)
	}
	if !strings.Contains(logw.String(), "recompose at start") {
		t.Errorf("log = %q", logw.String())
	}
	st, err := srv.Service().Status(ctx, api.OwnerActor("default", api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range st.Warnings {
		found = found || w.Kind == api.WarnSettingApply
	}
	if !found {
		t.Errorf("warnings = %+v, want a setting-apply warning", st.Warnings)
	}
}

// A damaged audit entry is reported by audit --verify; it doesn't stop the
// server from starting.
func TestServeStartsWithADamagedAuditLog(t *testing.T) {
	dir := t.TempDir()
	cfgPath := legacyConfig(t, dir, "") // its import looks for its marker in the log
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	start := func() error {
		s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
		if err != nil {
			return err
		}
		defer s.st.Close()
		if _, _, err = s.start(ctx, &bytes.Buffer{}); err != nil {
			return err
		}
		_, err = store.Unscoped(s.st, "damage the log").ExecContext(ctx, `UPDATE audit SET data_enc=old_hashes_enc`)
		return err
	}
	for i := range 2 {
		if err := start(); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
	}
}

// The API, the assets and the UI answer on one handler, the one serve
// listens with.
func TestAPIUnderSameListener(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	tokPath := filepath.Join(dir, "box.token")
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", tokPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatal(err)
	}
	box := strings.TrimSpace(string(b))
	ctx := context.Background()
	s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	srv, _, err := s.start(ctx, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.handler(srv)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(h)
	defer hs.Close()

	get := func(path, token string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, hs.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		return res
	}

	res := get("/v1/info", box)
	var info api.Info
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("GET /v1/info: %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil || info.Version != version {
		t.Errorf("GET /v1/info: %+v, %v", info, err)
	}
	res = get("/v1/nope", box)
	var eb api.ErrorBody
	if res.StatusCode != http.StatusNotFound || json.NewDecoder(res.Body).Decode(&eb) != nil || eb.Error != "not found" {
		t.Errorf("GET /v1/nope: %d %+v", res.StatusCode, eb)
	}
	if res := get("/v1/info", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /v1/info without a token: %d", res.StatusCode)
	}
	res = get("/sign-in", "")
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("GET /sign-in: %d, CSP %q", res.StatusCode, res.Header.Get("Content-Security-Policy"))
	}
	for _, p := range []string{"/llms.txt", "/docs/agents.md"} {
		if res := get(p, ""); res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/") {
			t.Errorf("GET %s without signing in: %d %q", p, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
	if res := get("/docs/nope.md", ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("GET /docs/nope.md: %d", res.StatusCode)
	}
	if res := get("/", ""); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("GET /: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	assets, err := ui.LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	if res := get(assets.Path("app.css"), ""); res.StatusCode != http.StatusOK || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("GET app.css: %d", res.StatusCode)
	}
	// A browser that reached the API by a name other than the listen
	// address (a rebound name) is refused; the same request by IP is not.
	req, err := http.NewRequest(http.MethodGet, hs.URL+"/v1/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "rebind.example:8443"
	req.Header.Set("Authorization", "Bearer "+box)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("a browser's GET /v1/info by another name: %v %v", res, err)
	} else {
		res.Body.Close()
	}
	req.Host = ""
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusOK {
		t.Errorf("a browser's GET /v1/info by address: %v %v", res, err)
	} else {
		res.Body.Close()
	}
}

// An M1 config that left values empty or zero (M1's "use the default") and
// kept the old example's Cloudflare placeholders with no token file starts:
// those values count as unset.
func TestServeStartsOnM1ConfigWithDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	body := `domain: example.test
registry: registry.example.test/team
cloudflare:
  account_id: "<cloudflare-account-id>"
  zone_id: "<cloudflare-zone-id>"
  api_token_file: ""
ingress:
  node: box
  edge_subnet: ""
  local_port: 0
  caddy_image: ""
  cloudflared_image: ""
backup:
  schedule: ""
telemetry:
  metrics_retention: ""
  logs_retention: ""
  vm_port: 0
  vl_port: 0
`
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(body); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("serve refused an M1 config: %v", err)
	}
	defer s.st.Close()
	snap, err := s.opts.Settings.For(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Ingress.LocalPort != config.DefaultIngressLocalPort || snap.Ingress.EdgeSubnet != config.DefaultEdgeSubnet ||
		snap.Backup.Schedule != config.DefaultBackupSchedule || snap.Cloudflare.AccountID != "" || snap.Cloudflare.Enabled {
		t.Errorf("settings: ingress %+v backup %+v cloudflare %+v", snap.Ingress, snap.Backup, snap.Cloudflare)
	}
}
