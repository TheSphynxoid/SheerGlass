package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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

func TestInitCreatesStateAndTokens(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	tokPath := filepath.Join(dir, "owner.token")
	var out bytes.Buffer
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", tokPath}, &out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatal(err)
	}
	owner := strings.TrimSpace(string(b))
	if owner == "" || !strings.Contains(out.String(), owner) {
		t.Errorf("owner token not printed: %s", out.String())
	}
	if !strings.Contains(strings.ToLower(out.String()), "recovery key") || !strings.Contains(strings.ToLower(out.String()), "outside") {
		t.Errorf("no recovery key instruction: %s", out.String())
	}
	// Nothing claims the master key alone protects secrets: the state
	// database holds resolved values too.
	if o := out.String(); !strings.Contains(o, "state.db") || !strings.Contains(o, "0600") || !strings.Contains(o, "alone does not protect") {
		t.Errorf("init does not say the state database is secret-bearing: %s", o)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(tokPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("owner token mode = %v", fi.Mode().Perm())
		}
	}

	// The owner token works against a server over the same state.
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(cfg.StateDir, stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	master, err := secrets.LoadMasterKey(filepath.Join(cfg.StateDir, masterKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	log := audit.New(st)
	vault := secrets.New(st, log, master)
	srv := api.New(api.Options{Store: st, Audit: log, Vault: vault, Data: newDataDriver(vault, defaultHolder())})
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	if _, err := api.NewClient(hs.URL, owner).Status(context.Background()); err != nil {
		t.Fatalf("owner token rejected: %v", err)
	}

	// A second init refuses to overwrite.
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", tokPath}, &out); err == nil {
		t.Error("second init succeeded")
	}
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
	st, err := store.Open(filepath.Join(dir, stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.New(st)
	vault := secrets.New(st, log, make([]byte, secrets.KeySize))
	ctx := context.Background()
	sizes := config.DefaultSizes()
	cs, _, err := newDataDriver(vault, defaultHolder()).Containers(ctx, "default", "a", "db", spec.Resource{Postgres: "17"})
	if err != nil {
		t.Fatal(err)
	}
	small := sizes["small"]
	if c := cs[0]; c.Image != "postgres:17-alpine" || c.CPUs != small.CPUs || c.MemoryMB != small.MemoryMB {
		t.Errorf("container image %s cpus %v memory %d", c.Image, c.CPUs, c.MemoryMB)
	}
	pw, err := vault.Resolve(ctx, "default", "a", "DB_PASSWORD")
	if err != nil || pw != cs[0].Env["POSTGRES_PASSWORD"] {
		t.Errorf("stored password does not match the container's (err %v)", err)
	}
}

// A sizes setting without small (validation requires it, so only a
// holder serving such a snapshot) is a clear error, not unlimited limits.
func TestDataDriverNeedsSmallSize(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	vault := secrets.New(st, audit.New(st), make([]byte, secrets.KeySize))
	h := settings.NewHolder("default", func(context.Context, string) (*settings.Snapshot, error) {
		return &settings.Snapshot{Sizes: map[string]config.Size{"medium": {CPUs: 1, MemoryMB: 1024}}}, nil
	})
	_, _, err = newDataDriver(vault, h).Containers(context.Background(), "default", "a", "db", spec.Resource{Postgres: "17"})
	if err == nil || !strings.Contains(err.Error(), "setting sizes has no small entry") {
		t.Errorf("err = %v", err)
	}
}

func TestServeRefusesWildcardListen(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(cfg.StateDir, stateDB))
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

	first, err := c.Register(ctx, mint(), api.NodeInfo{Name: "box", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Register(ctx, mint(), api.NodeInfo{Name: "box", Arch: "amd64"}); err == nil {
		t.Error("a plain join token re-bound a registered name")
	}
	if err := run([]string{"join-token", "-config", cfgPath, "-replace", "nosuch"}, &bytes.Buffer{}); err == nil {
		t.Error("join-token --replace accepted an unknown node")
	}
	again, err := c.Register(ctx, mint("--replace", "box"), api.NodeInfo{Name: "box", Arch: "amd64"})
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
	es, err := audit.New(st).List(ctx, "default", audit.Filter{Action: "token.join.create"})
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "state", stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("init stored %d settings", n)
	}
	es, err := audit.New(st).List(context.Background(), "default", audit.Filter{Action: settings.ActionImported})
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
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
	info, err := api.NewService(s.opts).Info(ctx, "default")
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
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
	st, err := store.Open(filepath.Join(dir, "state", stateDB))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n); err != nil || n != 0 {
		t.Errorf("settings rows = %d, %v", n, err)
	}
}

// The self-backup loop takes a new schedule without a restart, refuses an
// invalid one and keeps the running schedule, and reads the self target at
// each run.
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)

	if err := l.Restart("not a cron"); err == nil || !strings.Contains(err.Error(), "not a cron") {
		t.Errorf("invalid schedule: err = %v", err)
	}
	if got := l.Schedule(); got != "0 0 1 1 *" {
		t.Errorf("schedule after a refused restart = %q", got)
	}
	select {
	case name := <-ran:
		t.Fatalf("ran (to %s) before its schedule", name)
	case <-time.After(1200 * time.Millisecond):
	}

	if err := l.Restart("@every 1s"); err != nil {
		t.Fatal(err)
	}
	wait := func() string {
		t.Helper()
		select {
		case name := <-ran:
			return name
		case <-time.After(5 * time.Second):
			t.Fatal("the restarted loop never ran")
		}
		return ""
	}
	if got := wait(); got != "b2" {
		t.Errorf("ran to %q, want b2", got)
	}
	target.Store("offsite")
	// One run may have read the old target already; the next reads the new.
	if got := wait(); got != "offsite" {
		if got2 := wait(); got != "b2" || got2 != "offsite" {
			t.Errorf("ran to %q then %q, want offsite", got, got2)
		}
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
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
		`INSERT INTO nodes(org_id, id, name, arch, location, availability, cpus, memory_mb, disks, gpus, last_seen)
			VALUES('default', 'n-1', 'box', 'amd64', 'datacenter', 'always-on', 4, 8192, '[]', '[]', 0)`,
		`INSERT INTO specs(org_id, app, version, raw, digest, created_at) VALUES('default', 'blog', 1, 'name: [broken', 'x', 0)`,
		`INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation) VALUES('default', 'blog', 'n-1', '{}', 'd-1', 1)`,
	} {
		if _, err := s.st.DB().ExecContext(ctx, q); err != nil {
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
	st, err := srv.Service().Status(ctx, "default")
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

// The API, the assets and the UI answer on one handler, the one serve
// listens with.
func TestAPIUnderSameListener(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	tokPath := filepath.Join(dir, "owner.token")
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", tokPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatal(err)
	}
	owner := strings.TrimSpace(string(b))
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

	res := get("/v1/info", owner)
	var info api.Info
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("GET /v1/info: %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil || info.Version != version {
		t.Errorf("GET /v1/info: %+v, %v", info, err)
	}
	res = get("/v1/nope", owner)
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
	if err := run([]string{"init", "-config", cfgPath, "-owner-token-file", filepath.Join(dir, "owner.token")}, &bytes.Buffer{}); err != nil {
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
