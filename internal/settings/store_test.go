package settings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const testToken = "cf-token-must-never-leak-5c1e"

type storeFixture struct {
	s     *Store
	st    *store.Store
	vault *secrets.Vault
	log   *audit.Log
}

func newStoreFixture(t *testing.T) storeFixture {
	t.Helper()
	dir := t.TempDir()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log)
	return storeFixture{s: NewStore(vault, log), st: st, vault: vault, log: log}
}

func (f storeFixture) rowCount(t *testing.T, org string) int {
	t.Helper()
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM settings WHERE org_id=?`, org).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f storeFixture) entries(t *testing.T, org, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, org), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestCommitIsOneGroupOneTxOneEntry(t *testing.T) {
	f := newStoreFixture(t)
	ctx := audit.WithSource(context.Background(), audit.SourceUI)
	snap, changes, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t,
		"ingress.node", "box",
		"ingress.local_port", 18081,
		"ingress.caddy_image", "caddy:2.9",
	))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Ingress.Node != "box" || snap.Ingress.LocalPort != 18081 || snap.Ingress.CaddyImage != "caddy:2.9" {
		t.Fatalf("snapshot ingress = %+v", snap.Ingress)
	}
	if len(changes) != 3 {
		t.Fatalf("changes = %+v", changes)
	}
	if n := f.rowCount(t, "default"); n != 3 {
		t.Fatalf("rows = %d, want 3", n)
	}
	es := f.entries(t, "default", "settings.change")
	if len(es) != 1 {
		t.Fatalf("settings.change entries = %d, want 1", len(es))
	}
	if all := f.entries(t, "default", ""); len(all) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(all))
	}
	e := es[0]
	if e.Target != "ingress" || e.Actor != "owner" || e.Source != audit.SourceUI || e.Data["group"] != "ingress" {
		t.Fatalf("entry = %+v", e)
	}
	cs, _ := e.Data["changes"].([]any)
	if len(cs) != 3 {
		t.Fatalf("entry changes = %v", e.Data["changes"])
	}
	first, _ := cs[0].(map[string]any)
	if first["key"] != "ingress.node" || first["old"] != nil || first["new"] != "box" {
		t.Fatalf("first change = %v", first)
	}

	// Load sees the same.
	got, rows, err := f.s.Load(context.Background(), allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Ingress.LocalPort != 18081 || len(rows) != 3 || rows["ingress.node"].UpdatedBy != "owner" ||
		string(rows["ingress.node"].Value) != `"box"` || rows["ingress.node"].UpdatedAt.IsZero() {
		t.Fatalf("load = %+v, rows = %+v", got.Ingress, rows)
	}

	// Saving the same values again changes nothing and audits nothing.
	_, changes, err = f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "ingress.node", "box"))
	if err != nil || len(changes) != 0 {
		t.Fatalf("unchanged save: changes = %+v, err = %v", changes, err)
	}
	if es := f.entries(t, "default", "settings.change"); len(es) != 1 {
		t.Fatalf("settings.change entries after a no-op save = %d", len(es))
	}
}

func TestCommitRefusesMixedGroups(t *testing.T) {
	f := newStoreFixture(t)
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), vals(t,
		"cloudflare.account_id", "0123456789abcdef0123456789abcdef",
		"ingress.node", "box",
	))
	if !errors.Is(err, ErrGroups) {
		t.Fatalf("err = %v, want ErrGroups", err)
	}
	for _, want := range []string{"Cloudflare", "Ingress"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows = %d", n)
	}
}

func TestCommitRefusesUnknownAndEmpty(t *testing.T) {
	f := newStoreFixture(t)
	if _, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), vals(t, "ingress.nope", 1)); err == nil ||
		!strings.Contains(err.Error(), "ingress.nope") {
		t.Fatalf("unknown key err = %v", err)
	}
	if _, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), nil); err == nil {
		t.Fatal("empty save accepted")
	}
}

func TestNullResetsToDefault(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "ingress.local_port", 19000)); err != nil {
		t.Fatal(err)
	}
	snap, changes, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"),
		map[string]json.RawMessage{"ingress.local_port": json.RawMessage("null")})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Ingress.LocalPort != config.DefaultIngressLocalPort {
		t.Fatalf("local port = %d, want default %d", snap.Ingress.LocalPort, config.DefaultIngressLocalPort)
	}
	if len(changes) != 1 || string(changes[0].Old) != "19000" || changes[0].New != nil {
		t.Fatalf("changes = %+v", changes)
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows = %d, want 0", n)
	}
	es := f.entries(t, "default", "settings.change")
	if len(es) != 2 {
		t.Fatalf("entries = %d", len(es))
	}
	c := es[1].Data["changes"].([]any)[0].(map[string]any)
	if c["old"] != float64(19000) || c["new"] != nil {
		t.Fatalf("reset change = %v", c)
	}
}

func TestInvalidGroupWritesNothing(t *testing.T) {
	f := newStoreFixture(t)
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), vals(t,
		"ingress.node", "box",
		"ingress.edge_subnet", "10.0.0.0/30",
		"ingress.local_port", 18081,
	))
	if err == nil || !strings.Contains(err.Error(), "ingress.edge_subnet") {
		t.Fatalf("err = %v, want one naming ingress.edge_subnet", err)
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows = %d, want 0", n)
	}
	if es := f.entries(t, "default", ""); len(es) != 0 {
		t.Fatalf("audit entries = %d, want 0", len(es))
	}
}

// leaks reports where (never what) the token appears in the audit log, the
// settings table and the given error and changes.
func leaks(t *testing.T, f storeFixture, org string, extra ...any) []string {
	t.Helper()
	var where []string
	for _, e := range f.entries(t, org, "") {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), testToken) {
			where = append(where, fmt.Sprintf("audit entry %d (%s)", e.Seq, e.Action))
		}
	}
	rows, err := storetest.Read(t, f.st).QueryContext(context.Background(), `SELECT key, value FROM settings`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(k+v, testToken) {
			where = append(where, "settings row "+k)
		}
	}
	for i, x := range extra {
		if strings.Contains(fmt.Sprintf("%+v", x), testToken) {
			where = append(where, fmt.Sprintf("returned value #%d (%T)", i, x))
		}
	}
	return where
}

func TestSecretSettingGoesToVault(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	snap, changes, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t,
		"cloudflare.api_token", testToken,
		"cloudflare.account_id", "0123456789abcdef0123456789abcdef",
	))
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Cloudflare.TokenSet {
		t.Fatal("snapshot: token not set")
	}
	got, err := f.vault.Resolve(ctx, allApps(f.st, "default"), PlatformApp, "CLOUDFLARE_API_TOKEN")
	if err != nil || got != testToken {
		t.Fatalf("vault _platform/CLOUDFLARE_API_TOKEN holds the token = %v, err = %v", got == testToken, err)
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM settings WHERE key='cloudflare.api_token'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("settings rows for the token = %d, %v", n, err)
	}
	if n := f.rowCount(t, "default"); n != 1 {
		t.Fatalf("rows = %d, want 1 (account_id)", n)
	}
	var secretChange *Change
	for i := range changes {
		if changes[i].Key == "cloudflare.api_token" {
			secretChange = &changes[i]
		}
	}
	if secretChange == nil || !secretChange.Secret || secretChange.Old != nil || secretChange.New != nil {
		t.Fatalf("secret change = %+v", secretChange)
	}
	// One settings.change entry for the group, plus the vault's own secret.set.
	es := f.entries(t, "default", "settings.change")
	if len(es) != 1 {
		t.Fatalf("settings.change entries = %d", len(es))
	}
	if ss := f.entries(t, "default", "secret.set"); len(ss) != 1 || ss[0].Target != PlatformApp+"/CLOUDFLARE_API_TOKEN" {
		t.Fatalf("secret.set entries = %d", len(ss))
	}
	var sawSecret bool
	for _, c := range es[0].Data["changes"].([]any) {
		m := c.(map[string]any)
		if m["key"] == "cloudflare.api_token" {
			sawSecret = m["secret"] == true
			if _, ok := m["new"]; ok {
				t.Error("secret change carries a new value field")
			}
		}
	}
	if !sawSecret {
		t.Fatal("settings.change lacks {key: cloudflare.api_token, secret: true}")
	}
	if w := leaks(t, f, "default", snap, changes); len(w) > 0 {
		t.Fatalf("token found in: %s", strings.Join(w, ", "))
	}
	// Load reports it set from the vault.
	loaded, rows, err := f.s.Load(ctx, allApps(f.st, "default"))
	if err != nil || !loaded.Cloudflare.TokenSet {
		t.Fatalf("load: token set = %v, err = %v", loaded != nil && loaded.Cloudflare.TokenSet, err)
	}
	if _, ok := rows["cloudflare.api_token"]; ok {
		t.Fatal("load returned a row for the secret")
	}
}

func TestSecretSettingErrorsNeverQuoteValue(t *testing.T) {
	f := newStoreFixture(t)
	// A secret given as a non-string, with a non-secret error alongside.
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), map[string]json.RawMessage{
		"cloudflare.api_token":  json.RawMessage(`{"t":"` + testToken + `"}`),
		"cloudflare.account_id": json.RawMessage(`"not an id!"`),
	})
	if err == nil {
		t.Fatal("bad secret accepted")
	}
	if w := leaks(t, f, "default", err); len(w) > 0 {
		t.Fatalf("token found in: %s", strings.Join(w, ", "))
	}
	if _, err := f.vault.Resolve(context.Background(), allApps(f.st, "default"), PlatformApp, "CLOUDFLARE_API_TOKEN"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("vault holds a value after a refused save: %v", err)
	}
}

func TestSecretSettingCannotReset(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "cloudflare.api_token", testToken)); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"),
		map[string]json.RawMessage{"cloudflare.api_token": json.RawMessage("null")})
	if !errors.Is(err, ErrSetOnly) || !strings.Contains(err.Error(), "cloudflare.api_token") {
		t.Fatalf("err = %v, want ErrSetOnly naming the key", err)
	}
	if got, err := f.vault.Resolve(ctx, allApps(f.st, "default"), PlatformApp, "CLOUDFLARE_API_TOKEN"); err != nil || got != testToken {
		t.Fatalf("token kept = %v, err = %v", got == testToken, err)
	}
}

func TestReadOnlyRefused(t *testing.T) {
	f := newStoreFixture(t)
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), vals(t, "backup.recovery_key_confirmed", true))
	if !errors.Is(err, ErrReadOnly) || !strings.Contains(err.Error(), "backup.recovery_key_confirmed") {
		t.Fatalf("err = %v, want ErrReadOnly naming the key", err)
	}
	if _, _, err := f.s.Propose(context.Background(), allApps(f.st, "default"), vals(t, "backup.recovery_key_confirmed", true)); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("propose err = %v", err)
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows = %d", n)
	}
}

func TestProposeWritesNothing(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	snap, changes, err := f.s.Propose(ctx, allApps(f.st, "default"), vals(t, "domain", "example.test", "registry", "ghcr.io/example"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Domain != "example.test" || len(changes) != 2 {
		t.Fatalf("propose = %+v, %+v", snap, changes)
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows = %d", n)
	}
	if es := f.entries(t, "default", ""); len(es) != 0 {
		t.Fatalf("audit entries = %d", len(es))
	}
	if _, _, err := f.s.Propose(ctx, allApps(f.st, "default"), vals(t, "domain", "not a domain")); err == nil {
		t.Fatal("propose accepted a bad domain")
	}
}

func TestOrgIsolation(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "a"), vals(t, "domain", "a.example.test")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "a"), vals(t, "cloudflare.api_token", testToken)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "b"), vals(t, "domain", "b.example.test")); err != nil {
		t.Fatal(err)
	}
	sa, ra, err := f.s.Load(ctx, allApps(f.st, "a"))
	if err != nil {
		t.Fatal(err)
	}
	sb, rb, err := f.s.Load(ctx, allApps(f.st, "b"))
	if err != nil {
		t.Fatal(err)
	}
	if sa.Domain != "a.example.test" || sb.Domain != "b.example.test" || len(ra) != 1 || len(rb) != 1 {
		t.Fatalf("a = %q %d rows, b = %q %d rows", sa.Domain, len(ra), sb.Domain, len(rb))
	}
	if !sa.Cloudflare.TokenSet || sb.Cloudflare.TokenSet {
		t.Fatalf("token set: a = %v, b = %v", sa.Cloudflare.TokenSet, sb.Cloudflare.TokenSet)
	}
	sc, rc, err := f.s.Load(ctx, allApps(f.st, "c"))
	if err != nil || sc.Domain != "" || len(rc) != 0 {
		t.Fatalf("c = %+v %v %v", sc, rc, err)
	}
	for org, want := range map[string]bool{"a": false, "b": false, "c": true} {
		if empty, err := f.s.Empty(ctx, allApps(f.st, org)); err != nil || empty != want {
			t.Errorf("Empty(%s) = %v, %v; want %v", org, empty, err, want)
		}
	}
	if es := f.entries(t, "b", "settings.change"); len(es) != 1 {
		t.Fatalf("org b entries = %d", len(es))
	}
}

func TestImported(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if ok, err := f.s.Imported(ctx, allApps(f.st, "default")); err != nil || ok {
		t.Fatalf("before = %v, %v", ok, err)
	}
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: "default", Actor: "sheerglass", Action: "settings.imported"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.s.Imported(ctx, allApps(f.st, "default")); err != nil || !ok {
		t.Fatalf("after = %v, %v", ok, err)
	}
	if ok, err := f.s.Imported(ctx, allApps(f.st, "other")); err != nil || ok {
		t.Fatalf("other org = %v, %v", ok, err)
	}
	// A damaged marker is a marker still: the server starts, and imports
	// nothing again.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE audit SET data_enc=(SELECT old_hashes_enc FROM audit WHERE org_id='default')
		WHERE org_id='default' AND action='settings.imported'`); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.s.Imported(ctx, allApps(f.st, "default")); err != nil || !ok {
		t.Fatalf("damaged = %v, %v", ok, err)
	}
}

func TestServerScopeIsIngressPublicTelemetryAndAutoPatch(t *testing.T) {
	// withServerScope copies the Ingress, Public, Tailnet, Telemetry and
	// auto-patch parts; keep the registry's scopes in step with it.
	for _, e := range All() {
		server := e.Group == GroupIngress || e.Group == GroupPublic || e.Group == GroupTailnet || e.Group == GroupTelemetry || e.Group == GroupCleanup || e.Key == "updates.auto_patch" || e.Key == "listen.plain_http" ||
			e.Key == "notify.allowed_private_hosts"
		if (e.Scope == ScopeServer) != server {
			t.Errorf("%s: scope %s in group %s", e.Key, e.Scope, e.Group)
		}
	}
}

func TestHolderServerScopeFromDefaultOrg(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "ingress.node", "box", "ingress.local_port", 18081)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "telemetry.enabled", false, "telemetry.vm_port", 18500)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "acme"), vals(t, "ingress.node", "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "acme"), vals(t, "domain", "acme.example.test")); err != nil {
		t.Fatal(err)
	}
	h := NewHolder("default", f.snapshot)
	s, err := h.For(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if s.Domain != "acme.example.test" {
		t.Fatalf("org-scoped domain = %q", s.Domain)
	}
	if s.Ingress.Node != "box" || s.Ingress.LocalPort != 18081 || s.Telemetry.VMPort != 18500 {
		t.Fatalf("server scope not from default org: ingress %+v, vm port %d", s.Ingress, s.Telemetry.VMPort)
	}
	if again, _ := h.For(ctx, "acme"); again != s {
		t.Fatal("For returned a new snapshot without a change")
	}
	// A swap of the default org reaches every org's server scope.
	def, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t, "ingress.node", "edge"))
	if err != nil {
		t.Fatal(err)
	}
	h.Set("default", def)
	s2, err := h.For(ctx, "acme")
	if err != nil || s2.Ingress.Node != "edge" || s2.Domain != "acme.example.test" {
		t.Fatalf("after default swap: %+v, %v", s2, err)
	}
	// An org's own swap keeps the default's server scope.
	own, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "acme"), vals(t, "domain", "new.acme.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	h.Set("acme", own)
	s3, _ := h.For(ctx, "acme")
	if s3.Domain != "new.acme.example.test" || s3.Ingress.Node != "edge" {
		t.Fatalf("after org swap: domain %q, ingress node %q", s3.Domain, s3.Ingress.Node)
	}
	// The default org's own view.
	if d, _ := h.For(ctx, "default"); d.Ingress.Node != "edge" {
		t.Fatalf("default ingress node = %q", d.Ingress.Node)
	}
}

func TestHolderLoadError(t *testing.T) {
	boom := errors.New("boom")
	h := NewHolder("default", func(context.Context, string) (*Snapshot, error) { return nil, boom })
	if _, err := h.For(context.Background(), "default"); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

// localPortRow returns the stored ingress.local_port of org, or "" if unset.
func (f storeFixture) localPortRow(t *testing.T, org string) string {
	t.Helper()
	var v string
	err := storetest.Read(t, f.st).QueryRowContext(context.Background(), `SELECT value FROM settings WHERE org_id=? AND key='ingress.local_port'`, org).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return v
}

// TestSaveSerialisesCommitSwapAndApply holds save A inside its apply step
// and checks that save B cannot commit until A is done, so the holder ends
// on the last commit.
func TestSaveSerialisesCommitSwapAndApply(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	h := NewHolder("default", f.snapshot)
	inA, release := make(chan struct{}), make(chan struct{})
	aDone := make(chan error, 1)
	go func() {
		_, _, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "ingress.local_port", 20001), h,
			func(old, snap *Snapshot, _ []Change) {
				if old.Ingress.LocalPort != config.DefaultIngressLocalPort || snap.Ingress.LocalPort != 20001 {
					t.Errorf("A's apply: old %d, new %d", old.Ingress.LocalPort, snap.Ingress.LocalPort)
				}
				close(inA)
				<-release
			})
		aDone <- err
	}()
	select {
	case <-inA:
	case <-time.After(testwait.Ceiling):
		t.Fatal("save A never reached its apply step")
	}
	bDone := make(chan error, 1)
	bApplied := make(chan struct{})
	var bOld int
	go func() {
		_, _, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "ingress.local_port", 20002), h,
			func(old, _ *Snapshot, _ []Change) {
				bOld = old.Ingress.LocalPort
				close(bApplied)
			})
		bDone <- err
	}()
	// Give B ample time to commit if nothing stops it.
	select {
	case err := <-bDone:
		t.Fatalf("save B finished while A was applying (err %v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if got := f.localPortRow(t, "default"); got != "20001" {
		t.Fatalf("while A applies, the database holds local_port %s, want A's 20001", got)
	}
	if es := f.entries(t, "default", ActionChange); len(es) != 1 {
		t.Fatalf("while A applies, settings.change entries = %d, want 1", len(es))
	}
	if held, _ := h.For(ctx, "default"); held.Ingress.LocalPort != 20001 {
		t.Fatalf("while A applies, the holder has %d, want 20001", held.Ingress.LocalPort)
	}
	close(release)
	for _, c := range []chan error{aDone, bDone} {
		select {
		case err := <-c:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(testwait.Ceiling):
			t.Fatal("a save never finished")
		}
	}
	<-bApplied
	// B asked to save while A applied, but its apply step sees A's
	// snapshot as the one it replaces, read under the lock.
	if bOld != 20001 {
		t.Errorf("B's apply got old local_port %d, want A's 20001", bOld)
	}
	held, err := h.For(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	db, _, err := f.s.Load(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if held.Ingress.LocalPort != 20002 || db.Ingress.LocalPort != 20002 {
		t.Fatalf("holder %d, database %d; want both on B's 20002", held.Ingress.LocalPort, db.Ingress.LocalPort)
	}
}

func TestSaveSkipsRefusedAndNoOpSaves(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	h := NewHolder("default", f.snapshot)
	if _, _, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "domain", "example.test"), h, nil); err != nil {
		t.Fatal(err)
	}
	before, err := h.For(ctx, "default")
	if err != nil || before.Domain != "example.test" {
		t.Fatalf("after save: %+v, %v", before, err)
	}
	called := false
	then := func(_, _ *Snapshot, _ []Change) { called = true }
	if _, _, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "domain", "bad domain"), h, then); err == nil || called {
		t.Fatalf("refused save: err = %v, then called = %v", err, called)
	}
	_, changes, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "domain", "example.test"), h, then)
	if err != nil || len(changes) != 0 || called {
		t.Fatalf("no-op save: changes = %+v, err = %v, then called = %v", changes, err, called)
	}
	if after, _ := h.For(ctx, "default"); after != before {
		t.Fatal("a refused or no-op save swapped the snapshot")
	}
}

func TestCommitRollsBackAfterVaultWrite(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	// The settings.change append is the last write of a commit; make it
	// fail after the row and the vault write (with its secret.set entry).
	store.TriggersForTest(t, f.st)
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `CREATE TRIGGER fail_settings_change BEFORE INSERT ON audit
		WHEN NEW.action = 'settings.change' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), vals(t,
		"cloudflare.account_id", "0123456789abcdef0123456789abcdef",
		"cloudflare.api_token", testToken,
	))
	if err == nil || !strings.Contains(err.Error(), "injected audit failure") {
		t.Fatalf("err = %v, want the injected audit failure", err)
	}
	if w := leaks(t, f, "default", err); len(w) > 0 {
		t.Fatalf("token found in: %s", strings.Join(w, ", "))
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Fatalf("rows = %d, want 0", n)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, "default"), PlatformApp, "CLOUDFLARE_API_TOKEN"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("vault holds the token after the rollback: err = %v", err)
	}
	if es := f.entries(t, "default", ""); len(es) != 0 {
		t.Fatalf("audit entries = %d, want 0", len(es))
	}
}

// A save refused for its values matches ErrInvalid (callers map it to a
// 400); a store failure does not.
func TestRefusedSaveIsErrInvalid(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	for name, values := range map[string]map[string]json.RawMessage{
		"empty":      nil,
		"unknown":    vals(t, "ingress.nope", 1),
		"two groups": vals(t, "domain", "example.com", "ingress.node", "box"),
		"bad value":  vals(t, "ingress.local_port", 70000),
		"read-only":  vals(t, "backup.recovery_key_confirmed", true),
		"cross-key":  vals(t, "cloudflare.enabled", true),
	} {
		if _, _, err := f.s.Propose(ctx, allApps(f.st, "default"), values); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if _, _, err := f.s.Propose(ctx, allApps(f.st, "default"), vals(t, "domain", "example.com")); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := f.s.Propose(cctx, allApps(f.st, "default"), vals(t, "domain", "example.com")); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("store failure err = %v, want an error that is not ErrInvalid", err)
	}
}

// Without a holder, then's old snapshot is read from the store before the
// commit.
func TestSaveWithoutHolderPassesStoredOld(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	var olds []string
	then := func(old, _ *Snapshot, _ []Change) { olds = append(olds, old.Domain) }
	for _, d := range []string{"a.example.com", "b.example.com"} {
		if _, _, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "domain", d), nil, then); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(olds, []string{"", "a.example.com"}) {
		t.Errorf("old domains = %q", olds)
	}
}

const confirmKey = "backup.recovery_key_confirmed"

func TestSaveReadOnlyWritesAuditsAndSwaps(t *testing.T) {
	f := newStoreFixture(t)
	ctx := audit.WithSource(context.Background(), audit.SourceCLI)
	h := NewHolder("default", f.snapshot)
	snap, changed, err := f.s.SaveReadOnly(ctx, "owner", allApps(f.st, "default"), confirmKey, json.RawMessage("true"), ActionRecoveryKeyConfirm, h)
	if err != nil || !changed || !snap.RecoveryKeyConfirmed {
		t.Fatalf("snap = %+v, changed = %v, err = %v", snap, changed, err)
	}
	if got, _ := h.For(ctx, "default"); got != snap {
		t.Error("the holder was not swapped to the new snapshot")
	}
	if stored, _, _ := f.s.Load(ctx, allApps(f.st, "default")); !stored.RecoveryKeyConfirmed {
		t.Error("the stored settings are not confirmed")
	}
	es := f.entries(t, "default", "recovery_key.confirm")
	if len(es) != 1 || es[0].Actor != "owner" || es[0].Source != audit.SourceCLI {
		t.Fatalf("audit entries = %+v", es)
	}
	if n := len(f.entries(t, "default", ActionChange)); n != 0 {
		t.Errorf("%d settings.change entries; the dedicated action stands alone", n)
	}
	// Confirming again succeeds and changes nothing: no second entry.
	snap2, changed, err := f.s.SaveReadOnly(ctx, "owner", allApps(f.st, "default"), confirmKey, json.RawMessage("true"), ActionRecoveryKeyConfirm, h)
	if err != nil || changed || !snap2.RecoveryKeyConfirmed {
		t.Fatalf("again: snap = %+v, changed = %v, err = %v", snap2, changed, err)
	}
	if n := len(f.entries(t, "default", "recovery_key.confirm")); n != 1 {
		t.Errorf("%d entries after a second confirm, want 1", n)
	}
}

func TestSaveReadOnlyRefusesOtherKeys(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	for key, value := range map[string]string{"domain": `"x.example.com"`, "no.such.key": "true", confirmKey: `"yes"`} {
		_, _, err := f.s.SaveReadOnly(ctx, "owner", allApps(f.st, "default"), key, json.RawMessage(value), "x.action", nil)
		if err == nil {
			t.Errorf("%s = %s was saved", key, value)
		}
	}
	if n := f.rowCount(t, "default"); n != 0 {
		t.Errorf("%d rows written by refused saves", n)
	}
}

func TestReadOnlyRefusalNamesItsCommand(t *testing.T) {
	f := newStoreFixture(t)
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), vals(t, confirmKey, true))
	if !errors.Is(err, ErrReadOnly) || !strings.Contains(err.Error(), "sheerglass recovery-key confirm") {
		t.Fatalf("err = %v, want it to name sheerglass recovery-key confirm", err)
	}
}

func TestSaveReadOnlyRacesWithSave(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	h := NewHolder("default", f.snapshot)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, _, err := f.s.SaveReadOnly(ctx, "owner", allApps(f.st, "default"), confirmKey, json.RawMessage("true"), ActionRecoveryKeyConfirm, h); err != nil {
				t.Error(err)
			}
		}()
		go func(i int) {
			defer wg.Done()
			if _, _, err := f.s.Save(ctx, "owner", allApps(f.st, "default"), vals(t, "backup.schedule", fmt.Sprintf("%d 3 * * *", i)), h, nil); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	stored, _, err := f.s.Load(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	held, _ := h.For(ctx, "default")
	if !held.RecoveryKeyConfirmed || held.Backup.Schedule != stored.Backup.Schedule {
		t.Errorf("holder (confirmed=%v, %q) differs from the store (%q)", held.RecoveryKeyConfirmed, held.Backup.Schedule, stored.Backup.Schedule)
	}
}

// allApps is an all-apps handle on org.
func allApps(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
}

// TestSettingsOtherOrgInvisible runs every settings statement through a
// handle on one of two organisations with two apps each: org 2's handle
// loads none of org 1's rows or secret settings, and its Commit, reset,
// read-only save and Empty never see or change org 1's rows. Settings are
// organisation rows whose secrets live under the pseudo-app _platform, so
// an app-scoped handle never reaches them.
func TestSettingsOtherOrgInvisible(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	o1, o2 := allApps(f.st, "o1"), allApps(f.st, "o2")
	for _, sc := range []*store.Scoped{o1, o2} {
		for _, app := range []string{"a", "b"} {
			if _, err := sc.EnsureApp(ctx, app); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, err := f.s.Commit(ctx, "owner", o1, vals(t, "domain", "one.example.net")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", o1, vals(t, "registry", "registry.example.net/one")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", o1, vals(t, "cloudflare.api_token", testToken)); err != nil {
		t.Fatal(err)
	}
	before, _, err := f.s.Load(ctx, o1)
	if err != nil {
		t.Fatal(err)
	}

	// Org 2 sees none of org 1's rows or secrets.
	snap, rows, err := f.s.Load(ctx, o2)
	if err != nil || len(rows) != 0 || snap.Domain != "" || snap.Cloudflare.TokenSet {
		t.Fatalf("org 2 load = %d rows, domain %q, token set %v, err %v", len(rows), snap.Domain, snap.Cloudflare.TokenSet, err)
	}
	if empty, err := f.s.Empty(ctx, o2); err != nil || !empty {
		t.Fatalf("org 2 Empty = %v, %v", empty, err)
	}
	// Org 2 writes, updates and resets the same keys, and confirms its
	// recovery key.
	if _, _, err := f.s.Commit(ctx, "owner", o2, vals(t, "domain", "two.example.net")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", o2, vals(t, "domain", "two-b.example.net")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", o2, vals(t, "registry", "registry.example.net/two")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", o2, map[string]json.RawMessage{"registry": json.RawMessage("null")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SaveReadOnly(ctx, "owner", o2, "backup.recovery_key_confirmed", json.RawMessage("true"), ActionRecoveryKeyConfirm, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", o2, vals(t, "cloudflare.api_token", "other-token")); err != nil {
		t.Fatal(err)
	}

	after, rows1, err := f.s.Load(ctx, o1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows1) != 2 || after.Domain != before.Domain || after.Registry != before.Registry ||
		after.RecoveryKeyConfirmed || !after.Cloudflare.TokenSet {
		t.Fatalf("org 1 after org 2's saves: %d rows, domain %q, registry %q, confirmed %v",
			len(rows1), after.Domain, after.Registry, after.RecoveryKeyConfirmed)
	}
	if got, err := f.vault.Resolve(ctx, o1, PlatformApp, "CLOUDFLARE_API_TOKEN"); err != nil || got != testToken {
		t.Fatalf("org 1's secret setting changed by org 2's save (err %v)", err)
	}
	snap2, rows2, err := f.s.Load(ctx, o2)
	if err != nil || len(rows2) != 2 || snap2.Domain != "two-b.example.net" || snap2.Registry != "" || !snap2.RecoveryKeyConfirmed {
		t.Fatalf("org 2 = %d rows, domain %q, registry %q, confirmed %v, err %v",
			len(rows2), snap2.Domain, snap2.Registry, snap2.RecoveryKeyConfirmed, err)
	}
	if f.rowCount(t, "o1") != 2 || f.rowCount(t, "o2") != 2 {
		t.Fatalf("rows: o1 %d, o2 %d", f.rowCount(t, "o1"), f.rowCount(t, "o2"))
	}

	// A handle on one app of org 1 never reaches the _platform secret
	// settings: settings need an all-apps handle.
	id, err := o1.AppIDByName(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	appOnly := f.st.For(store.NewScope("o1", store.AppSet{IDs: []string{id}}))
	if _, _, err := f.s.Load(ctx, appOnly); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("load through an app handle = %v, want ErrOutOfScope", err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", appOnly, vals(t, "domain", "x.example.net")); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("commit through an app handle = %v, want ErrOutOfScope", err)
	}
	if got, _, _ := f.s.Load(ctx, o1); got.Domain != before.Domain {
		t.Fatalf("org 1 domain = %q after a refused commit", got.Domain)
	}
}

// snapshot is a Holder's load function over f's store: each org through an
// all-apps handle.
func (f storeFixture) snapshot(ctx context.Context, org string) (*Snapshot, error) {
	return f.s.Snapshot(ctx, allApps(f.st, org))
}

// A setting that is stored and doesn't open fails the read. The default in
// its place could, for one, open a listener the owner closed.
func TestSettingsReadFailureIsAnError(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	for _, v := range []map[string]json.RawMessage{vals(t, "ingress.local_port", 20001), vals(t, "domain", "example.net")} {
		if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE settings SET value_enc=(SELECT value_enc FROM settings WHERE key='domain')
		WHERE key='ingress.local_port'`); err != nil {
		t.Fatal(err)
	}
	for what, read := range map[string]func() error{
		"Snapshot": func() error { _, err := f.s.Snapshot(ctx, allApps(f.st, "default")); return err },
		"Holder": func() error {
			_, err := NewHolder("default", f.snapshot).For(ctx, "default")
			return err
		},
	} {
		err := read()
		if err == nil || !strings.Contains(err.Error(), "ingress.local_port") {
			t.Errorf("%s = %v, want an error that names the setting", what, err)
		}
		if err != nil && (strings.Contains(err.Error(), "example.net") || strings.Contains(err.Error(), "20001")) {
			t.Errorf("%s: the error carries a value", what)
		}
	}
}

// Two settings that can't be read are repaired by saving each, in either
// order, or by a reset. Until the last one is, no snapshot is published, so
// none has a default in the place of a value that is there.
func TestSaveRepairsADamagedSetting(t *testing.T) {
	ctx := context.Background()
	fix := map[string]map[string]json.RawMessage{
		"ingress.local_port": vals(t, "ingress.local_port", 20002), "domain": vals(t, "domain", "example.org"),
	}
	reset := map[string]map[string]json.RawMessage{
		"ingress.local_port": {"ingress.local_port": json.RawMessage("null")}, "domain": {"domain": json.RawMessage("null")},
	}
	for name, how := range map[string]map[string]map[string]json.RawMessage{"save": fix, "reset": reset} {
		for _, order := range [][2]string{{"domain", "ingress.local_port"}, {"ingress.local_port", "domain"}} {
			t.Run(name+" "+order[0]+" first", func(t *testing.T) {
				f := newStoreFixture(t)
				sc := allApps(f.st, "default")
				for _, v := range []map[string]json.RawMessage{vals(t, "ingress.local_port", 20001), vals(t, "domain", "example.net"), vals(t, "registry", "ghcr.io/x")} {
					if _, _, err := f.s.Commit(ctx, "owner", sc, v); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE settings SET value_enc=(SELECT value_enc FROM settings WHERE key='registry')
					WHERE key IN ('ingress.local_port','domain')`); err != nil {
					t.Fatal(err)
				}
				h := NewHolder("default", f.snapshot)
				then := 0
				snap, changes, err := f.s.Save(ctx, "owner", sc, how[order[0]], h, func(old, _ *Snapshot, _ []Change) { then++ })
				if err != nil || len(changes) != 1 || !changes[0].Unread || !slices.Equal(snap.Unread, []string{order[1]}) {
					t.Fatalf("the first: %+v, %v", changes, err)
				}
				if _, err := h.For(ctx, "default"); err == nil || !strings.Contains(err.Error(), order[1]) || then != 0 {
					t.Errorf("with %s still damaged: %v, applied %d times", order[1], err, then)
				}
				if snap, _, err = f.s.Save(ctx, "owner", sc, how[order[1]], h, func(old, _ *Snapshot, _ []Change) { then++ }); err != nil || len(snap.Unread) != 0 || then != 1 {
					t.Fatalf("the second: %v, applied %d times", err, then)
				}
				if got, err := h.For(ctx, "default"); err != nil || got.Registry != "ghcr.io/x" || (name == "save") != (got.Domain == "example.org") {
					t.Errorf("the settings after it: %+v, %v", got, err)
				}
			})
		}
	}
}
