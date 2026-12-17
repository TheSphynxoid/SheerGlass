package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

const secretValue = "hunter2-very-secret-value"

type fixture struct {
	v   *Vault
	st  *store.Store
	log *audit.Log
}

func newVault(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	keyPath := filepath.Join(dir, "master.key")
	if _, err := InitMasterKey(keyPath); err != nil {
		t.Fatal(err)
	}
	master, err := LoadMasterKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	l := audit.New(st)
	return fixture{v: New(l, master), st: st, log: l}
}

func allAudit(t *testing.T, f fixture, org string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), f.all(org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestRoundTrip(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if _, err := f.all("default").EnsureApp(ctx, "galerie"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, f.all("default"), "galerie", "DB_PASSWORD", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	got, err := f.v.Resolve(ctx, f.all("default"), "galerie", "DB_PASSWORD")
	if err != nil || got != secretValue {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	// Rotation overwrites.
	if err := f.v.Set(ctx, f.all("default"), "galerie", "DB_PASSWORD", "rotated", "owner"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.v.Resolve(ctx, f.all("default"), "galerie", "DB_PASSWORD"); got != "rotated" {
		t.Fatalf("after rotate = %q", got)
	}
	// Org isolation: same app/name in another org is not found.
	if _, err := f.v.Resolve(ctx, f.all("other"), "galerie", "DB_PASSWORD"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other org err = %v", err)
	}
	// Ciphertext at rest is not the plaintext.
	var ct []byte
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT ciphertext FROM secrets WHERE org_id='default'`).Scan(&ct); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("rotated")) {
		t.Fatal("plaintext stored")
	}
	// Generate is stable and records Source "generated".
	g1, err := f.v.Generate(ctx, f.all("default"), "galerie", "PG_PASS", 24)
	if err != nil || len(g1) < 32 {
		t.Fatalf("generate = %q, %v", g1, err)
	}
	g2, err := f.v.Generate(ctx, f.all("default"), "galerie", "PG_PASS", 24)
	if err != nil || g2 != g1 {
		t.Fatalf("generate not stable: %v", err)
	}
	ms, _ := f.v.List(ctx, f.all("default"), "galerie")
	for _, m := range ms {
		if m.Name == "PG_PASS" && m.Source != "generated" {
			t.Fatalf("source = %q", m.Source)
		}
	}
}

func TestRevealIsAudited(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, f.all("default"), "galerie", "API_KEY", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, f.all("default"), "galerie", "API_KEY"); err != nil {
		t.Fatal(err)
	}
	got, err := f.v.Reveal(ctx, f.all("default"), "galerie", "API_KEY", "alice")
	if err != nil || got != secretValue {
		t.Fatalf("reveal = %q, %v", got, err)
	}
	var reveals []audit.Entry
	for _, e := range allAudit(t, f, "default") {
		if e.Action == "secret.reveal" {
			reveals = append(reveals, e)
		}
	}
	if len(reveals) != 1 {
		t.Fatalf("reveal entries = %d (Resolve must not audit)", len(reveals))
	}
	if bad, err := f.log.Verify(ctx, f.all("default")); err != nil || bad != 0 {
		t.Fatalf("chain broken at %d: %v", bad, err)
	}
	if reveals[0].Actor != "alice" || !strings.Contains(reveals[0].Target, "API_KEY") {
		t.Fatalf("reveal entry = %+v", reveals[0])
	}
}

func TestSetAuditHasNoValue(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if _, err := f.all("default").EnsureApp(ctx, "galerie"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, f.all("default"), "galerie", "API_KEY", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Reveal(ctx, f.all("default"), "galerie", "API_KEY", "owner"); err != nil {
		t.Fatal(err)
	}
	gen, err := f.v.Generate(ctx, f.all("default"), "galerie", "GEN", 16)
	if err != nil {
		t.Fatal(err)
	}
	es := allAudit(t, f, "default")
	var sets int
	for _, e := range es {
		if e.Action == "secret.set" {
			sets++
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(secretValue)) || bytes.Contains(b, []byte(gen)) {
			t.Fatalf("audit entry leaks value: %s", b)
		}
	}
	if sets < 1 {
		t.Fatal("no secret.set entry")
	}
}

func TestListMasksValue(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, f.all("default"), "galerie", "B", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, f.all("default"), "galerie", "A", "x", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, f.all("default"), "other-app", "C", "y", "bob"); err != nil {
		t.Fatal(err)
	}
	ms, err := f.v.List(ctx, f.all("default"), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].Name != "A" || ms[1].Name != "B" {
		t.Fatalf("list = %+v", ms)
	}
	for _, m := range ms {
		if m.Display != "••••••••" || m.Source != "cli" || m.SetAt.IsZero() {
			t.Fatalf("masked = %+v", m)
		}
	}
	if ms[0].SetBy != "bob" || ms[1].SetBy != "owner" {
		t.Fatalf("setby = %+v", ms)
	}
	b, _ := json.Marshal(ms)
	if bytes.Contains(b, []byte(secretValue)) {
		t.Fatal("list leaks value")
	}
}

func TestMovedCiphertextFails(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, f.all("default"), "galerie", "SRC", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, f.all("default"), "galerie", "DST", "placeholder", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE secrets SET ciphertext=(SELECT ciphertext FROM secrets WHERE org_id='default' AND app='galerie' AND name='SRC')
		WHERE org_id='default' AND app='galerie' AND name='DST'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, f.all("default"), "galerie", "DST"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("moved ciphertext err = %v", err)
	}
	// Moving to another app also fails.
	if err := f.v.Set(ctx, f.all("default"), "other", "SRC", "placeholder", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE secrets SET ciphertext=(SELECT ciphertext FROM secrets WHERE org_id='default' AND app='galerie' AND name='SRC')
		WHERE org_id='default' AND app='other' AND name='SRC'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, f.all("default"), "other", "SRC"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("moved across apps err = %v", err)
	}
}

func TestRecoveryKeyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")
	rec, err := InitMasterKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitMasterKey(path); err == nil {
		t.Fatal("InitMasterKey overwrote existing key")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v", fi.Mode().Perm())
		}
	}
	key, err := LoadMasterKey(path)
	if err != nil || len(key) != 32 {
		t.Fatalf("load = %d, %v", len(key), err)
	}
	for _, g := range strings.Split(rec, "-") {
		if len(g) > 4 || g == "" {
			t.Fatalf("bad group %q in %q", g, rec)
		}
	}
	for _, in := range []string{rec, strings.ReplaceAll(rec, "-", ""), strings.ToLower(rec)} {
		got, err := MasterKeyFromRecovery(in)
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("recovery %q: %v", in, err)
		}
	}
	if _, err := MasterKeyFromRecovery(rec[:len(rec)-5]); err == nil {
		t.Fatal("short recovery key accepted")
	}
	if _, err := MasterKeyFromRecovery("!!!!"); err == nil {
		t.Fatal("garbage recovery key accepted")
	}

	// A box restored from its backup writes the key back from the
	// recovery key, and never over an existing file.
	restored := filepath.Join(dir, "restored.key")
	fromRec, _ := MasterKeyFromRecovery(rec)
	if err := WriteMasterKey(restored, fromRec); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadMasterKey(restored); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("restored key = %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(restored); fi.Mode().Perm() != 0o600 {
			t.Fatalf("restored key mode = %v", fi.Mode().Perm())
		}
	}
	if err := WriteMasterKey(path, fromRec); err == nil {
		t.Fatal("WriteMasterKey overwrote an existing key")
	}
	if err := WriteMasterKey(filepath.Join(dir, "short.key"), fromRec[:16]); err == nil {
		t.Fatal("WriteMasterKey took a short key")
	}
}

func TestErrorsNeverContainValue(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, f.all("default"), "galerie", "TOKEN", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	// A vault with the wrong master key cannot unwrap the data key.
	wrong := New(f.log, bytes.Repeat([]byte{7}, 32))
	_, err := wrong.Resolve(ctx, f.all("default"), "galerie", "TOKEN")
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong master err = %v", err)
	}
	if strings.Contains(err.Error(), secretValue) {
		t.Fatalf("error leaks value: %v", err)
	}
	_, err = wrong.Reveal(ctx, f.all("default"), "galerie", "TOKEN", "owner")
	if err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("reveal err = %v", err)
	}
	// Tampered ciphertext.
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE name='TOKEN'`); err != nil {
		t.Fatal(err)
	}
	_, err = f.v.Resolve(ctx, f.all("default"), "galerie", "TOKEN")
	if !errors.Is(err, ErrDecrypt) || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("tampered err = %v", err)
	}
	if !strings.Contains(err.Error(), "TOKEN") {
		t.Fatalf("error lacks context: %v", err)
	}
	// Set with the wrong master key fails without leaking the new value.
	err = wrong.Set(ctx, f.all("default"), "galerie", "NEW", secretValue, "owner")
	if err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("set err = %v", err)
	}
}

func TestVaultJoinsHandleTransaction(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := f.all("default").Tx(ctx, func(tx *store.Scoped) error {
		if err := f.v.Set(ctx, tx, "_platform", "CLOUDFLARE_API_TOKEN", secretValue, "owner"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx err = %v, want boom", err)
	}
	if _, err := f.v.Resolve(ctx, f.all("default"), "_platform", "CLOUDFLARE_API_TOKEN"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("secret survived the rolled-back transaction: err = %v", err)
	}
	if es := allAudit(t, f, "default"); len(es) != 0 {
		t.Fatalf("audit entries after rollback: %d", len(es))
	}
	// Committed, the write through the handle and its audit entry both land.
	err = f.all("default").Tx(ctx, func(tx *store.Scoped) error {
		return f.v.Set(ctx, tx, "_platform", "CLOUDFLARE_API_TOKEN", secretValue, "owner")
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.v.Resolve(ctx, f.all("default"), "_platform", "CLOUDFLARE_API_TOKEN"); err != nil || got != secretValue {
		t.Fatalf("after commit: resolved value matches = %v, err = %v", got == secretValue, err)
	}
	if es := allAudit(t, f, "default"); len(es) != 1 || es[0].Action != "secret.set" {
		t.Fatalf("audit after commit = %d entries", len(es))
	}
}

// all is an all-apps handle on org.
func (f fixture) all(org string) *store.Scoped {
	return f.st.For(store.NewScope(org, store.AppSet{All: true}))
}

// appScoped is a handle on org reaching only the named apps, each given an
// apps row first.
func (f fixture) appScoped(t *testing.T, org string, apps ...string) *store.Scoped {
	t.Helper()
	var ids []string
	for _, a := range apps {
		row, err := f.all(org).EnsureApp(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, row.ID)
	}
	return f.st.For(store.NewScope(org, store.AppSet{IDs: ids}))
}

func TestPseudoAppSecretsNeedAllApps(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	all := f.all("default")
	if err := f.v.Set(ctx, all, "_platform", "TOKEN", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, all, "shop", "KEY", "shop-value", "owner"); err != nil {
		t.Fatal(err)
	}
	f.appScoped(t, "default", "blog") // another app, outside the handle below
	shop := f.appScoped(t, "default", "shop")

	if _, err := f.v.Resolve(ctx, shop, "_platform", "TOKEN"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop Resolve(_platform) err = %v, want ErrOutOfScope", err)
	}
	if _, err := f.v.Reveal(ctx, shop, "_platform", "TOKEN", "alice"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop Reveal(_platform) err = %v, want ErrOutOfScope", err)
	}
	if _, err := f.v.List(ctx, shop, "_platform"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop List(_platform) err = %v, want ErrOutOfScope", err)
	}
	if err := f.v.Set(ctx, shop, "_platform", "TOKEN", "x", "alice"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop Set(_platform) err = %v, want ErrOutOfScope", err)
	}
	if _, err := f.v.Generate(ctx, shop, "_platform", "GEN", 16); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop Generate(_platform) err = %v, want ErrOutOfScope", err)
	}
	if found, err := f.v.Delete(ctx, shop, "_platform", "TOKEN", "alice"); found || !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop Delete(_platform) = %v, %v, want ErrOutOfScope", found, err)
	}
	if _, err := f.v.Resolve(ctx, shop, "blog", "KEY"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("app:shop Resolve(blog) err = %v, want ErrOutOfScope", err)
	}
	apps, err := f.v.Apps(ctx, shop)
	if err != nil || len(apps) != 1 || apps[0] != "shop" {
		t.Fatalf("app:shop Apps = %v, %v, want [shop]", apps, err)
	}
	if got, err := f.v.Resolve(ctx, shop, "shop", "KEY"); err != nil || got != "shop-value" {
		t.Fatalf("app:shop Resolve(shop) matches = %v, err = %v", got == "shop-value", err)
	}

	// The all-apps handle reaches both.
	if got, err := f.v.Resolve(ctx, all, "_platform", "TOKEN"); err != nil || got != secretValue {
		t.Fatalf("all-apps Resolve(_platform) matches = %v, err = %v", got == secretValue, err)
	}
	if got, err := f.v.Resolve(ctx, all, "shop", "KEY"); err != nil || got != "shop-value" {
		t.Fatalf("all-apps Resolve(shop) matches = %v, err = %v", got == "shop-value", err)
	}
	apps, err = f.v.Apps(ctx, all)
	if err != nil || strings.Join(apps, ",") != "_platform,shop" {
		t.Fatalf("all-apps Apps = %v, %v", apps, err)
	}
	// Nothing the app handle tried changed the platform's secret.
	if got, _ := f.v.Resolve(ctx, all, "_platform", "TOKEN"); got != secretValue {
		t.Fatal("the platform secret changed through an app-scoped handle")
	}
}

// Two organisations of two apps each: each handle sees only its own.
func TestVaultOtherOrgInvisible(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	for _, org := range []string{"o1", "o2"} {
		for _, app := range []string{"a", "b"} {
			if err := f.v.Set(ctx, f.all(org), app, "K", org+"-"+app, "owner"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := f.v.Set(ctx, f.all("o1"), "only1", "SECRET", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	o2 := f.all("o2")
	if _, err := f.v.Reveal(ctx, o2, "only1", "SECRET", "mallory"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("org 2 Reveal of org 1's secret err = %v, want not found", err)
	}
	if ms, err := f.v.List(ctx, o2, "only1"); err != nil || len(ms) != 0 {
		t.Fatalf("org 2 List of org 1's app = %v, %v, want empty", ms, err)
	}
	if found, err := f.v.Delete(ctx, o2, "only1", "SECRET", "mallory"); err != nil || found {
		t.Fatalf("org 2 Delete of org 1's secret = %v, %v", found, err)
	}
	if apps, err := f.v.Apps(ctx, o2); err != nil || strings.Join(apps, ",") != "a,b" {
		t.Fatalf("org 2 Apps = %v, %v", apps, err)
	}
	// Writing the same name in org 2 makes org 2's row, never org 1's.
	if err := f.v.Set(ctx, o2, "a", "K", "rewritten", "mallory"); err != nil {
		t.Fatal(err)
	}
	// An app handle in org 1 sees its app only.
	o1a := f.appScoped(t, "o1", "a")
	f.appScoped(t, "o1", "b")
	if _, err := f.v.Resolve(ctx, o1a, "b", "K"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("o1/a Resolve(b) err = %v", err)
	}
	if ms, err := f.v.List(ctx, o1a, "a"); err != nil || len(ms) != 1 {
		t.Fatalf("o1/a List(a) = %v, %v", ms, err)
	}
	if err := f.v.Set(ctx, o1a, "a", "K", "o1-a2", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, o1a, "b", "K", "nope", "alice"); !errors.Is(err, store.ErrOutOfScope) {
		t.Fatalf("o1/a Set(b) err = %v", err)
	}
	want := map[string]string{"o1/a": "o1-a2", "o1/b": "o1-b", "o2/a": "rewritten", "o2/b": "o2-b"}
	for k, w := range want {
		org, app, _ := strings.Cut(k, "/")
		got, err := f.v.Resolve(ctx, f.all(org), app, "K")
		if err != nil || got != w {
			t.Fatalf("%s: value as expected = %v, err = %v", k, got == w, err)
		}
	}
	if got, err := f.v.Resolve(ctx, f.all("o1"), "only1", "SECRET"); err != nil || got != secretValue {
		t.Fatalf("org 1's secret changed: %v", err)
	}
}

// A row written the v0.14 way (raw SQL with the org named in it, the
// data key wrapped with the same AAD) decrypts through a handle: AAD and
// ciphertext are unchanged.
func TestVaultReadsOldCiphertext(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	k := bytes.Repeat([]byte{3}, KeySize)
	wrapped, err := seal(f.v.master, k, []byte("sheerglass:datakey:default"))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := seal(k, []byte(secretValue), []byte("default/galerie/DB_PASSWORD"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `INSERT INTO secret_data_keys(org_id, wrapped, created_at) VALUES(?,?,?)`, "default", wrapped, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `INSERT INTO secrets(org_id, app, name, ciphertext, source, set_by, set_at)
		VALUES(?,?,?,?,?,?,?)`, "default", "galerie", "DB_PASSWORD", ct, SourceCLI, "owner", 1); err != nil {
		t.Fatal(err)
	}
	got, err := f.v.Resolve(ctx, f.all("default"), "galerie", "DB_PASSWORD")
	if err != nil || got != secretValue {
		t.Fatalf("old ciphertext: value matches = %v, err = %v", got == secretValue, err)
	}
	// A new secret in the same org uses the old data key, and both read back.
	if err := f.v.Set(ctx, f.all("default"), "galerie", "NEW", "fresh", "owner"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT count(*) FROM secret_data_keys WHERE org_id='default'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("data keys = %d, %v", n, err)
	}
	var newCT []byte
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT ciphertext FROM secrets WHERE org_id='default' AND name='NEW'`).Scan(&newCT); err != nil {
		t.Fatal(err)
	}
	if pt, err := open(k, newCT, []byte("default/galerie/NEW")); err != nil || string(pt) != "fresh" {
		t.Fatalf("new ciphertext under the old key and AAD: %v", err)
	}
}

// A password is made only for an app that is there: one made for an app
// that was removed meanwhile would be the next app's of that name.
func TestGenerateNeedsItsApp(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if _, err := f.v.Generate(ctx, f.all("default"), "shop", "DB_PASSWORD", 16); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("for an app that isn't there: %v, want not found", err)
	}
	if ms, err := f.v.List(ctx, f.all("default"), "shop"); err != nil || len(ms) != 0 {
		t.Errorf("secrets = %v, %v", ms, err)
	}
	if _, err := f.v.Generate(ctx, f.all("default"), "_platform", "RESTIC_LOCAL_PASSWORD", 16); err != nil {
		t.Errorf("the platform's own: %v", err)
	}
}

// A secret that can't be decrypted any more can be deleted: nothing is read
// but its name.
func TestDeleteDamagedSecret(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, f.all("default"), "shop", "API_KEY", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE secrets SET ciphertext=x'00' WHERE app='shop'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, f.all("default"), "shop", "API_KEY"); err == nil {
		t.Fatal("the damaged secret resolves")
	}
	if found, err := f.v.Delete(ctx, f.all("default"), "shop", "API_KEY", "owner"); err != nil || !found {
		t.Errorf("delete = %v, %v", found, err)
	}
}
