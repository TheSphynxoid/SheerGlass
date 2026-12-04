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
	st, err := store.Open(filepath.Join(dir, "state.db"))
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
	return fixture{v: New(st, l, master), st: st, log: l}
}

func allAudit(t *testing.T, f fixture, org string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), org, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestRoundTrip(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, "default", "galerie", "DB_PASSWORD", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	got, err := f.v.Resolve(ctx, "default", "galerie", "DB_PASSWORD")
	if err != nil || got != secretValue {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	// Rotation overwrites.
	if err := f.v.Set(ctx, "default", "galerie", "DB_PASSWORD", "rotated", "owner"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.v.Resolve(ctx, "default", "galerie", "DB_PASSWORD"); got != "rotated" {
		t.Fatalf("after rotate = %q", got)
	}
	// Org isolation: same app/name in another org is not found.
	if _, err := f.v.Resolve(ctx, "other", "galerie", "DB_PASSWORD"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other org err = %v", err)
	}
	// Ciphertext at rest is not the plaintext.
	var ct []byte
	if err := f.st.DB().QueryRow(`SELECT ciphertext FROM secrets WHERE org_id='default'`).Scan(&ct); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("rotated")) {
		t.Fatal("plaintext stored")
	}
	// Generate is stable and records Source "generated".
	g1, err := f.v.Generate(ctx, "default", "galerie", "PG_PASS", 24)
	if err != nil || len(g1) < 32 {
		t.Fatalf("generate = %q, %v", g1, err)
	}
	g2, err := f.v.Generate(ctx, "default", "galerie", "PG_PASS", 24)
	if err != nil || g2 != g1 {
		t.Fatalf("generate not stable: %v", err)
	}
	ms, _ := f.v.List(ctx, "default", "galerie")
	for _, m := range ms {
		if m.Name == "PG_PASS" && m.Source != "generated" {
			t.Fatalf("source = %q", m.Source)
		}
	}
}

func TestRevealIsAudited(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, "default", "galerie", "API_KEY", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, "default", "galerie", "API_KEY"); err != nil {
		t.Fatal(err)
	}
	got, err := f.v.Reveal(ctx, "default", "galerie", "API_KEY", "alice")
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
	if bad, err := f.log.Verify(ctx, "default"); err != nil || bad != 0 {
		t.Fatalf("chain broken at %d: %v", bad, err)
	}
	if reveals[0].Actor != "alice" || !strings.Contains(reveals[0].Target, "API_KEY") {
		t.Fatalf("reveal entry = %+v", reveals[0])
	}
}

func TestSetAuditHasNoValue(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, "default", "galerie", "API_KEY", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Reveal(ctx, "default", "galerie", "API_KEY", "owner"); err != nil {
		t.Fatal(err)
	}
	gen, err := f.v.Generate(ctx, "default", "galerie", "GEN", 16)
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
	if err := f.v.Set(ctx, "default", "galerie", "B", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, "default", "galerie", "A", "x", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, "default", "other-app", "C", "y", "bob"); err != nil {
		t.Fatal(err)
	}
	ms, err := f.v.List(ctx, "default", "galerie")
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
	if err := f.v.Set(ctx, "default", "galerie", "SRC", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Set(ctx, "default", "galerie", "DST", "placeholder", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.DB().Exec(`UPDATE secrets SET ciphertext=(SELECT ciphertext FROM secrets WHERE org_id='default' AND app='galerie' AND name='SRC')
		WHERE org_id='default' AND app='galerie' AND name='DST'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, "default", "galerie", "DST"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("moved ciphertext err = %v", err)
	}
	// Moving to another app also fails.
	if err := f.v.Set(ctx, "default", "other", "SRC", "placeholder", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.DB().Exec(`UPDATE secrets SET ciphertext=(SELECT ciphertext FROM secrets WHERE org_id='default' AND app='galerie' AND name='SRC')
		WHERE org_id='default' AND app='other' AND name='SRC'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Resolve(ctx, "default", "other", "SRC"); !errors.Is(err, ErrDecrypt) {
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
}

func TestErrorsNeverContainValue(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	if err := f.v.Set(ctx, "default", "galerie", "TOKEN", secretValue, "owner"); err != nil {
		t.Fatal(err)
	}
	// A vault with the wrong master key cannot unwrap the data key.
	wrong := New(f.st, f.log, bytes.Repeat([]byte{7}, 32))
	_, err := wrong.Resolve(ctx, "default", "galerie", "TOKEN")
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong master err = %v", err)
	}
	if strings.Contains(err.Error(), secretValue) {
		t.Fatalf("error leaks value: %v", err)
	}
	_, err = wrong.Reveal(ctx, "default", "galerie", "TOKEN", "owner")
	if err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("reveal err = %v", err)
	}
	// Tampered ciphertext.
	if _, err := f.st.DB().Exec(`UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE name='TOKEN'`); err != nil {
		t.Fatal(err)
	}
	_, err = f.v.Resolve(ctx, "default", "galerie", "TOKEN")
	if !errors.Is(err, ErrDecrypt) || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("tampered err = %v", err)
	}
	if !strings.Contains(err.Error(), "TOKEN") {
		t.Fatalf("error lacks context: %v", err)
	}
	// Set with the wrong master key fails without leaking the new value.
	err = wrong.Set(ctx, "default", "galerie", "NEW", secretValue, "owner")
	if err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("set err = %v", err)
	}
}

func TestVaultInJoinsTransaction(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := f.st.Tx(ctx, func(tx *store.Store) error {
		if err := f.v.In(tx).Set(ctx, "default", "_platform", "CLOUDFLARE_API_TOKEN", secretValue, "owner"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx err = %v, want boom", err)
	}
	if _, err := f.v.Resolve(ctx, "default", "_platform", "CLOUDFLARE_API_TOKEN"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("secret survived the rolled-back transaction: err = %v", err)
	}
	if es := allAudit(t, f, "default"); len(es) != 0 {
		t.Fatalf("audit entries after rollback: %d", len(es))
	}
	// Committed, the bound vault's write and its audit entry both land.
	err = f.st.Tx(ctx, func(tx *store.Store) error {
		return f.v.In(tx).Set(ctx, "default", "_platform", "CLOUDFLARE_API_TOKEN", secretValue, "owner")
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.v.Resolve(ctx, "default", "_platform", "CLOUDFLARE_API_TOKEN"); err != nil || got != secretValue {
		t.Fatalf("after commit: resolved value matches = %v, err = %v", got == secretValue, err)
	}
	if es := allAudit(t, f, "default"); len(es) != 1 || es[0].Action != "secret.set" {
		t.Fatalf("audit after commit = %d entries", len(es))
	}
}
