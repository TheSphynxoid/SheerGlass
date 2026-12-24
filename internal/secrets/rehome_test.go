package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// rehomeCut is the stale-request cut-off the tests give store.RehomeApp
// (no backup request is seeded).
var rehomeCut = time.Unix(0, 1000)

// canary is the value of org's app's secret name: each is distinct, so a
// value found where it should not be names where it came from.
func canary(org, app, name string) string { return "canary-" + org + "-" + app + "-" + name + "-7f3c" }

// rehomeWorld is two organisations of two apps each (blog in both), and
// the platform's own secrets in each: the settings' vault names and the
// box's (_platform), and the accounts' (_accounts).
var rehomeWorld = []struct{ org, app, name string }{
	{"o1", "shop", "A"}, {"o1", "shop", "B"}, {"o1", "blog", "A"},
	{"o2", "blog", "A"}, {"o2", "wiki", "A"},
	{"o1", "_platform", "CLOUDFLARE_API_TOKEN"}, {"o1", "_platform", "PUBLIC_DNS01_TOKEN"},
	{"o1", "_platform", "REGISTRY_PULL_TOKEN"}, {"o1", "_platform", "TUNNEL_TOKEN"}, {"o1", "_accounts", "A"},
	{"o2", "_platform", "CLOUDFLARE_API_TOKEN"}, {"o2", "_platform", "B2_PASSWORD"},
}

func seedRehomeWorld(t *testing.T) fixture {
	t.Helper()
	f := newVault(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2", "o3"} {
		if _, err := f.st.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range rehomeWorld {
		if !strings.HasPrefix(s.app, "_") {
			if _, err := f.all(s.org).EnsureApp(ctx, s.app); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.v.Set(ctx, f.all(s.org), s.app, s.name, canary(s.org, s.app, s.name), "owner-"+s.org); err != nil {
			t.Fatal(err)
		}
	}
	// One generated secret, so a source other than the CLI's is kept too.
	if _, err := f.v.Generate(ctx, f.all("o1"), "shop", "G", 16); err != nil {
		t.Fatal(err)
	}
	return f
}

// secretRow is a secrets row as stored.
type secretRow struct {
	ct, source, by string
	at             int64
}

// secretRows reads every secrets row, by "org/app/name".
func secretRows(t *testing.T, f fixture) map[string]secretRow {
	t.Helper()
	rows, err := store.Unscoped(f.st, "test").QueryContext(context.Background(),
		`SELECT org_id, app, name, value_enc, source, set_by, set_at FROM secrets`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]secretRow{}
	for rows.Next() {
		var org, app, name string
		var r secretRow
		var ct []byte
		if err := rows.Scan(&org, &app, &name, &ct, &r.source, &r.by, &r.at); err != nil {
			t.Fatal(err)
		}
		r.ct = hex.EncodeToString(ct)
		out[org+"/"+app+"/"+name] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// dataKeys reads every organisation's wrapped data key.
func dataKeys(t *testing.T, f fixture) map[string]string {
	t.Helper()
	rows, err := store.Unscoped(f.st, "test").QueryContext(context.Background(), `SELECT org_id, wrapped FROM data_keys WHERE purpose='vault'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var org string
		var w []byte
		if err := rows.Scan(&org, &w); err != nil {
			t.Fatal(err)
		}
		out[org] = hex.EncodeToString(w)
	}
	return out
}

// appsOf lists org's apps by name.
func appsOf(t *testing.T, f fixture, org string) []string {
	t.Helper()
	apps, err := f.all(org).Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range apps {
		out = append(out, a.Name)
	}
	slices.Sort(out)
	return out
}

// rehome runs store.RehomeApp, with the vault, in one transaction of f's
// store. A nil after makes the transaction commit, even when the rehome
// failed (so a failure is shown to have written nothing by itself); an
// error rolls it back.
func (f fixture) rehome(t *testing.T, from, to, app, newName string, after error) (store.Rehomed, error) {
	t.Helper()
	var got store.Rehomed
	var rerr error
	err := f.st.Tx(context.Background(), func(tx *store.Store) error {
		got, rerr = store.RehomeApp(context.Background(), f.all(from).In(tx), f.all(to).In(tx), app, newName, rehomeCut, f.v)
		return after
	})
	if !errors.Is(err, after) {
		t.Fatalf("Tx = %v, want %v", err, after)
	}
	return got, rerr
}

// checkMoved checks that the app's secrets (before, as org/app) are now
// newOrg/newName's: resolvable to the same values, with the same source,
// set_by and set_at, new ciphertexts, none left under org/app; and that
// every other row, and the data keys but newOrg's new one, are unchanged.
func checkMoved(t *testing.T, f fixture, before map[string]secretRow, keys map[string]string, org, app, newOrg, newName string, generated string) {
	t.Helper()
	ctx := context.Background()
	after := secretRows(t, f)
	oldPrefix, newPrefix := org+"/"+app+"/", newOrg+"/"+newName+"/"
	moved := 0
	for k, b := range before {
		if !strings.HasPrefix(k, oldPrefix) {
			if a, ok := after[k]; !ok || a != b {
				t.Errorf("%s changed: %v → %v (present %v)", k, b, a, ok)
			}
			continue
		}
		moved++
		name := strings.TrimPrefix(k, oldPrefix)
		if _, ok := after[k]; ok {
			t.Errorf("%s is still stored", k)
		}
		a, ok := after[newPrefix+name]
		if !ok {
			t.Errorf("%s%s missing", newPrefix, name)
			continue
		}
		if a.source != b.source || a.by != b.by || a.at != b.at {
			t.Errorf("%s%s = source %q by %q at %d; want %q %q %d", newPrefix, name, a.source, a.by, a.at, b.source, b.by, b.at)
		}
		if a.ct == b.ct {
			t.Errorf("%s%s kept its ciphertext", newPrefix, name)
		}
		want := canary(org, app, name)
		if name == "G" {
			want = generated
		}
		if got, err := f.v.Resolve(ctx, f.all(newOrg), newName, name); err != nil || got != want {
			t.Errorf("%s%s resolves to the value = %v, err %v", newPrefix, name, got == want, err)
		}
		if _, err := f.v.Resolve(ctx, f.all(org), app, name); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s still resolves: err %v", k, err)
		}
	}
	if len(after) != len(before) || moved == 0 {
		t.Errorf("%d rows after, %d before, %d moved", len(after), len(before), moved)
	}
	gotKeys := dataKeys(t, f)
	for o, k := range keys {
		if gotKeys[o] != k {
			t.Errorf("the data key of %s changed", o)
		}
	}
	if _, ok := gotKeys[newOrg]; !ok {
		t.Errorf("%s has no data key", newOrg)
	}
	if ms, err := f.v.List(ctx, f.all(newOrg), newName); err != nil || len(ms) != moved {
		t.Errorf("List(%s %s) = %d secrets, %v; want %d", newOrg, newName, len(ms), err, moved)
	}
}

// generatedValue is the value Generate gave o1 shop's G.
func generatedValue(t *testing.T, f fixture) string {
	t.Helper()
	v, err := f.v.Resolve(context.Background(), f.all("o1"), "shop", "G")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestRehomeSecretsAcrossOrgs: o1's shop (A, B and a generated G) moved to
// o2 as store: they resolve there, re-encrypted under o2's key, and are
// not found in o1; o1's blog, o2's blog and wiki and every platform
// secret are untouched. A new o1 shop reads none of them. Into o3, which
// has no data key yet, one is made.
func TestRehomeSecretsAcrossOrgs(t *testing.T) {
	ctx := context.Background()
	f := seedRehomeWorld(t)
	gen := generatedValue(t, f)
	before, keys := secretRows(t, f), dataKeys(t, f)

	got, err := f.rehome(t, "o1", "o2", "shop", "store", nil)
	if err != nil {
		t.Fatalf("RehomeApp: %v", err)
	}
	if !slices.Equal(got.Secrets, []string{"A", "B", "G"}) || got.Rows["secrets"] != 3 {
		t.Errorf("Rehomed secrets = %v, rows %d; want [A B G], 3", got.Secrets, got.Rows["secrets"])
	}
	checkMoved(t, f, before, keys, "o1", "shop", "o2", "store", gen)

	// The freed name starts clean.
	if _, err := f.all("o1").EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"A", "B", "G"} {
		if _, err := f.v.Resolve(ctx, f.all("o1"), "shop", n); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a new o1 shop reads %s: err %v", n, err)
		}
	}
	if ms, err := f.v.List(ctx, f.all("o1"), "shop"); err != nil || len(ms) != 0 {
		t.Errorf("a new o1 shop lists %d secrets, %v", len(ms), err)
	}

	t.Run("into an organisation with no data key", func(t *testing.T) {
		f := seedRehomeWorld(t)
		gen := generatedValue(t, f)
		before, keys := secretRows(t, f), dataKeys(t, f)
		if _, ok := keys["o3"]; ok {
			t.Fatal("o3 has a data key before the move")
		}
		if _, err := f.rehome(t, "o1", "o3", "shop", "shop", nil); err != nil {
			t.Fatalf("RehomeApp: %v", err)
		}
		checkMoved(t, f, before, keys, "o1", "shop", "o3", "shop", gen)
	})
	t.Run("an app with no secret", func(t *testing.T) {
		f := seedRehomeWorld(t)
		if _, err := f.all("o1").EnsureApp(ctx, "bare"); err != nil {
			t.Fatal(err)
		}
		before, keys := secretRows(t, f), dataKeys(t, f)
		got, err := f.rehome(t, "o1", "o3", "bare", "bare", nil)
		if err != nil || len(got.Secrets) != 0 || got.Rows["secrets"] != 0 {
			t.Fatalf("RehomeApp = %+v, %v", got, err)
		}
		if after := secretRows(t, f); !maps.Equal(after, before) {
			t.Error("a move with no secret changed the secrets")
		}
		if after := dataKeys(t, f); !maps.Equal(after, keys) {
			t.Error("a move with no secret made a data key")
		}
	})
}

// TestRehomeSecretsRename: o1's shop renamed store in o1: its secrets
// follow the name under o1's own key; o2, and o1's blog, are untouched.
func TestRehomeSecretsRename(t *testing.T) {
	f := seedRehomeWorld(t)
	gen := generatedValue(t, f)
	before, keys := secretRows(t, f), dataKeys(t, f)
	got, err := f.rehome(t, "o1", "o1", "shop", "store", nil)
	if err != nil {
		t.Fatalf("RehomeApp: %v", err)
	}
	if !slices.Equal(got.Secrets, []string{"A", "B", "G"}) {
		t.Errorf("Rehomed secrets = %v", got.Secrets)
	}
	checkMoved(t, f, before, keys, "o1", "shop", "o1", "store", gen)
	if !maps.Equal(dataKeys(t, f), keys) {
		t.Error("a rename changed the data keys")
	}
}

// TestRehomeSecretsRollsBack: a failure anywhere leaves the app, its rows
// and its secrets where they were, and makes no data key:
//   - the caller's transaction fails after the rehome;
//   - the secrets half fails (a ciphertext that does not open), and the
//     caller commits anyway;
//   - the rows half refuses (the name is taken), and the caller commits.
func TestRehomeSecretsRollsBack(t *testing.T) {
	ctx := context.Background()
	unchanged := func(t *testing.T, f fixture, before map[string]secretRow, keys map[string]string, to string) {
		t.Helper()
		if after := secretRows(t, f); !maps.Equal(after, before) {
			t.Errorf("the secrets changed:\n got %v\nwant %v", after, before)
		}
		if after := dataKeys(t, f); !maps.Equal(after, keys) {
			t.Errorf("the data keys changed")
		}
		if got := appsOf(t, f, "o1"); !slices.Equal(got, []string{"blog", "shop"}) {
			t.Errorf("o1's apps = %v, want [blog shop]", got)
		}
		if got := appsOf(t, f, to); slices.Contains(got, "store") {
			t.Errorf("%s has an app store: %v", to, got)
		}
		if got, err := f.v.Resolve(ctx, f.all("o1"), "shop", "A"); err != nil || got != canary("o1", "shop", "A") {
			t.Errorf("o1 shop A resolves to its value = %v, err %v", got == canary("o1", "shop", "A"), err)
		}
		if _, err := f.v.Resolve(ctx, f.all(to), "store", "A"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s store A: err %v, want not found", to, err)
		}
	}
	for _, to := range []string{"o2", "o3", "o1"} {
		t.Run("caller fails, to "+to, func(t *testing.T) {
			f := seedRehomeWorld(t)
			before, keys := secretRows(t, f), dataKeys(t, f)
			boom := errors.New("boom")
			if _, err := f.rehome(t, "o1", to, "shop", "store", boom); err != nil {
				t.Fatalf("RehomeApp: %v", err)
			}
			unchanged(t, f, before, keys, to)
		})
		t.Run("secrets half fails, to "+to, func(t *testing.T) {
			f := seedRehomeWorld(t)
			corrupt(t, f, "o1", "shop", "B")
			before, keys := secretRows(t, f), dataKeys(t, f)
			_, err := f.rehome(t, "o1", to, "shop", "store", nil)
			if !errors.Is(err, ErrDecrypt) {
				t.Fatalf("RehomeApp = %v, want ErrDecrypt", err)
			}
			unchanged(t, f, before, keys, to)
		})
	}
	t.Run("rows half refuses", func(t *testing.T) {
		f := seedRehomeWorld(t)
		before, keys := secretRows(t, f), dataKeys(t, f)
		if _, err := f.rehome(t, "o1", "o2", "shop", "wiki", nil); !errors.Is(err, store.ErrAppExists) {
			t.Fatalf("RehomeApp onto o2 wiki = %v, want ErrAppExists", err)
		}
		unchanged(t, f, before, keys, "o2")
	})
}

// corrupt flips the last byte of org's app's secret name's ciphertext.
func corrupt(t *testing.T, f fixture, org, app, name string) []byte {
	t.Helper()
	q := store.Unscoped(f.st, "test")
	var ct []byte
	if err := q.QueryRowContext(context.Background(), `SELECT value_enc FROM secrets WHERE org_id=? AND app=? AND name=?`, org, app, name).Scan(&ct); err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 0xff
	if _, err := q.ExecContext(context.Background(), `UPDATE secrets SET value_enc=? WHERE org_id=? AND app=? AND name=?`, ct, org, app, name); err != nil {
		t.Fatal(err)
	}
	return ct
}

// TestRehomeNeverOutputsValues: a rehome that fails on a corrupted
// ciphertext (B, after A was decrypted) names the secret only. Neither its
// error nor any log line holds a value, a ciphertext, or the ciphertext's
// hex or base64.
func TestRehomeNeverOutputsValues(t *testing.T) {
	var logs bytes.Buffer
	prevSlog := slog.Default()
	prevOut, prevFlags := log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.SetOutput(&logs)
	t.Cleanup(func() {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	f := seedRehomeWorld(t)
	gen := generatedValue(t, f)
	bad := corrupt(t, f, "o1", "shop", "B")
	var forbidden []string
	for _, s := range rehomeWorld {
		forbidden = append(forbidden, canary(s.org, s.app, s.name))
	}
	forbidden = append(forbidden, gen, string(bad), hex.EncodeToString(bad),
		base64.StdEncoding.EncodeToString(bad), base64.RawURLEncoding.EncodeToString(bad))
	for _, r := range secretRows(t, f) {
		raw, _ := hex.DecodeString(r.ct)
		forbidden = append(forbidden, r.ct, string(raw), base64.StdEncoding.EncodeToString(raw))
	}

	for _, to := range []string{"o2", "o1"} {
		_, err := f.rehome(t, "o1", to, "shop", "store", nil)
		if err == nil {
			t.Fatal("a rehome over a corrupted ciphertext succeeded")
		}
		msg := err.Error() + fmt.Sprintf(" %v %+v", err, err)
		for _, s := range forbidden {
			if strings.Contains(msg, s) {
				t.Errorf("the error carries a value or a ciphertext: %d bytes of it", len(s))
			}
		}
		if !strings.Contains(msg, "o1/shop/B") {
			t.Errorf("the error does not name the secret: %v", err)
		}
	}
	// The vault's own call, refused before the rows moved, says no more.
	err := f.st.Tx(context.Background(), func(tx *store.Store) error {
		_, err := f.v.Rehome(context.Background(), f.all("o1").In(tx), f.all("o2").In(tx), "shop", "store")
		return err
	})
	if err == nil {
		t.Fatal("Vault.Rehome before the rows moved succeeded")
	}
	for _, s := range forbidden {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the refusal carries a value or a ciphertext")
		}
	}
	for _, s := range forbidden {
		if strings.Contains(logs.String(), s) {
			t.Errorf("a log line carries a value or a ciphertext: %d bytes of it", len(s))
		}
	}
}

// TestRehomeRefusesPseudoApps: the platform's apps (_platform, the
// settings' and the box's secrets; _accounts) never move, as source or
// target, through the vault or the store; a handle on some apps only is
// refused; and the vault refuses to move secrets ahead of the app's rows.
// Nothing changes.
func TestRehomeRefusesPseudoApps(t *testing.T) {
	ctx := context.Background()
	f := seedRehomeWorld(t)
	before, keys := secretRows(t, f), dataKeys(t, f)
	some := f.appScoped(t, "o1", "shop")
	err := f.st.Tx(ctx, func(tx *store.Store) error {
		o1, o2 := f.all("o1").In(tx), f.all("o2").In(tx)
		for _, c := range []struct{ app, newName string }{
			{"_platform", "_platform"}, {"_platform", "store"}, {"_accounts", "store"}, {"shop", "_platform"}, {"shop", "_accounts"},
		} {
			if _, err := f.v.Rehome(ctx, o1, o2, c.app, c.newName); !errors.Is(err, store.ErrOutOfScope) {
				t.Errorf("Vault.Rehome(%s → %s) = %v, want ErrOutOfScope", c.app, c.newName, err)
			}
			if _, err := store.RehomeApp(ctx, o1, o2, c.app, c.newName, rehomeCut, f.v); !errors.Is(err, store.ErrOutOfScope) {
				t.Errorf("RehomeApp(%s → %s) = %v, want ErrOutOfScope", c.app, c.newName, err)
			}
		}
		if _, err := f.v.Rehome(ctx, some.In(tx), o2, "shop", "store"); !errors.Is(err, store.ErrOutOfScope) {
			t.Errorf("Vault.Rehome from a handle on shop only = %v, want ErrOutOfScope", err)
		}
		if _, err := f.v.Rehome(ctx, o1, some.In(tx), "shop", "store"); !errors.Is(err, store.ErrOutOfScope) {
			t.Errorf("Vault.Rehome to a handle on shop only = %v, want ErrOutOfScope", err)
		}
		// Ahead of the rows: the app is still o1's shop.
		if _, err := f.v.Rehome(ctx, o1, o2, "shop", "store"); err == nil {
			t.Error("Vault.Rehome before the app's rows moved succeeded")
		}
		if _, err := f.v.Rehome(ctx, o1, o2, "shop", "blog"); err == nil {
			t.Error("Vault.Rehome onto another app, with the app still in o1, succeeded")
		}
		if _, err := f.v.Rehome(ctx, o1, o1, "shop", "shop"); err == nil {
			t.Error("Vault.Rehome onto the app itself succeeded")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if after := secretRows(t, f); !maps.Equal(after, before) {
		t.Errorf("refused rehomes changed the secrets")
	}
	if after := dataKeys(t, f); !maps.Equal(after, keys) {
		t.Errorf("refused rehomes changed the data keys")
	}
}
