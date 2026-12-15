package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// asPre011 rewrites galerie's stored fragments and the node's stored
// assignment as a server before 0.11 stored them: no container names its
// secret env (SecretEnv came with sealing). It returns each container's
// SecretEnv as the 0.11 deploy stored it.
func asPre011(t *testing.T, f *fixture) map[string][]string {
	t.Helper()
	ctx := context.Background()
	want := map[string][]string{}
	strip := func(raw []byte) []byte {
		var a model.Assignment
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		if a.SealedTo != "" {
			t.Fatal("fixture: expected an unsealed assignment")
		}
		for i := range a.Containers {
			if len(a.Containers[i].SecretEnv) > 0 {
				want[a.Containers[i].Name] = a.Containers[i].SecretEnv
			}
			a.Containers[i].SecretEnv = nil
		}
		b, err := json.Marshal(&a)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rows, err := storetest.Read(t, f.st).QueryContext(ctx, `SELECT app, node_id, fragment FROM app_fragments WHERE org_id=?`, org)
	if err != nil {
		t.Fatal(err)
	}
	type frag struct{ app, node, raw string }
	var frags []frag
	for rows.Next() {
		var fr frag
		if err := rows.Scan(&fr.app, &fr.node, &fr.raw); err != nil {
			t.Fatal(err)
		}
		frags = append(frags, fr)
	}
	rows.Close()
	if len(frags) == 0 {
		t.Fatal("fixture: no fragments")
	}
	for _, fr := range frags {
		if err := storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=? AND node_id=?`,
			string(strip([]byte(fr.raw))), org, fr.app, fr.node); err != nil {
			t.Fatal(err)
		}
	}
	body, _ := f.storedBody(t)
	if err := storetest.Exec(ctx, f.st, `UPDATE assignments SET body=? WHERE node_id=?`,
		strip([]byte(body)), f.nodeID); err != nil {
		t.Fatal(err)
	}
	return want
}

// legacySecrets are galerie's secret values: the vault secret, the
// database password (in the resource container and in DATABASE_URL).
var legacySecrets = []string{sessionSecret, dbPassword}

// configHashes maps each container of a to its config hash.
func configHashes(a *model.Assignment) map[string]string {
	out := map[string]string{}
	for _, c := range a.Containers {
		out[c.Name] = c.ConfigHash
	}
	return out
}

// An app deployed before 0.11 (its stored containers name no secret env)
// on a node that reports its key after the 0.11.1 server started: every
// secret value is sealed in what the node is served and what is stored,
// and no container's config hash moves (the agent recreates nothing).
func TestPre011DeploymentIsSealedWhenItsNodeIsKeyed(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	before := configHashes(storedPlain(t, f))
	if err := f.srv.service.ResealAll(ctx); err != nil { // the server's start
		t.Fatal(err)
	}
	k := f.keyNode(t)
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, legacySecrets)
	a, served := f.servedAssignment(t)
	noneIn(t, "served assignment", served, legacySecrets)
	opened := openedCopy(t, a, k)
	if c, _ := container(opened, objName(t, f.st, org, "galerie", "api")); c.Env["SESSION_SECRET"] != sessionSecret {
		t.Error("the node would not be sent SESSION_SECRET")
	}
	if got := configHashes(opened); !maps.Equal(got, before) {
		t.Errorf("config hashes moved: %v -> %v", before, got)
	}
	for _, w := range statusWarnings(t, f) {
		if w.Kind == WarnLegacySealedWhole {
			t.Errorf("unexpected warning: %s", w.Message)
		}
	}
}

// The box's case: the node was keyed under 0.11.0, so its stored
// assignment is sealed to its key with the pre-0.11 app's secrets in the
// clear. The 0.11.1 server's start seals them, raising the generation.
func TestPre011DeploymentOnAKeyedNodeIsSealedAtStart(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	want := asPre011(t, f)
	before := configHashes(storedPlain(t, f))
	k := f.keyNode(t)
	body, g1 := f.storedBody(t)
	if !strings.Contains(body, sessionSecret) {
		t.Fatal("fixture: expected 0.11.0's plaintext before the start")
	}
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	body, g2 := f.storedBody(t)
	if g2 <= g1 {
		t.Errorf("generation %d -> %d, want a raise", g1, g2)
	}
	noneIn(t, "stored assignment", body, legacySecrets)
	a, served := f.servedAssignment(t)
	noneIn(t, "served assignment", served, legacySecrets)
	opened := openedCopy(t, a, k)
	if got := configHashes(opened); !maps.Equal(got, before) {
		t.Errorf("config hashes moved: %v -> %v", before, got)
	}
	// The names are exactly what a 0.11 deploy stores.
	if len(want) == 0 {
		t.Fatal("fixture: the 0.11 deploy named no secret env")
	}
	for _, c := range a.Containers {
		if c.Labels[resolve.LabelApp] != "galerie" {
			continue
		}
		if !slices.Equal(c.SecretEnv, want[c.Name]) {
			t.Errorf("%s: secret env %v, want %v", c.Name, c.SecretEnv, want[c.Name])
		}
	}
	// A second start changes nothing.
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, g3 := f.storedBody(t); g3 != g2 {
		t.Errorf("a second start raised the generation %d -> %d", g2, g3)
	}
}

// A pre-0.11 deployment whose spec cannot be read cannot be told apart exactly:
// what can be found is sealed, and Status names the app until a redeploy.
func TestPre011DeploymentThatCannotBeToldWarns(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	before := configHashes(storedPlain(t, f))
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE deployments SET spec_version=999 WHERE org_id=? AND app=?`, org, "galerie"); err != nil {
		t.Fatal(err)
	}
	f.keyNode(t)
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	var msg string
	for _, w := range statusWarnings(t, f) {
		if w.Kind == WarnLegacySealedWhole {
			msg = w.Message
		}
	}
	if !strings.Contains(msg, "galerie") || !strings.Contains(msg, "redeploy") {
		t.Fatalf("warning = %q, want one naming galerie and a redeploy", msg)
	}
	// Every env value of the app is sealed, and nothing is recreated.
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, legacySecrets)
	if got := configHashes(storedPlain(t, f)); !maps.Equal(got, before) {
		t.Errorf("config hashes moved: %v -> %v", before, got)
	}

	// The entry names galerie by its id: galerie's auditor reads it.
	carriesAppID(t, f, "galerie", legacySealedAction)

	// A second start records nothing again and keeps the generation.
	_, g1 := f.storedBody(t)
	n1 := countAction(f.auditActions(t), legacySealedAction)
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, g2 := f.storedBody(t); g2 != g1 {
		t.Errorf("a second start raised the generation %d -> %d", g1, g2)
	}
	if n2 := countAction(f.auditActions(t), legacySealedAction); n2 != n1 {
		t.Errorf("%s entries %d -> %d at a second start", legacySealedAction, n1, n2)
	}

	// A redeploy seals by the spec and clears the warning.
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	body, _ = f.storedBody(t)
	noneIn(t, "stored assignment", body, legacySecrets)
	for _, w := range statusWarnings(t, f) {
		if w.Kind == WarnLegacySealedWhole {
			t.Errorf("warning after a redeploy: %s", w.Message)
		}
	}
}

// storedPlain is the stored assignment.
func storedPlain(t *testing.T, f *fixture) *model.Assignment {
	t.Helper()
	a, _ := storedAssignment(t, f)
	return a
}

// statusWarnings returns the owner's Status warnings.
func statusWarnings(t *testing.T, f *fixture) []Warning {
	t.Helper()
	st, err := f.owner.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st.Warnings
}

// The box's case, cut short: the backfill committed but the reseal that
// follows it did not run (a crash, or a failed recompose). The next start,
// and the serve path, must still seal: the fragment is no longer legacy,
// and the stored assignment is sealed to the key with the values in the
// clear.
func TestPre011ResealCutShortIsSealedAtTheNextStart(t *testing.T) {
	for _, path := range []string{"start", "serve"} {
		t.Run(path, func(t *testing.T) {
			f := sealedGalerie(t)
			ctx := context.Background()
			asPre011(t, f)
			k := f.keyNode(t)
			if _, err := f.srv.service.backfillSecretEnv(ctx, allApps(f.st, org)); err != nil {
				t.Fatal(err)
			}
			if body, _ := f.storedBody(t); !strings.Contains(body, sessionSecret) {
				t.Fatal("fixture: expected the plaintext a cut-short reseal leaves")
			}
			if path == "start" {
				if err := f.srv.service.ResealAll(ctx); err != nil {
					t.Fatal(err)
				}
				body, _ := f.storedBody(t)
				noneIn(t, "stored assignment", body, legacySecrets)
			}
			a, served := f.servedAssignment(t)
			noneIn(t, "served assignment", served, legacySecrets)
			if c, _ := container(openedCopy(t, a, k), objName(t, f.st, org, "galerie", "api")); c.Env["SESSION_SECRET"] != sessionSecret {
				t.Error("the node would not be sent SESSION_SECRET")
			}
		})
	}
}

// A fragment that cannot be handled at all (here one that does not parse,
// of an app sorted before galerie) neither stops the others nor goes
// unsaid: galerie is sealed and Status names the other app.
func TestPre011FragmentThatCannotBeCheckedWarnsAndOthersGoOn(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	f.keyNode(t)
	if err := storetest.Exec(ctx, f.st, `INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled)
		VALUES(?,?,?,?,?,0,0)`, org, "aardvark", "gone-node", "{not json", "dep-x"); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.service.ResealAll(ctx); err == nil {
		t.Error("ResealAll: no error for a fragment that does not parse")
	}
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, legacySecrets)
	var msg string
	for _, w := range statusWarnings(t, f) {
		if w.Kind == WarnLegacyUnchecked {
			msg = w.Message
		}
	}
	if !strings.Contains(msg, "aardvark") || strings.Contains(msg, "galerie") {
		t.Fatalf("warning = %q, want one naming aardvark only", msg)
	}
	// A second start records it once.
	f.srv.service.ResealAll(ctx)
	if n := countAction(f.auditActions(t), legacyUncheckedAction); n != 1 {
		t.Errorf("%d %s entries, want 1", n, legacyUncheckedAction)
	}
}

// A secret changed in the vault after the deploy: the stored value no
// longer matches any vault value, so only the spec can tell its name.
func TestPre011RotatedSecretIsToldByTheSpec(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	want := asPre011(t, f)
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "SESSION_SECRET", "rotated-since-the-deploy", "owner"); err != nil {
		t.Fatal(err)
	}
	f.keyNode(t)
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, legacySecrets)
	a := storedPlain(t, f)
	for _, c := range a.Containers {
		if c.Labels[resolve.LabelApp] == "galerie" && !slices.Equal(c.SecretEnv, want[c.Name]) {
			t.Errorf("%s: secret env %v, want %v", c.Name, c.SecretEnv, want[c.Name])
		}
	}
}

// An env value the spec does not name secret but that holds a vault value
// (an override removed since the deploy, say) is sealed by the vault match.
func TestPre011VaultValueMatchSealsWhatTheSpecMisses(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	addEnv := func(raw string) string {
		var a model.Assignment
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			t.Fatal(err)
		}
		for i := range a.Containers {
			if a.Containers[i].Name == objName(t, f.st, org, "galerie", "web") {
				a.Containers[i].Env["OLD_KEY"] = "k:" + sessionSecret
			}
		}
		b, _ := json.Marshal(&a)
		return string(b)
	}
	var raw string
	if err := storetest.Read(t, f.st).QueryRowContext(ctx, `SELECT fragment FROM app_fragments WHERE org_id=? AND app=?`, org, "galerie").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=?`, addEnv(raw), org, "galerie"); err != nil {
		t.Fatal(err)
	}
	f.keyNode(t)
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	if c, _ := container(storedPlain(t, f), objName(t, f.st, org, "galerie", "web")); !slices.Contains(c.Sealed, "OLD_KEY") {
		t.Errorf("OLD_KEY not sealed: sealed %v", c.Sealed)
	}
}

// A fragment on a keyed node whose backfill cannot be written (the
// database failing at start): its app's containers are still never served
// in the clear. They are sealed whole as they are served, and nothing is
// recreated.
func TestPre011UncheckedFragmentIsNeverServedInTheClear(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	k := f.keyNode(t)
	before := configHashes(storedPlain(t, f))
	fail := func() error { return errors.New("the database is failing") }
	f.srv.service.beforeBackfillWrite.Store(&fail)
	if err := f.srv.service.ResealAll(ctx); err == nil {
		t.Error("ResealAll: no error for a write that failed")
	}
	a, served := f.servedAssignment(t)
	noneIn(t, "served assignment", served, legacySecrets)
	opened := openedCopy(t, a, k)
	if c, _ := container(opened, objName(t, f.st, org, "galerie", "api")); c.Env["SESSION_SECRET"] != sessionSecret {
		t.Error("the node would not be sent SESSION_SECRET")
	}
	if got := configHashes(opened); !maps.Equal(got, before) {
		t.Errorf("config hashes moved: %v -> %v", before, got)
	}
	if apps := f.srv.service.unchecked.apps(org, f.nodeID); !slices.Equal(apps, []string{"galerie"}) {
		t.Errorf("unchecked apps = %v", apps)
	}
	if msg := warningOf(t, f, WarnLegacyUnchecked); !strings.Contains(msg, "galerie") {
		t.Errorf("warning = %q", msg)
	}
}

// A fragment that does not parse on a keyed node: the node cannot be
// composed, and what it is sent never holds the app's secrets.
func TestPre011UnparseableFragmentIsNeverServedInTheClear(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	f.keyNode(t)
	if err := storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=?`, "{not json", org, "galerie"); err != nil {
		t.Fatal(err)
	}
	f.srv.service.ResealAll(ctx)
	_, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment?after=0", true)
	noneIn(t, "served answer", body, legacySecrets)
}

// pgGalerie is galerie deployed with the real postgres driver (its
// password generated into the vault as DB_PASSWORD), stored as before 0.11,
// on a keyed node. It returns the 0.11 secret env, the database password,
// and the node's key.
func pgGalerie(t *testing.T) (*fixture, map[string][]string, string) {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
	})
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	pw, err := f.vault.Resolve(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD")
	if err != nil {
		t.Fatal(err)
	}
	want := asPre011(t, f)
	f.keyNode(t)
	return f, want, pw
}

// The backfill never creates a secret: with the database password gone
// from the vault, the driver is not let generate one, so the db container
// cannot be told and is sealed whole, with nothing added to the vault.
func TestPre011BackfillCreatesNoSecret(t *testing.T) {
	f, _, pw := pgGalerie(t)
	ctx := context.Background()
	if _, err := f.vault.Delete(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", "owner"); err != nil {
		t.Fatal(err)
	}
	sets := countAction(f.auditActions(t), "secret.set")
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD"); err == nil {
		t.Error("the backfill created DB_PASSWORD")
	}
	if n := countAction(f.auditActions(t), "secret.set"); n != sets {
		t.Errorf("secret.set entries %d -> %d", sets, n)
	}
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, []string{pw, sessionSecret})
	db, _ := container(storedPlain(t, f), objName(t, f.st, org, "galerie", "db"))
	if !slices.Equal(db.SecretEnv, slices.Sorted(maps.Keys(db.Env))) {
		t.Errorf("db secret env %v, want every env name (sealed whole)", db.SecretEnv)
	}
}

// A database password changed in the vault since the deploy: the stored
// values match no vault value, so only the driver (POSTGRES_PASSWORD) and
// the spec with the driver's secret outputs (DATABASE_URL) can tell them.
func TestPre011RotatedDatabasePasswordIsToldByTheDriver(t *testing.T) {
	f, want, pw := pgGalerie(t)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", "rotated-db-password", "owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, []string{pw, sessionSecret})
	for _, c := range storedPlain(t, f).Containers {
		if c.Labels[resolve.LabelApp] == "galerie" && !slices.Equal(c.SecretEnv, want[c.Name]) {
			t.Errorf("%s: secret env %v, want %v", c.Name, c.SecretEnv, want[c.Name])
		}
	}
}

// Overrides that cannot be read make every container of the app one that
// cannot be told: sealed whole, and warned of.
func TestPre011UnreadableOverridesSealWhole(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	f.keyNode(t)
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `ALTER TABLE overrides RENAME TO overrides_gone`); err != nil {
		t.Fatal(err)
	}
	// The backfill alone while they cannot be read (the reseal reads them
	// too), then the start's reseal.
	if _, err := f.srv.service.backfillSecretEnv(ctx, allApps(f.st, org)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `ALTER TABLE overrides_gone RENAME TO overrides`); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, legacySecrets)
	api, _ := container(storedPlain(t, f), objName(t, f.st, org, "galerie", "api"))
	if !slices.Equal(api.SecretEnv, slices.Sorted(maps.Keys(api.Env))) {
		t.Errorf("api secret env %v, want every env name", api.SecretEnv)
	}
	if msg := warningOf(t, f, WarnLegacySealedWhole); !strings.Contains(msg, "galerie") {
		t.Errorf("warning = %q", msg)
	}
}

// An app whose containers have no env, stored before 0.11 with a spec
// that cannot be read: nothing to seal, so nothing is written, audited or
// warned of, at any start.
func TestPre011NothingToSealIsNotRecorded(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE deployments SET spec_version=999 WHERE org_id=? AND app=?`, org, "blog"); err != nil {
		t.Fatal(err)
	}
	f.keyNode(t)
	for i := 0; i < 2; i++ {
		if err := f.srv.service.ResealAll(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := countAction(f.auditActions(t), legacySealedAction); n != 0 {
		t.Errorf("%d %s entries for an app with nothing to seal", n, legacySealedAction)
	}
	if msg := warningOf(t, f, WarnLegacySealedWhole); msg != "" {
		t.Errorf("warning = %q", msg)
	}
}

// A deploy that writes a fragment between the backfill's read and its write
// wins, though both texts are stored encrypted.
func TestBackfillDoesNotOverwriteAChange(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	asPre011(t, f)
	was := fragmentOn(t, f, "galerie", f.nodeID)
	changed := strings.Replace(was, `"containers":`, `"registries":[],"containers":`, 1)
	if changed == was {
		t.Fatal("fixture: the fragment lists no containers")
	}
	change := func() error {
		return storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app='galerie' AND node_id=?`, changed, org, f.nodeID)
	}
	f.srv.service.beforeBackfillWrite.Store(&change)
	nodes, err := f.srv.service.backfillSecretEnv(ctx, allApps(f.st, org))
	if err != nil || len(nodes) != 0 {
		t.Errorf("the backfill wrote to %d nodes, %v", len(nodes), err)
	}
	if got := fragmentOn(t, f, "galerie", f.nodeID); got != changed {
		t.Error("the backfill overwrote a fragment that changed after its read")
	}
	if n := countAction(f.auditActions(t), legacySealedAction); n != 0 {
		t.Errorf("%d entries say the fragment was sealed", n)
	}

	// Unchanged, though encrypted again meanwhile: it is written.
	again := func() error {
		return storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app='galerie' AND node_id=?`, changed, org, f.nodeID)
	}
	f.srv.service.beforeBackfillWrite.Store(&again)
	if nodes, err := f.srv.service.backfillSecretEnv(ctx, allApps(f.st, org)); err != nil || len(nodes) != 1 {
		t.Errorf("the backfill of an unchanged fragment wrote to %d nodes, %v", len(nodes), err)
	}
}

// damageFragment makes app's stored fragment on f's node one that can't be
// opened: with its last byte changed, or of a later format.
func damageFragment(t *testing.T, f *fixture, app string, later bool) {
	t.Helper()
	q := store.Unscoped(f.st, "damage a fragment")
	var b []byte
	if err := q.QueryRowContext(context.Background(), `SELECT fragment_enc FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`, org, app, f.nodeID).Scan(&b); err != nil {
		t.Fatal(err)
	}
	if later {
		b[2]++
	} else {
		b[len(b)-1] ^= 1
	}
	if _, err := q.ExecContext(context.Background(), `UPDATE app_fragments SET fragment_enc=? WHERE org_id=? AND app=? AND node_id=?`, b, org, app, f.nodeID); err != nil {
		t.Fatal(err)
	}
}

// One fragment that can't be opened doesn't keep the backfill from the
// others, and its app is recorded as one that could not be checked.
func TestBackfillGoesOnPastADamagedFragment(t *testing.T) {
	for name, later := range map[string]bool{"altered": false, "a later format": true} {
		t.Run(name, func(t *testing.T) {
			f := sealedGalerie(t)
			ctx := context.Background()
			if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
				t.Fatal(err)
			}
			want := asPre011(t, f)
			damageFragment(t, f, "blog", later) // before galerie in the list
			nodes, err := f.srv.service.backfillSecretEnv(ctx, allApps(f.st, org))
			if err == nil || !strings.Contains(err.Error(), "fragment blog on "+f.nodeID) {
				t.Errorf("err = %v, want one naming blog's fragment", err)
			}
			if !slices.Equal(nodes, []string{f.nodeID}) {
				t.Errorf("backfilled nodes = %v, want galerie's", nodes)
			}
			api := objName(t, f.st, org, "galerie", "api")
			if !strings.Contains(fragmentOn(t, f, "galerie", f.nodeID), `"secret_env"`) || len(want[api]) == 0 {
				t.Error("galerie's fragment was not filled in")
			}
			blog, err := allApps(f.st, org).AppIDByName(ctx, "blog")
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := f.srv.service.uncheckedByAudit(ctx, allApps(f.st, org), store.App{ID: blog, Name: "blog"}); err != nil || !ok {
				t.Errorf("blog unchecked = %v, %v; want true", ok, err)
			}
		})
	}
}

// A redeploy of the app replaces its damaged fragment: it needs the old one
// only for the node it is on.
func TestRedeployReplacesADamagedFragment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "blog")
	was := fragmentOn(t, f, "blog", f.nodeID)
	damageFragment(t, f, "blog", false)
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatalf("redeploy: %v", err)
	}
	var a, b model.Assignment
	if err := json.Unmarshal([]byte(was), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fragmentOn(t, f, "blog", f.nodeID)), &b); err != nil || len(b.Containers) != len(a.Containers) || len(b.Containers) == 0 {
		t.Errorf("the fragment after it: %d containers, %v; want %d", len(b.Containers), err, len(a.Containers))
	}
}
