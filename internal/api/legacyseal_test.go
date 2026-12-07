package api

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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
	rows, err := f.st.Q().QueryContext(ctx, `SELECT app, node_id, fragment FROM app_fragments WHERE org_id=?`, org)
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
		if _, err := f.st.Q().ExecContext(ctx, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=? AND node_id=?`,
			string(strip([]byte(fr.raw))), org, fr.app, fr.node); err != nil {
			t.Fatal(err)
		}
	}
	body, _ := f.storedBody(t)
	if _, err := f.st.Q().ExecContext(ctx, `UPDATE assignments SET body=? WHERE org_id=? AND node_id=?`,
		strip([]byte(body)), org, f.nodeID); err != nil {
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
	if c, _ := container(opened, "sg-galerie-api"); c.Env["SESSION_SECRET"] != sessionSecret {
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
	if _, err := f.st.Q().ExecContext(ctx, `UPDATE deployments SET spec_version=999 WHERE org_id=? AND app=?`, org, "galerie"); err != nil {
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
			if _, err := f.srv.service.backfillSecretEnv(ctx, org); err != nil {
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
			if c, _ := container(openedCopy(t, a, k), "sg-galerie-api"); c.Env["SESSION_SECRET"] != sessionSecret {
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
	if _, err := f.st.Q().ExecContext(ctx, `INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled)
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
	if err := f.vault.Set(ctx, org, "galerie", "SESSION_SECRET", "rotated-since-the-deploy", "owner"); err != nil {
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
			if a.Containers[i].Name == "sg-galerie-web" {
				a.Containers[i].Env["OLD_KEY"] = "k:" + sessionSecret
			}
		}
		b, _ := json.Marshal(&a)
		return string(b)
	}
	var raw string
	if err := f.st.Q().QueryRowContext(ctx, `SELECT fragment FROM app_fragments WHERE org_id=? AND app=?`, org, "galerie").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Q().ExecContext(ctx, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=?`, addEnv(raw), org, "galerie"); err != nil {
		t.Fatal(err)
	}
	f.keyNode(t)
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	if c, _ := container(storedPlain(t, f), "sg-galerie-web"); !slices.Contains(c.Sealed, "OLD_KEY") {
		t.Errorf("OLD_KEY not sealed: sealed %v", c.Sealed)
	}
}
