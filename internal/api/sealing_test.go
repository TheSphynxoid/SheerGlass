package api

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

const registryPullToken = "pull-t0ken-sentinel-value"

// sealedGalerie is galerie deployed on a node with a vault secret
// (SESSION_SECRET), an interpolated secret (the database url), a tunnel token
// and a backup password, the node not yet keyed.
func sealedGalerie(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, ingress.TunnelTokenSecret, tunnelToken, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "EXTRA", runExtraSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

// secretValues are the values no keyed node may be sent or stored in the clear.
func secretValues(t *testing.T, f *fixture) []string {
	t.Helper()
	local, err := f.vault.Resolve(context.Background(), allApps(f.st, org), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil {
		t.Fatalf("local backup password: %v", err)
	}
	return []string{sessionSecret, dbPassword, tunnelToken, local, runExtraSecret, runEnvValue, registryPullToken}
}

func noneIn(t *testing.T, what string, text string, vs []string) {
	t.Helper()
	for _, v := range vs {
		if strings.Contains(text, v) {
			t.Errorf("%s holds a secret value (%d bytes)", what, len(v))
		}
	}
}

// keyNode gives the fixture's node a key through its report, as an upgraded
// agent does, and returns the key pair standing in for the agent's.
func (f *fixture) keyNode(t *testing.T) *seal.KeyPair {
	t.Helper()
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(context.Background(), f.nodeID, Report{PublicKey: seal.EncodePublic(k.Public)}); err != nil {
		t.Fatal(err)
	}
	return k
}

// nodeCall calls a node route; withSeal adds the seal capability.
func (f *fixture) nodeCall(t *testing.T, method, path string, withSeal bool) (int, string) {
	t.Helper()
	if withSeal {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + sealCapability + "=1"
	}
	req, err := http.NewRequest(method, f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.nodeTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (f *fixture) servedAssignment(t *testing.T) (*model.Assignment, string) {
	t.Helper()
	code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment?after=0", true)
	if code != http.StatusOK {
		t.Fatalf("assignment: %d %s", code, body)
	}
	var a model.Assignment
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err)
	}
	return &a, body
}

func (f *fixture) storedBody(t *testing.T) (string, int64) {
	t.Helper()
	b, g, err := f.st.Assignment(context.Background(), f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), g
}

// openedCopy opens every sealed value of a with k, as the agent does.
func openedCopy(t *testing.T, a *model.Assignment, k *seal.KeyPair) *model.Assignment {
	t.Helper()
	b, _ := json.Marshal(a)
	var out model.Assignment
	json.Unmarshal(b, &out)
	ring := &seal.KeyRing{Current: k}
	for i := range out.Containers {
		c := &out.Containers[i]
		for _, n := range c.Sealed {
			v, err := ring.Open(c.Name, n, c.Env[n])
			if err != nil {
				t.Fatalf("container %s env %s: %v", c.Name, n, err)
			}
			c.Env[n] = v
		}
		c.Sealed = nil
	}
	for i := range out.Backups {
		for j := range out.Backups[i].Targets {
			tg := &out.Backups[i].Targets[j]
			if !tg.PasswordSealed {
				continue
			}
			v, err := ring.Open(seal.BackupBinding(tg.Name), seal.BackupPasswordName, tg.Password)
			if err != nil {
				t.Fatalf("backup target %s: %v", tg.Name, err)
			}
			tg.Password, tg.PasswordSealed = v, false
		}
	}
	return &out
}

func TestStoredAssignmentHoldsNoPlaintextSecret(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	plain, _ := f.servedAssignment(t) // unkeyed: plaintext, sealed nothing
	secretsList := secretValues(t, f)
	pb, _ := json.Marshal(plain)
	for _, s := range []string{sessionSecret, dbPassword, tunnelToken, secretsList[3]} {
		if !strings.Contains(string(pb), s) {
			t.Fatalf("fixture: an unkeyed node should be served the plaintext secret (%d bytes)", len(s))
		}
	}
	k := f.keyNode(t)

	check := func(when string) {
		t.Helper()
		body, _ := f.storedBody(t)
		noneIn(t, when+": stored assignment", body, secretsList)
		a, served := f.servedAssignment(t)
		noneIn(t, when+": served assignment", served, secretsList)
		if a.SealedTo != k.KeyID() {
			t.Errorf("%s: SealedTo = %q, want %q", when, a.SealedTo, k.KeyID())
		}
		// What the node opens is what an unkeyed node was sent.
		got := openedCopy(t, a, k)
		for i := range got.Containers {
			j := slices.IndexFunc(plain.Containers, func(c model.Container) bool { return c.Name == got.Containers[i].Name })
			if j < 0 {
				t.Fatalf("%s: container %s is new", when, got.Containers[i].Name)
			}
			if !mapsEqual(got.Containers[i].Env, plain.Containers[j].Env) {
				t.Errorf("%s: %s env differs after opening", when, got.Containers[i].Name)
			}
		}
		if !jsonEqual(got.Backups, plain.Backups) {
			t.Errorf("%s: backup jobs differ after opening", when)
		}
	}
	check("after the key is set")

	// A later deploy (replaceFragments) stores sealed values too.
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	body, _ := f.storedBody(t)
	noneIn(t, "after another deploy: stored assignment", body, secretsList)
	// So does a recompose after a settings change.
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.local_port": 8081}), false); err != nil {
		t.Fatalf("settings save: %v", err)
	}
	body, _ = f.storedBody(t)
	noneIn(t, "after a settings save: stored assignment", body, secretsList)

	// The secret-marked values are exactly the sealed ones.
	a, _ := f.servedAssignment(t)
	for _, c := range a.Containers {
		if !slices.Equal(c.SecretEnv, c.Sealed) {
			t.Errorf("%s: SecretEnv %v, Sealed %v", c.Name, c.SecretEnv, c.Sealed)
		}
		for _, n := range c.Sealed {
			if !strings.HasPrefix(c.Env[n], seal.Prefix) {
				t.Errorf("%s: %s is not sealed", c.Name, n)
			}
		}
	}
	cfd, ok := container(a, ingress.CloudflaredName)
	if !ok || !slices.Equal(cfd.Sealed, []string{"TUNNEL_TOKEN"}) {
		t.Errorf("sg-cloudflared sealed = %v (present %v)", cfd.Sealed, ok)
	}
	db, ok := container(a, objName(t, f.st, org, "galerie", "db"))
	if !ok || !slices.Contains(db.Sealed, "POSTGRES_PASSWORD") {
		t.Errorf("db container sealed = %v (present %v)", db.Sealed, ok)
	}
}

func mapsEqual(a, b map[string]string) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func TestRegisteringAKeyReSealsStoredAssignment(t *testing.T) {
	f := sealedGalerie(t)
	before, g0 := f.storedBody(t)
	if !strings.Contains(before, sessionSecret) {
		t.Fatal("fixture: the unkeyed stored assignment should hold plaintext")
	}
	k := f.keyNode(t)
	after, g1 := f.storedBody(t)
	if g1 <= g0 {
		t.Errorf("generation %d -> %d, want a raise", g0, g1)
	}
	noneIn(t, "stored assignment", after, secretValues(t, f))
	var a model.Assignment
	json.Unmarshal([]byte(after), &a)
	if a.SealedTo != k.KeyID() {
		t.Errorf("SealedTo = %q", a.SealedTo)
	}
}

func TestKeyChangeReSealsAndBumpsGeneration(t *testing.T) {
	f := sealedGalerie(t)
	k1 := f.keyNode(t)
	_, g1 := f.storedBody(t)
	k2, _ := seal.GenerateKey()
	f.rotateTo(t, k1, k2)
	body, g2 := f.storedBody(t)
	if g2 <= g1 {
		t.Errorf("generation %d -> %d, want a raise", g1, g2)
	}
	var a model.Assignment
	json.Unmarshal([]byte(body), &a)
	if a.SealedTo != k2.KeyID() || a.SealedTo == k1.KeyID() {
		t.Errorf("SealedTo = %q, want the new key %q", a.SealedTo, k2.KeyID())
	}
	opened := openedCopy(t, &a, k2)
	if c, _ := container(opened, objName(t, f.st, org, "galerie", "api")); c.Env["SESSION_SECRET"] != sessionSecret {
		t.Error("the new key does not open the secret")
	}
}

func TestRecomposeWithoutChangeKeepsGeneration(t *testing.T) {
	f := sealedGalerie(t)
	f.keyNode(t)
	body, g := f.storedBody(t)
	for i := 0; i < 3; i++ {
		es, err := f.srv.service.recomposeAll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if e.raised {
				t.Fatalf("recompose %d raised %s", i, e.Node)
			}
		}
	}
	body2, g2 := f.storedBody(t)
	if g2 != g || body2 != body {
		t.Errorf("generation %d -> %d (or body changed) with nothing changed", g, g2)
	}
}

func TestSealedAssignmentKeepsConfigHash(t *testing.T) {
	f := sealedGalerie(t)
	plain, _ := f.servedAssignment(t)
	k := f.keyNode(t)
	sealed, _ := f.servedAssignment(t)
	for _, c := range sealed.Containers {
		j := slices.IndexFunc(plain.Containers, func(p model.Container) bool { return p.Name == c.Name })
		if j < 0 {
			t.Fatalf("container %s is new", c.Name)
		}
		p := plain.Containers[j]
		if c.ConfigHash != p.ConfigHash || c.Labels[resolve.LabelConfigHash] != p.Labels[resolve.LabelConfigHash] {
			t.Errorf("%s: config hash changed by sealing", c.Name)
		}
	}
	// And the hash is the one of the opened (plaintext) container.
	for _, c := range openedCopy(t, sealed, k).Containers {
		want := c
		want.Labels = maps0(c.Labels)
		if err := resolve.SetConfigHash(&want); err != nil {
			t.Fatal(err)
		}
		if keyedOf(t, f.st, want.ConfigHash) != c.ConfigHash {
			t.Errorf("%s: hash of the opened container differs", c.Name)
		}
	}
}

func maps0(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestKeyedNodeWithoutSealCapabilityIsRefused(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	f.keyNode(t)
	_, g := f.storedBody(t)
	for _, p := range []string{
		"/v1/nodes/" + f.nodeID + "/assignment?after=0",
		"/v1/nodes/" + f.nodeID + "/runs",
		"/v1/nodes/" + f.nodeID + "/registry-login?image=ghcr.io/example/x:1",
	} {
		code, body := f.nodeCall(t, http.MethodGet, p, false)
		if code != http.StatusConflict || !strings.Contains(body, "agent too old to open sealed secrets") {
			t.Errorf("GET %s without seal=1: %d %s", p, code, body)
		}
		noneIn(t, p, body, secretValues(t, f))
	}
	// Refused before the store is touched: the run is still queued, unclaimed.
	row, err := allApps(f.st, org).Run(ctx, info.ID)
	if err != nil || !row.FetchedAt.IsZero() || row.PendingEnv == nil {
		t.Errorf("run touched by a refused fetch: %+v %v", row, err)
	}
	if _, g2 := f.storedBody(t); g2 != g {
		t.Errorf("generation %d -> %d", g, g2)
	}
	// With the capability the same calls answer.
	if code, _ := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/runs", true); code != http.StatusOK {
		t.Errorf("runs with seal=1: %d", code)
	}
}

func TestRunDeliverySealsVaultAndPendingEnv(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	k := f.keyNode(t)
	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/runs", true)
	if code != http.StatusOK {
		t.Fatalf("runs: %d %s", code, body)
	}
	noneIn(t, "runs response", body, secretValues(t, f))
	var nr NodeRuns
	if err := json.Unmarshal([]byte(body), &nr); err != nil || len(nr.Runs) != 1 {
		t.Fatalf("runs %s %v", body, err)
	}
	c := nr.Runs[0].Container
	if c.Name != names.Run(prefixOf(t, f.st, org), "galerie", info.ID) {
		t.Fatalf("run container %q", c.Name)
	}
	for _, n := range []string{"EXTRA", "SESSION_SECRET", "FOO"} {
		if !slices.Contains(c.Sealed, n) {
			t.Errorf("%s not sealed (sealed: %v)", n, c.Sealed)
		}
	}
	ring := &seal.KeyRing{Current: k}
	for n, want := range map[string]string{"EXTRA": runExtraSecret, "SESSION_SECRET": sessionSecret, "FOO": runEnvValue} {
		if v, err := ring.Open(c.Name, n, c.Env[n]); err != nil || v != want {
			t.Errorf("opening %s: %v", n, err)
		}
	}
	if c.Env["STORAGE_ROOT"] != "/data" {
		t.Errorf("a plain value was changed: %q", c.Env["STORAGE_ROOT"])
	}
	// The queued row holds nothing readable after delivery.
	row, _ := allApps(f.st, org).Run(ctx, info.ID)
	if row.PendingEnv != nil {
		t.Errorf("pending env kept: %v", row.PendingEnv)
	}
}

func TestRegistryLoginSealedForKeyedNode(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	const img = "ghcr.io/example/galerie-api@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	deployImage(t, f.owner, "api", img)
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"registry.pull_token": registryPullToken}), false); err != nil {
		t.Fatal(err)
	}
	// Unkeyed: plaintext, as before.
	l, err := loginFor(ctx, f.node, f.nodeID, img, org)
	if err != nil || l == nil || l.Password != registryPullToken || l.Sealed {
		t.Fatalf("unkeyed login %+v %v", l, err)
	}
	k := f.keyNode(t)
	code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/registry-login?image="+img, true)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	noneIn(t, "registry login", body, []string{registryPullToken})
	var got model.RegistryAuth
	json.Unmarshal([]byte(body), &got)
	if !got.Sealed || got.Host != "ghcr.io" {
		t.Errorf("login %+v", got)
	}
	v, err := (&seal.KeyRing{Current: k}).Open(seal.RegistryContainer, seal.RegistryPasswordName, got.Password)
	if err != nil || v != registryPullToken {
		t.Errorf("open: %v", err)
	}
	// No login for another registry: still 204, keyed or not.
	if code, _ := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/registry-login?image=docker.io/library/x:1", true); code != http.StatusNoContent {
		t.Errorf("other registry: %d", code)
	}
}

func TestNoSilentDowngrade(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	secretsList := secretValues(t, f)
	f.keyNode(t)
	if _, err := f.owner.StartRun(ctx, "galerie", migrateReq()); err != nil {
		t.Fatal(err)
	}
	// The key row changes underneath a stored assignment (no reseal ran).
	k2, _ := seal.GenerateKey()
	if _, _, err := f.st.SetNodeKey(ctx, f.nodeID, seal.EncodePublic(k2.Public), k2.KeyID(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/assignment?after=0", "/runs", "/registry-login?image=ghcr.io/example/x:1"} {
		code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+p, true)
		noneIn(t, p, body, secretsList)
		if p == "/assignment?after=0" {
			var a model.Assignment
			json.Unmarshal([]byte(body), &a)
			if code != http.StatusOK || a.SealedTo != k2.KeyID() {
				t.Errorf("assignment after a key change: %d, sealed to %q, want %q", code, a.SealedTo, k2.KeyID())
			}
		}
	}
	// A key that cannot be sealed to is never answered with plaintext.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE nodes SET public_key=? WHERE id=?`,
		seal.EncodePublic(seal.PublicKey{1}), f.nodeID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/assignment?after=0", "/runs", "/registry-login?image=ghcr.io/example/x:1"} {
		code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+p, true)
		noneIn(t, p, body, secretsList)
		if code == http.StatusOK && p != "/runs" {
			t.Errorf("%s answered %d with a key that cannot be sealed to", p, code)
		}
	}
}

// A node that had a key never re-registers with none: it would be sent its
// secrets in the clear. The refusal leaves the token unused and the key as it
// was.
func TestReplaceNeverClearsAKey(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	f.keyNode(t)
	_, before, err := f.st.NodeKey(ctx, f.nodeID)
	if err != nil || before == "" {
		t.Fatalf("key before: %q %v", before, err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	if _, after, _ := f.st.NodeKey(ctx, f.nodeID); after != before {
		t.Errorf("key after a refused registration = %q, want %q", after, before)
	}
	pub, _ := newKey(t)
	if _, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, pub); err != nil {
		t.Errorf("the token was spent by the refusal: %v", err)
	}
}

func TestSealContainerEnv(t *testing.T) {
	k, _ := seal.GenerateKey()
	c := model.Container{Name: "sg-x", Env: map[string]string{
		"A": "plain", "B": "b-value", "C": seal.Prefix + "0123456789abcdef.forged", "Z": "z",
	}, SecretEnv: []string{"C", "B", "MISSING"}}
	if err := sealContainerEnv(k.Public, &c); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Sealed, []string{"B", "C"}) {
		t.Fatalf("Sealed = %v", c.Sealed)
	}
	if c.Env["A"] != "plain" || c.Env["Z"] != "z" {
		t.Errorf("plain values changed: %v", c.Env)
	}
	ring := &seal.KeyRing{Current: k}
	// A value that already looks sealed is sealed again: the prefix is a hint.
	if v, err := ring.Open("sg-x", "C", c.Env["C"]); err != nil || !strings.HasPrefix(v, seal.Prefix) {
		t.Errorf("forged-prefix value: %q %v", v, err)
	}
	// Sealing twice is refused (the first seal is not wrapped again).
	if err := sealContainerEnv(k.Public, &c); err == nil {
		t.Error("a sealed container was sealed again")
	}
}

func TestSealErrorsNeverContainSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	weak := seal.PublicKey{1}
	c := model.Container{Name: "sg-x", Env: map[string]string{"DB_PASSWORD": "p4ss-sentinel"}, SecretEnv: []string{"DB_PASSWORD"}}
	err := sealContainerEnv(weak, &c)
	if err == nil {
		t.Fatal("sealed to a weak key")
	}
	if strings.Contains(err.Error(), "p4ss-sentinel") || !strings.Contains(err.Error(), "DB_PASSWORD") {
		t.Errorf("error %q: must name the env name and never its value", err)
	}
	if strings.Contains(buf.String(), "p4ss-sentinel") {
		t.Error("log holds a secret value")
	}
}

// Sealing through the server logs and audits no value, also when it fails.
func TestSealingNeverLogsOrAuditsSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := sealedGalerie(t)
	ctx := context.Background()
	f.keyNode(t)
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE nodes SET public_key=? WHERE id=?`,
		seal.EncodePublic(seal.PublicKey{1}), f.nodeID); err != nil {
		t.Fatal(err)
	}
	f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment?after=0", true)
	f.srv.service.ResealAll(ctx)
	noneIn(t, "log output", buf.String(), secretValues(t, f))
	noSecretsIn(t, f)
}

func TestResealAllSealsKeyedNodesAtStart(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	k, _ := seal.GenerateKey()
	// A key row written without a reseal (a crash between the two).
	if _, _, err := f.st.SetNodeKey(ctx, f.nodeID, seal.EncodePublic(k.Public), k.KeyID(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if body, _ := f.storedBody(t); !strings.Contains(body, sessionSecret) {
		t.Fatal("fixture: expected plaintext before ResealAll")
	}
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	body, g := f.storedBody(t)
	noneIn(t, "stored assignment", body, secretValues(t, f))
	if err := f.srv.service.ResealAll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, g2 := f.storedBody(t); g2 != g {
		t.Errorf("a second ResealAll raised the generation %d -> %d", g, g2)
	}
}

// A changed secret value on a keyed node is a changed assignment: the sealed
// values differ in nonce only, so the generation must rise because the
// container's config hash (of plaintext) moved, not because of the nonce.
func TestChangedSealedEnvValueRaisesGenerationOnAKeyedNode(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	k := f.keyNode(t)
	_, g1 := f.storedBody(t)
	const rotated = "session-secret-rotated-value"
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "SESSION_SECRET", rotated, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	body, g2 := f.storedBody(t)
	if g2 <= g1 {
		t.Fatalf("generation %d -> %d after a secret changed, want a raise", g1, g2)
	}
	noneIn(t, "stored assignment", body, append(secretValues(t, f), rotated))
	a, _ := f.servedAssignment(t)
	if c, _ := container(openedCopy(t, a, k), objName(t, f.st, org, "galerie", "api")); c.Env["SESSION_SECRET"] != rotated {
		t.Error("the node would not be sent the new secret value")
	}
}
