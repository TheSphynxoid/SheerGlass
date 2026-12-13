package api

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// testdata/v0_15_3/sheerglass.db is a v0.15.3 database (main 4dda9f3),
// made once by a throwaway test of that release's code, never edited. In
// the default organisation, with ingress (a test Cloudflare's tunnel),
// telemetry and an off-box backup target that is backup.offbox_default:
//   - box, keyed and rolling: galerie (web exposed on galerie.example.net,
//     postgres db, volume media, a pinned network) deployed before the node
//     rolled, so its containers and the platform's were built before U1
//     (their prior hashes are the legacy ones), then shop deployed after;
//   - far, unkeyed, whose agent never rolled: blog, stored with
//     BuildVersion 0.
//
// Its vault's master key is fixtureMaster.

// fixtureMaster is the v0_15_3 fixture's vault master key: bytes 1 to 32.
func fixtureMaster() []byte {
	b := make([]byte, secrets.KeySize)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

// openV0153 opens a copy of the v0.15.3 fixture (store.Open runs every
// migration since, 0021 included) and a service over it, with the test
// Cloudflare.
func openV0153(t *testing.T) (*store.Store, *Service, *secrets.Vault) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "v0_15_3", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log, fixtureMaster())
	ss := settings.NewStore(vault, log)
	holder := settings.NewHolder(org, settingsLoad(ss, st))
	srv := New(Options{Store: st, Audit: log, Vault: vault, Data: fakeDriver{}, PollTimeout: time.Second,
		Settings: holder, SettingsStore: ss, Cloudflare: newFakeCloudflare()})
	return st, srv.Service(), vault
}

// storedNodes is every node's stored assignment, by node id, with its
// generation.
func storedNodes(t *testing.T, st *store.Store) (map[string]*model.Assignment, map[string]int64) {
	t.Helper()
	ctx := context.Background()
	nodes, err := st.AllNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	as, gs := map[string]*model.Assignment{}, map[string]int64{}
	for _, n := range nodes {
		b, g, err := st.Assignment(ctx, n.ID)
		if err != nil {
			t.Fatalf("assignment of %s: %v", n.Name, err)
		}
		var a model.Assignment
		if err := json.Unmarshal(b, &a); err != nil {
			t.Fatal(err)
		}
		as[n.ID], gs[n.ID] = &a, g
	}
	return as, gs
}

// runningHash is the config-hash label the container old describes runs
// with: a container kept across U1's stamping runs with its legacy hash,
// its prior hash; any other with its config hash.
func runningHash(old model.Container) string {
	if old.PriorHash != "" {
		return old.PriorHash
	}
	return old.ConfigHash
}

// kept reports whether the agent keeps the running container old describes
// when it is sent c: same name, and c's config hash, or for a container
// built before U1 its prior hash, is the one it runs with (the driver's
// hashMatches), with no newer build asked of it.
func kept(old, c model.Container) bool {
	run := runningHash(old)
	if c.Name != old.Name || c.PriorName != "" {
		return false
	}
	if c.BuildVersion > max(old.BuildVersion, 1) {
		return false
	}
	return c.ConfigHash == run || (old.PriorHash != "" && c.PriorHash == run)
}

// sameContainers fails unless a holds before's containers, by name in any
// order, each kept as it runs (kept), with the same config-hash label,
// prior hash and build version; except is a set of names allowed to
// change their config.
func sameContainers(t *testing.T, what string, before, a *model.Assignment, except map[string]bool) {
	t.Helper()
	bn, an := containerNames(before), containerNames(a)
	slices.Sort(bn)
	slices.Sort(an)
	if !slices.Equal(bn, an) {
		t.Errorf("%s: containers %v, were %v", what, an, bn)
	}
	for _, old := range before.Containers {
		c, ok := container(a, old.Name)
		if !ok || except[old.Name] {
			continue
		}
		if !kept(old, c) {
			t.Errorf("%s: %s would be recreated or renamed: name %q prior name %q hash %q prior %q build %d, was hash %q prior %q build %d",
				what, old.Name, c.Name, c.PriorName, c.ConfigHash, c.PriorHash, c.BuildVersion, old.ConfigHash, old.PriorHash, old.BuildVersion)
		}
		if c.ConfigHash != old.ConfigHash || c.Labels[resolve.LabelConfigHash] != old.Labels[resolve.LabelConfigHash] ||
			c.PriorHash != old.PriorHash || c.BuildVersion != old.BuildVersion {
			t.Errorf("%s: %s's hashes moved: hash %q label %q prior %q build %d, were %q %q %q %d", what, old.Name,
				c.ConfigHash, c.Labels[resolve.LabelConfigHash], c.PriorHash, c.BuildVersion,
				old.ConfigHash, old.Labels[resolve.LabelConfigHash], old.PriorHash, old.BuildVersion)
		}
	}
}

// The upgrade to A2b touches nothing running: migration 0021 over a
// v0.15.3 database, then the first composition of every node, gives every
// node the assignment it had (the same containers, hashes, networks,
// volumes and Caddy config) and raises no generation; and a deploy of an
// unchanged app afterwards recreates and renames nothing.
func TestUpgradeRecreatesNothing(t *testing.T) {
	st, svc, vault := openV0153(t)
	ctx := context.Background()
	before, gens := storedNodes(t, st)
	nodes, err := st.AllNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	var ids []string
	for _, n := range nodes {
		byName[n.Name] = n.ID
		ids = append(ids, n.ID)
	}
	box, far := byName["box"], byName["far"]
	if box == "" || far == "" || len(nodes) != 2 {
		t.Fatalf("fixture nodes %v", byName)
	}
	// The fixture is what it says: a pre-U1 container on each node.
	if c, ok := container(before[box], "sg-galerie-api"); !ok || c.PriorHash == "" || c.BuildVersion != 1 {
		t.Fatalf("box's galerie api %+v: want one built before U1, stamped", c)
	}
	if c, ok := container(before[far], "sg-blog-site"); !ok || c.BuildVersion != 0 {
		t.Fatalf("far's blog %+v: want build version 0", c)
	}
	if _, ok := container(before[box], "sg-galerie-db"); !ok {
		t.Fatal("no galerie postgres on box")
	}
	if gs, err := st.NodeGrants(ctx, box); err != nil || !slices.Equal(gs, []string{org}) {
		t.Fatalf("box's grants after 0021: %v, %v", gs, err)
	}

	// A fresh compose of each node (which writes nothing) is what is
	// stored.
	in, err := svc.nodeInputs(ctx, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := in.orgs[org].targets[defaultOffbox]; !ok {
		t.Error("the default organisation's inputs lack its default off-box target")
	}
	fresh := map[string]*model.Assignment{}
	if err := st.Tx(ctx, func(tx *store.Store) error {
		for _, id := range ids {
			a, err := svc.compose(ctx, tx, id, in)
			if err != nil {
				return err
			}
			// As recompose stores it: sealed for the node's key, each
			// container's deployment label kept (a compose is no deployment).
			if _, err := sealAssignment(ctx, tx.ForNode(id), a); err != nil {
				return err
			}
			keepDeployments(before[id], a)
			fresh[id] = a
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		what := "compose of " + id
		old, a := plainView(before[id]), plainView(fresh[id])
		sameContainers(t, what, &old, &a, nil)
		for _, p := range []struct {
			part     string
			old, new any
		}{{"networks", old.Networks, a.Networks}, {"volumes", old.Volumes, a.Volumes}, {"backup jobs", old.Backups, a.Backups}} {
			if same, err := sameJSON(p.old, p.new); err != nil || !same {
				t.Errorf("%s: %s differ: %v", what, p.part, err)
			}
		}
		if same, err := sameAssignment(&old, &a); err != nil || !same {
			ob, _ := json.Marshal(old)
			nb, _ := json.Marshal(a)
			t.Errorf("%s: not the stored assignment (%v):\nstored %s\nfresh  %s", what, err, ob, nb)
		}
	}
	oc, _ := container(before[box], ingress.CaddyName)
	nc, ok := container(fresh[box], ingress.CaddyName)
	if !ok || len(nc.Files) != len(oc.Files) {
		t.Fatalf("sg-caddy's files: %d, were %d", len(nc.Files), len(oc.Files))
	}
	for i := range oc.Files {
		if !bytes.Equal(nc.Files[i].Content, oc.Files[i].Content) {
			t.Errorf("sg-caddy's %s changed:\n%s\nwas\n%s", oc.Files[i].Path, nc.Files[i].Content, oc.Files[i].Content)
		}
	}

	// What sheerglassd runs at start raises no generation.
	es, err := svc.RecomposeStale(ctx, org)
	if err != nil || len(es) != 0 {
		t.Errorf("RecomposeStale after the upgrade: %+v, %v; want no change", es, err)
	}
	if err := svc.ResealAll(ctx); err != nil {
		t.Errorf("ResealAll after the upgrade: %v", err)
	}
	after, gensAfter := storedNodes(t, st)
	if !maps.Equal(gens, gensAfter) {
		t.Errorf("generations %v -> %v at the first start", gens, gensAfter)
	}
	for _, id := range ids {
		o, a := plainView(before[id]), plainView(after[id])
		if same, err := sameAssignment(&o, &a); err != nil || !same {
			t.Errorf("stored assignment of %s changed at the first start", id)
		}
	}

	// A deploy of each app, unchanged (Redeploy: the latest spec and
	// images), keeps every container: none recreated, none renamed. The one
	// exception is galerie's api, whose DATABASE_URL now names the postgres
	// resource by its alias (db), as every app's does from its next deploy
	// on (Global constraint: a service is reached by its alias).
	owner := OwnerActor(org, SourceCLI)
	for _, app := range []string{"blog", "shop", "galerie"} {
		if _, err := svc.Redeploy(ctx, owner, app, RedeployRequest{}); err != nil {
			t.Fatalf("redeploy %s: %v", app, err)
		}
	}
	redeployed, _ := storedNodes(t, st)
	for _, id := range ids {
		o, a := plainView(before[id]), plainView(redeployed[id])
		sameContainers(t, "redeploy on "+id, &o, &a, map[string]bool{"sg-galerie-api": true})
		for _, p := range []struct {
			part     string
			old, new any
		}{{"networks", o.Networks, a.Networks}, {"volumes", o.Volumes, a.Volumes}} {
			if same, err := sameJSON(stripDeployment(p.old), stripDeployment(p.new)); err != nil || !same {
				t.Errorf("redeploy on %s: %s differ: %v", id, p.part, err)
			}
		}
	}
	api, _ := container(redeployed[box], "sg-galerie-api")
	if api.Name != "sg-galerie-api" || api.PriorName != "" {
		t.Errorf("galerie's api renamed: %q (prior %q)", api.Name, api.PriorName)
	}
	if v, err := vault.Resolve(ctx, allApps(st, org), "galerie", "SESSION_SECRET"); err != nil || v != sessionSecret {
		t.Errorf("the fixture's vault does not open with fixtureMaster: %v", err)
	}
}

// stripDeployment is v (networks or volumes) as JSON with each one's
// deployment label taken out: a deploy labels the networks it makes with
// its deployment, which is no change to the network.
func stripDeployment(v any) any {
	b, _ := json.Marshal(v)
	var out []map[string]any
	if json.Unmarshal(b, &out) != nil {
		return v
	}
	for _, m := range out {
		if l, ok := m["labels"].(map[string]any); ok {
			delete(l, resolve.LabelDeployment)
		}
	}
	return out
}
