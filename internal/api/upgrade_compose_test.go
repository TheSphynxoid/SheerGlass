package api

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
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
	st, srv, vault := openV0153With(t, nil)
	return st, srv.Service(), vault
}

// openV0153With is openV0153 with the server's options changed by opt
// (nil: none), returning the server.
func openV0153With(t *testing.T, opt func(*Options)) (*store.Store, *Server, *secrets.Vault) {
	t.Helper()
	return openRelease(t, "v0_15_3", opt)
}

// openRelease is openV0153With for the fixture of another release.
func openRelease(t *testing.T, version string, opt func(*Options)) (*store.Store, *Server, *secrets.Vault) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", version, "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path, store.Options{Master: fixtureMaster()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log)
	ss := settings.NewStore(vault, log)
	holder := settings.NewHolder(org, settingsLoad(ss, st))
	opts := Options{Store: st, Audit: log, Vault: vault, Data: fakeDriver{}, PollTimeout: time.Second,
		Settings: holder, SettingsStore: ss, Cloudflare: newFakeCloudflare()}
	if opt != nil {
		opt(&opts)
	}
	return st, New(opts), vault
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
// otelMoved checks that sg-otel of a, if any, joins the networks it joined in
// before and receives OTLP on each of its app networks, then copies a's
// config file and hashes onto before's sg-otel, so that what else of it
// moved still shows when the two are compared.
func otelMoved(t *testing.T, what string, before, a *model.Assignment) {
	t.Helper()
	i := slices.IndexFunc(before.Containers, func(c model.Container) bool { return c.Name == telemetry.OtelName })
	n, ok := container(a, telemetry.OtelName)
	if i < 0 || !ok {
		return
	}
	o := &before.Containers[i]
	if !slices.Equal(o.Networks, n.Networks) {
		t.Errorf("%s: sg-otel joins %v, joined %v", what, n.Networks, o.Networks)
	}
	var conf string
	for _, f := range n.Files {
		conf += string(f.Content)
	}
	for _, nw := range n.Networks {
		if nw != telemetry.Network && !strings.Contains(conf, "sg-otel."+nw+":4318") {
			t.Errorf("%s: sg-otel receives no OTLP on %s:\n%s", what, nw, conf)
		}
	}
	o.Files = slices.Clone(n.Files)
	o.ConfigHash, o.PriorHash = n.ConfigHash, n.PriorHash
	o.Labels = maps.Clone(o.Labels)
	o.Labels[resolve.LabelConfigHash] = n.Labels[resolve.LabelConfigHash]
}

// caddyFixed takes back, in a's sg-caddy, what v0.20.2 and v0.20.3 added to
// caddy.json: its quiet logs delete the Location header, a request from a
// peer other than cloudflared loses Cloudflare's headers (Cf-*, v0.20.2 by
// name and v0.20.3 by the pattern), and every request the names written
// with _ (v0.20.3). caddy.json is a Reload file: Caddy reloads it, and
// nothing is recreated. Without those, a's must be before's; it is then
// given before's bytes, so that the rest of a compares as stored.
func caddyFixed(t *testing.T, what string, before, a *model.Assignment) {
	t.Helper()
	o, ok := container(before, ingress.CaddyName)
	i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == ingress.CaddyName })
	if !ok || i < 0 || len(o.Files) != len(a.Containers[i].Files) {
		return
	}
	n := &a.Containers[i]
	n.Files = slices.Clone(n.Files)
	for k := range n.Files {
		if n.Files[k].Path != ingress.CaddyConfigPath || bytes.Equal(n.Files[k].Content, o.Files[k].Content) {
			continue
		}
		var was, now any
		if json.Unmarshal(o.Files[k].Content, &was) != nil || json.Unmarshal(n.Files[k].Content, &now) != nil {
			t.Errorf("%s: sg-caddy's caddy.json does not decode", what)
			return
		}
		withoutV0202(now)
		withoutV0203(now)
		wb, _ := json.Marshal(was)
		nb, _ := json.Marshal(now)
		if !bytes.Equal(wb, nb) {
			t.Errorf("%s: sg-caddy's caddy.json changed beyond v0.20.2's and v0.20.3's log and header fixes:\n%s\nwas\n%s", what, nb, wb)
			return
		}
		n.Files[k].Content = o.Files[k].Content
	}
}

// withoutV0203 takes v0.20.3's changes out of a decoded caddy.json (after
// withoutV0202, which takes its Cf-* out of the first route): the names
// written with _ that every proxy route deletes, the logs' deleting every
// request header (where the quiet ones deleted Referer, and the paths log
// was plain JSON), and the route that logs the User-Agent.
func withoutV0203(conf any) {
	m, _ := conf.(map[string]any)
	logging, _ := m["logging"].(map[string]any)
	logs, _ := logging["logs"].(map[string]any)
	for _, l := range logs {
		l, _ := l.(map[string]any)
		enc, _ := l["encoder"].(map[string]any)
		fields, ok := enc["fields"].(map[string]any)
		if !ok {
			continue
		}
		if _, ok := fields["request>headers"]; !ok {
			continue
		}
		delete(fields, "request>headers")
		if len(fields) == 0 { // the paths log
			l["encoder"] = map[string]any{"format": "json"}
		} else {
			fields["request>headers>Referer"] = map[string]any{"filter": "delete"}
		}
	}
	apps, _ := m["apps"].(map[string]any)
	http, _ := apps["http"].(map[string]any)
	servers, _ := http["servers"].(map[string]any)
	for _, srv := range servers {
		srv, _ := srv.(map[string]any)
		routes, _ := srv["routes"].([]any)
		routes = slices.DeleteFunc(slices.Clone(routes), func(r any) bool {
			hs, _ := r.(map[string]any)["handle"].([]any)
			if len(hs) != 1 || r.(map[string]any)["match"] != nil {
				return false
			}
			h, _ := hs[0].(map[string]any)
			return h["handler"] == "log_append" && h["key"] == "user_agent"
		})
		srv["routes"] = routes
		for _, r := range routes {
			hs, _ := r.(map[string]any)["handle"].([]any)
			for _, h := range hs {
				headers, _ := h.(map[string]any)["headers"].(map[string]any)
				req, _ := headers["request"].(map[string]any)
				del, ok := req["delete"].([]any)
				if !ok {
					continue
				}
				req["delete"] = slices.DeleteFunc(slices.Clone(del), func(x any) bool {
					s, _ := x.(string)
					return strings.Contains(s, "_")
				})
			}
		}
	}
}

// withoutV0202 takes v0.20.2's additions out of a decoded caddy.json.
func withoutV0202(conf any) {
	m, _ := conf.(map[string]any)
	logging, _ := m["logging"].(map[string]any)
	logs, _ := logging["logs"].(map[string]any)
	for _, l := range logs {
		enc, _ := l.(map[string]any)["encoder"].(map[string]any)
		if fields, ok := enc["fields"].(map[string]any); ok {
			delete(fields, "resp_headers>Location")
		}
	}
	apps, _ := m["apps"].(map[string]any)
	http, _ := apps["http"].(map[string]any)
	servers, _ := http["servers"].(map[string]any)
	for _, srv := range servers {
		routes, _ := srv.(map[string]any)["routes"].([]any)
		for _, r := range routes {
			hs, _ := r.(map[string]any)["handle"].([]any)
			for _, h := range hs {
				req, _ := h.(map[string]any)["request"].(map[string]any)
				del, ok := req["delete"].([]any)
				if !ok {
					continue
				}
				req["delete"] = slices.DeleteFunc(slices.Clone(del), func(x any) bool {
					s, _ := x.(string)
					return strings.HasPrefix(s, "Cf-")
				})
			}
		}
	}
}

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

// The upgrade to A2b touches nothing running but sg-otel: migration 0021
// over a v0.15.3 database, then the first composition of every node, gives
// every node the assignment it had (the same containers, hashes, networks,
// volumes and Caddy config) but sg-otel's config file and hashes (it now
// receives each app network's OTLP on that network), and raises no
// generation but the telemetry node's, once; and a deploy of an unchanged
// app afterwards recreates and renames nothing.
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
			a, kept, err := svc.compose(ctx, tx, id, in)
			if err != nil {
				return err
			}
			// As recompose stores it: sealed for the node's key, each
			// container's deployment label kept (a compose is no deployment).
			if _, err := sealAssignment(ctx, tx, tx.ForNode(id), a, kept); err != nil {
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
		// sg-otel is the exception: since v0.16.1 its config receives
		// each app network's OTLP on that network and stamps it with the
		// network's app, so its config file (and with it its hash) moves
		// once. Only those may move; the rest of it is checked as stored.
		otelMoved(t, what, &old, &a)
		caddyFixed(t, what, &old, &a)
		sameContainers(t, what, &old, &a, map[string]bool{telemetry.OtelName: true})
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
	freshBox := plainView(fresh[box])
	caddyFixed(t, "sg-caddy", before[box], &freshBox)
	oc, _ := container(before[box], ingress.CaddyName)
	nc, ok := container(&freshBox, ingress.CaddyName)
	if !ok || len(nc.Files) != len(oc.Files) {
		t.Fatalf("sg-caddy's files: %d, were %d", len(nc.Files), len(oc.Files))
	}
	for i := range oc.Files {
		if !bytes.Equal(nc.Files[i].Content, oc.Files[i].Content) {
			t.Errorf("sg-caddy's %s changed:\n%s\nwas\n%s", oc.Files[i].Path, nc.Files[i].Content, oc.Files[i].Content)
		}
	}

	// What sheerglassd runs at start raises no generation but the box's
	// (the telemetry node), whose sg-otel it recreates for its new config;
	// nothing else.
	es, err := svc.RecomposeStale(ctx, org)
	if err != nil || len(es) != 1 || es[0].Node != "box" || !slices.Equal(es[0].Recreated, []string{telemetry.OtelName}) ||
		len(es[0].Started)+len(es[0].Removed)+len(es[0].Updated) != 0 {
		t.Errorf("RecomposeStale after the upgrade: %+v, %v; want sg-otel recreated on box and nothing else", es, err)
	}
	if err := svc.ResealAll(ctx); err != nil {
		t.Errorf("ResealAll after the upgrade: %v", err)
	}
	after, gensAfter := storedNodes(t, st)
	for id, g := range gens {
		want := g
		if id == box {
			want++
		}
		if gensAfter[id] != want {
			t.Errorf("generations %v -> %v at the first start; want only box's raised, once", gens, gensAfter)
		}
	}
	for _, id := range ids {
		o, a := plainView(before[id]), plainView(after[id])
		otelMoved(t, "first start of "+id, &o, &a)
		caddyFixed(t, "first start of "+id, &o, &a)
		if same, err := sameAssignment(&o, &a); err != nil || !same {
			t.Errorf("stored assignment of %s changed at the first start", id)
		}
	}

	// A deploy of each app, unchanged (Redeploy: the latest spec and
	// images), one at a time, keeps every container of every app: none
	// recreated, none renamed. The one exception is galerie's api at
	// galerie's own deploy: its DATABASE_URL now names the postgres
	// resource by its alias (db), as every app's does from its next deploy
	// on (Global constraint: a service is reached by its alias), and
	// nothing else of it changes.
	const api = "sg-galerie-api"
	fragBefore := fragmentContainer(t, st, "galerie", box, api)
	owner := OwnerActor(org, SourceCLI)
	for _, app := range []string{"blog", "shop", "galerie"} {
		if _, err := svc.Redeploy(ctx, owner, app, RedeployRequest{}); err != nil {
			t.Fatalf("redeploy %s: %v", app, err)
		}
		except := map[string]bool{}
		if app == "galerie" {
			except[api] = true
		}
		redeployed, _ := storedNodes(t, st)
		for _, id := range ids {
			o, a := plainView(before[id]), plainView(redeployed[id])
			what := "redeploy of " + app + " on " + id
			// sg-otel as the first start left it: a redeploy moves it no
			// further.
			started := plainView(after[id])
			otelMoved(t, what, &o, &started)
			sameContainers(t, what, &o, &a, except)
			for _, p := range []struct {
				part     string
				old, new any
			}{{"networks", o.Networks, a.Networks}, {"volumes", o.Volumes, a.Volumes}} {
				if same, err := sameJSON(stripDeployment(p.old), stripDeployment(p.new)); err != nil || !same {
					t.Errorf("%s: %s differ: %v", what, p.part, err)
				}
			}
		}
		if app != "galerie" {
			if got := fragmentContainer(t, st, "galerie", box, api); !maps.Equal(got.Env, fragBefore.Env) {
				t.Errorf("redeploy of %s changed galerie's api env", app)
			}
			continue
		}
		// galerie's api: replaced in place, its env's DATABASE_URL alone
		// changed, to name the alias db.
		o, _ := container(before[box], api)
		n, ok := container(redeployed[box], api)
		if !ok || n.Name != api || n.PriorName != "" {
			t.Fatalf("galerie's api renamed or gone: %q (prior %q)", n.Name, n.PriorName)
		}
		if n.ConfigHash == o.ConfigHash {
			t.Error("galerie's api kept its hash: its DATABASE_URL did not change")
		}
		if n.AppID == "" {
			t.Error("galerie's api was sent without its app's id")
		}
		if b, a := withoutEnvAndHashes(o), withoutEnvAndHashes(n); b != a {
			t.Errorf("galerie's api changed beyond its env:\nwas %s\nnow %s", b, a)
		}
		fragAfter := fragmentContainer(t, st, "galerie", box, api)
		if !slices.Equal(slices.Sorted(maps.Keys(fragAfter.Env)), slices.Sorted(maps.Keys(fragBefore.Env))) {
			t.Errorf("galerie's api env keys %v, were %v", slices.Sorted(maps.Keys(fragAfter.Env)), slices.Sorted(maps.Keys(fragBefore.Env)))
		}
		for k, v := range fragBefore.Env {
			got := fragAfter.Env[k]
			if k == "DATABASE_URL" {
				if !strings.Contains(v, "@sg-galerie-db:5432/") || got != strings.Replace(v, "@sg-galerie-db:5432/", "@db:5432/", 1) {
					t.Errorf("galerie's api DATABASE_URL does not move from the container name to the alias db")
				}
				continue
			}
			if got != v {
				t.Errorf("galerie's api env %s changed", k)
			}
		}
	}
	if v, err := vault.Resolve(ctx, allApps(st, org), "galerie", "SESSION_SECRET"); err != nil || v != sessionSecret {
		t.Errorf("the fixture's vault does not open with fixtureMaster: %v", err)
	}
}

// fragmentContainer is container name of app's stored fragment on nodeID
// (fragments are stored in the clear).
func fragmentContainer(t *testing.T, st *store.Store, app, nodeID, name string) model.Container {
	t.Helper()
	fs, err := appFragments(context.Background(), allApps(st, org), app)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.node != nodeID {
			continue
		}
		var a model.Assignment
		if err := json.Unmarshal([]byte(f.fragment), &a); err != nil {
			t.Fatal(err)
		}
		if c, ok := container(&a, name); ok {
			return c
		}
	}
	t.Fatalf("no %s in %s's fragment on %s", name, app, nodeID)
	return model.Container{}
}

// withoutEnvAndHashes is c as JSON with what an env change moves taken
// out: env values (sealed in a stored assignment; its keys stay), sealed
// names, the config hash and its label, the prior hash and the deployment
// label. Everything else (name, image, mounts, networks, aliases, health,
// other labels) is left.
func withoutEnvAndHashes(c model.Container) string {
	env := map[string]string{}
	for k := range c.Env {
		env[k] = ""
	}
	c.Env = env
	// The app's id: sent from v0.20.0 on, part of no hash.
	c.Sealed, c.ConfigHash, c.PriorHash, c.AppID = nil, "", "", ""
	c.Labels = maps.Clone(c.Labels)
	delete(c.Labels, resolve.LabelConfigHash)
	delete(c.Labels, resolve.LabelDeployment)
	b, _ := json.Marshal(c)
	return string(b)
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

// TestUpgradeOverviewShowsTheSameContainers: on the v0.15.3 fixture, after
// the upgrade, the default organisation's owner reads every container its
// nodes report, the box's platform containers included, as v0.15.3 showed
// an owner (every container of the organisation's online nodes' reports).
// The report is the stored one where the fixture has it, plus every
// container of the node's stored assignment running. The fixture holds a
// report for box alone (far never reported), so for far the assignment
// stands in for what its agent would report: v0.15.3 showed an owner
// every container a report named, and the agent runs exactly the
// assignment's. The check is against dropping containers the default
// organisation saw (its legacy apps' and the box's platform's).
func TestUpgradeOverviewShowsTheSameContainers(t *testing.T) {
	st, svc, _ := openV0153(t)
	ctx := context.Background()
	as, gs := storedNodes(t, st)
	stored := map[string]Report{}
	reps, err := st.NodeReports(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reps {
		var rep Report
		if err := json.Unmarshal([]byte(r.Body), &rep); err != nil {
			t.Fatal(err)
		}
		stored[r.NodeID] = rep
	}
	var before []string
	for id, a := range as {
		rep := stored[id]
		rep.Generation, rep.ContainersUnknown = gs[id], false
		for _, c := range a.Containers {
			if !slices.ContainsFunc(rep.Containers, func(s ContainerState) bool { return s.Name == c.Name }) {
				rep.Containers = append(rep.Containers, ContainerState{Name: c.Name, State: StateRunning})
			}
		}
		for _, c := range rep.Containers {
			before = append(before, id+" "+c.Name)
		}
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutNodeReport(ctx, id, string(b), time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := st.TouchNode(ctx, id, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	cs, err := svc.ReportedContainers(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	var after []string
	for _, c := range cs {
		after = append(after, c.NodeID+" "+c.Name)
	}
	slices.Sort(before)
	slices.Sort(after)
	if !slices.Equal(after, before) {
		t.Errorf("the owner's containers after the upgrade %v, want every one shown before %v", after, before)
	}
	for _, n := range []string{ingress.CaddyName, ingress.CloudflaredName, telemetry.OtelName} {
		if !slices.ContainsFunc(after, func(s string) bool { return strings.HasSuffix(s, " "+n) }) {
			t.Errorf("the owner's containers %v lack the platform's %s", after, n)
		}
	}
}
