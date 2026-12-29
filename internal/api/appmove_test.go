package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// MoveApp (Task 10): the move of the default organisation's galerie into
// acme as perline, in one transaction, every container kept as it runs.

// moveSteps are the steps of a move's transaction, as MoveFault names
// them.
var moveSteps = []string{"grant", "drops", "rows", "secrets", "readers", "hosts", "boundaries", "spec", "fragments", "state", "audit"}

// move is olga's move of galerie into acme as name, on the digest of the
// plan made just before.
func (r *moveRig) move(t *testing.T, name string) MoveResult {
	t.Helper()
	p := r.plan(t, name)
	res, err := r.svc.MoveApp(context.Background(), r.op, "galerie", MoveRequest{To: "acme", Name: name, Plan: p.Digest})
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	return res
}

// moveErr is the refusal of olga's move of galerie into acme as perline on
// digest.
func (r *moveRig) moveErr(t *testing.T, digest string) *ServiceError {
	t.Helper()
	res, err := r.svc.MoveApp(context.Background(), r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: digest})
	var se *ServiceError
	if !errors.As(err, &se) {
		t.Fatalf("move = %+v, %v; want refused", res, err)
	}
	return se
}

// galerieSecretIn reports whether app of orgID resolves SESSION_SECRET to
// galerie's value.
func galerieSecretIn(t *testing.T, r *moveRig, orgID, app string) bool {
	t.Helper()
	v, err := r.vault.Resolve(context.Background(), allApps(r.st, orgID), app, "SESSION_SECRET")
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		t.Fatalf("resolve %s/%s: %v", orgID, app, err)
	}
	return v == sessionSecret
}

// orgAppNames is the names of orgID's apps.
func orgAppNames(t *testing.T, st *store.Store, orgID string) []string {
	t.Helper()
	as, err := allApps(st, orgID).Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return out
}

// TestMoveNeverInNeitherOrBoth: a move that fails after any step of its
// transaction leaves every row of the database as it was (both
// organisations' rows, their secrets, the host assignments, the node
// grants, both audit chains and the platform log), galerie's secret
// resolvable in the default organisation alone, and galerie listed there
// alone.
func TestMoveNeverInNeitherOrBoth(t *testing.T) {
	for _, step := range moveSteps {
		t.Run(step, func(t *testing.T) {
			r := newMoveRig(t, nil)
			r.moveAccess(t)
			// The password of its database's read-only role goes with it too.
			data, _ := allApps(r.st, org).AppData(context.Background(), "galerie")
			if _, err := r.svc.readerPassword(context.Background(), org, data, "db"); err != nil {
				t.Fatal(err)
			}
			p := r.plan(t, "perline")
			before := dumpDB(t, r.st)
			reached := 0
			r.svc.moveFault = func(s string) error {
				if s == step {
					reached++
					return errors.New("fault at " + s)
				}
				return nil
			}
			_, err := r.svc.MoveApp(context.Background(), r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: p.Digest})
			if err == nil || !strings.Contains(err.Error(), "fault at "+step) {
				t.Fatalf("move with a fault at %s: %v", step, err)
			}
			if reached != 1 {
				t.Fatalf("the fault at %s was reached %d times", step, reached)
			}
			sameDB(t, "after a fault at "+step, before, dumpDB(t, r.st))
			if !galerieSecretIn(t, r, org, "galerie") || galerieSecretIn(t, r, r.acme.ID, "perline") {
				t.Error("galerie's secret is not in the default organisation alone")
			}
			if d, a := orgAppNames(t, r.st, org), orgAppNames(t, r.st, r.acme.ID); !slices.Contains(d, "galerie") || len(a) != 0 {
				t.Errorf("apps: default %v, acme %v", d, a)
			}
			for _, c := range []struct{ orgID, what string }{{org, "default"}, {r.acme.ID, "acme"}, {platformOrg, "platform"}} {
				if _, err := r.log.Verify(context.Background(), allApps(r.st, c.orgID)); err != nil {
					t.Errorf("%s's chain: %v", c.what, err)
				}
			}
			// Nothing was left half done: the same plan moves it now.
			r.svc.moveFault = nil
			if _, err := r.svc.MoveApp(context.Background(), r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: p.Digest}); err != nil {
				t.Errorf("the move after the failed one: %v", err)
			}
		})
	}
}

// TestMoveStopsNoContainer: on a node that rolls and on one that does not,
// the move composes the node once, and every container of galerie is kept
// as it runs: the same name, config hash, prior hash and build version, no
// prior name, the same env, mounts and networks; only its org and app
// labels say acme and perline. No volume or network changes but by its
// labels. Nothing is left moving.
func TestMoveStopsNoContainer(t *testing.T) {
	for _, rolling := range []bool{true, false} {
		name := "a node that does not roll"
		if rolling {
			name = "a node that rolls"
		}
		t.Run(name, func(t *testing.T) {
			r := newMoveRig(t, func(c *moveRigConf) { c.rolling = rolling })
			ctx := context.Background()
			before, g := storedAssignment(t, r.fixture)
			fragsBefore := rawFragments(t, r.fixture, "galerie")
			res := r.move(t, "perline")
			if res.App != "galerie" || res.To != "acme" || res.Name != "perline" || res.Secrets != len(res.Plan.Secrets) || res.Secrets == 0 ||
				res.State != "" || res.Plan.Digest == "" {
				t.Errorf("result %+v", res)
			}
			after, g2 := storedAssignment(t, r.fixture)
			if g2 != g+1 {
				t.Errorf("generation %d -> %d, want raised once", g, g2)
			}
			sameContainers(t, "moved", before, after, nil)
			galerie := 0
			for _, old := range before.Containers {
				c, _ := container(after, old.Name)
				if c.PriorName != "" {
					t.Errorf("%s carries the prior name %q: it would be renamed", c.Name, c.PriorName)
				}
				if same, err := sameJSON([]any{old.Env, old.Mounts, old.Networks, old.Image}, []any{c.Env, c.Mounts, c.Networks, c.Image}); err != nil || !same {
					t.Errorf("%s: env, mounts, networks or image changed", c.Name) // not printed: the env holds secrets
				}
				if old.Labels[resolve.LabelApp] != "galerie" {
					continue
				}
				galerie++
				if c.Labels[resolve.LabelOrg] != r.acme.ID || c.Labels[resolve.LabelApp] != "perline" {
					t.Errorf("%s labelled org %q app %q, want acme's id and perline", c.Name, c.Labels[resolve.LabelOrg], c.Labels[resolve.LabelApp])
				}
				for k, v := range old.Labels {
					if k != resolve.LabelOrg && k != resolve.LabelApp && c.Labels[k] != v {
						t.Errorf("%s: label %s %q, was %q", c.Name, k, c.Labels[k], v)
					}
				}
			}
			if galerie != 4 {
				t.Errorf("%d containers of galerie, want 4", galerie)
			}
			if same, err := sameJSON(before.Volumes, after.Volumes); err != nil || !same {
				t.Errorf("volumes %v, were %v", volumeNames(after), volumeNames(before))
			}
			if same, err := sameJSON(networksWithoutLabels(before), networksWithoutLabels(after)); err != nil || !same {
				t.Errorf("networks changed: %+v, were %+v", after.Networks, before.Networks)
			}
			// The fragments differ only in the org and app labels.
			if len(rawFragments(t, r.fixture, "galerie")) != 0 {
				t.Error("fragments left under galerie in the default organisation")
			}
			fragsAfter := movedFragments(t, r, "perline")
			for node, raw := range fragsBefore {
				if want, got := relabelledJSON(t, raw, r.acme.ID, "perline"), asJSON(t, fragsAfter[node]); got != want {
					t.Errorf("node %s: the fragment changed beyond its org and app labels", node) // not printed: it holds the env
				}
			}
			all := allApps(r.st, r.acme.ID)
			if st, since, err := all.AppState(ctx, "perline"); err != nil || st != store.AppStateNone || !since.IsZero() {
				t.Errorf("state %q since %v, %v; want settled", st, since, err)
			}
			if m, err := all.AppNames(ctx, "perline"); err != nil || m != store.NamesFinal {
				t.Errorf("perline's names %q, %v; want final", m, err)
			}
			if err := r.svc.SettleApps(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, g3 := storedAssignment(t, r.fixture); g3 != g2 {
				t.Errorf("a settling pass raised the generation %d -> %d", g2, g3)
			}
		})
	}
}

// movedFragments is app's stored fragments in acme, by node.
func movedFragments(t *testing.T, r *moveRig, app string) map[string]string {
	t.Helper()
	rows, err := storetest.Read(t, r.st).QueryContext(context.Background(),
		`SELECT node_id, fragment FROM app_fragments WHERE org_id=? AND app=?`, r.acme.ID, app)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, fr string
		if err := rows.Scan(&n, &fr); err != nil {
			t.Fatal(err)
		}
		out[n] = fr
	}
	return out
}

// TestMoveThenDeployKeepsData (Review Focus 1, ruling R-2): galerie (the
// real postgres driver) moved into acme as perline on a node that rolls,
// then its spec deployed there under the name perline. Every container is
// kept as it runs; the database stays at <default id>/galerie/db-pgdata
// with the role and database galerie, api's DATABASE_URL is unchanged; the
// backup jobs name the app galerie (user, database, tags), and only their
// organisation is acme, whose local repository holds them.
func TestMoveThenDeployKeepsData(t *testing.T) {
	r := newMoveRig(t, func(c *moveRigConf) {
		c.rolling = true
		c.fixture = func(o *fixtureConf) { o.Options.Data = postgres.New(fixedPassword{}, postgres.Options{}) }
	})
	ctx := context.Background()
	before, _ := storedAssignment(t, r.fixture)
	jobsBefore := jobsOf(before, org)
	r.move(t, "perline")
	deployAs(t, r.fixture, r.acme.ID, "perline", strings.Replace(galerieOffboxSpec(t), "name: galerie", "name: perline", 1), moveImages)
	markDoneIn(t, r.fixture, r.acme.ID, "perline")
	after, _ := storedAssignment(t, r.fixture)
	sameContainers(t, "deployed after the move", before, after, nil)

	byLabel := func(a *model.Assignment, key, value string) model.Container {
		t.Helper()
		i := labelled(a, key, value)
		if i < 0 {
			t.Fatalf("no container labelled %s=%s", key, value)
		}
		return a.Containers[i]
	}
	wasDB, db := byLabel(before, resolve.LabelResource, "db"), byLabel(after, resolve.LabelResource, "db")
	if db.Env["POSTGRES_USER"] != "galerie" || db.Env["POSTGRES_DB"] != "galerie" {
		t.Errorf("db's POSTGRES_USER %q POSTGRES_DB %q, want galerie", db.Env["POSTGRES_USER"], db.Env["POSTGRES_DB"])
	}
	if same, err := sameJSON([]any{wasDB.Env, wasDB.Mounts, wasDB.Health, wasDB.Name}, []any{db.Env, db.Mounts, db.Health, db.Name}); err != nil || !same {
		t.Error("db's env, mounts, health check or name changed") // not printed: the env holds its password
	}
	paths := map[string]string{}
	for _, v := range after.Volumes {
		paths[v.Name] = v.Path
	}
	if dbVol := db.Mounts[0].Volume; paths[dbVol] != org+"/galerie/db-pgdata" {
		t.Errorf("db's volume %s at %q, want %s/galerie/db-pgdata", dbVol, paths[dbVol], org)
	}
	for _, v := range before.Volumes {
		if paths[v.Name] != v.Path {
			t.Errorf("volume %s at %q, was %q", v.Name, paths[v.Name], v.Path)
		}
	}
	wasAPI, api := byLabel(before, resolve.LabelService, "api"), byLabel(after, resolve.LabelService, "api")
	if api.Env["DATABASE_URL"] != wasAPI.Env["DATABASE_URL"] {
		t.Error("api's DATABASE_URL changed") // not printed: it holds the password
	}

	if left := jobsOf(after, org); len(left) != 0 {
		t.Errorf("the default organisation still holds galerie's backup jobs for %d resources", len(left))
	}
	jobs := jobsOf(after, r.acme.ID)
	if len(jobs) != len(jobsBefore) || len(jobs) == 0 {
		t.Fatalf("acme's backup jobs for %d resources, galerie had %d", len(jobs), len(jobsBefore))
	}
	for res, was := range jobsBefore {
		j := jobs[res]
		if j.App != "galerie" || j.User != was.User || j.Database != was.Database || j.Path != was.Path || j.Kind != was.Kind ||
			j.Container != was.Container || j.Schedule != was.Schedule ||
			backup.Tags(j.Org, j.App, j.Resource) != "org="+r.acme.ID+",app=galerie,resource="+res {
			t.Errorf("%s's backup job: app %q user %q database %q path %q, was app %q user %q database %q path %q",
				res, j.App, j.User, j.Database, j.Path, was.App, was.User, was.Database, was.Path)
		}
		var repos []string
		for _, tg := range j.Targets {
			repos = append(repos, tg.Name+"="+tg.Repo)
		}
		if !slices.Contains(repos, backup.LocalTarget+"=backups/restic-orgs/"+r.acme.ID) {
			t.Errorf("%s's backup targets %v, want acme's local repository", res, repos)
		}
	}
	if db := jobs["db"]; db.User != "galerie" || db.Database != "galerie" {
		t.Errorf("db's backup job: user %q database %q, want galerie", db.User, db.Database)
	}
	if d, err := allApps(r.st, r.acme.ID).AppData(ctx, "perline"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie"}) {
		t.Errorf("perline's data identity %+v, %v", d, err)
	}
}

// TestMoveKeepsServing: the move changes nothing the box serves. sg-caddy's
// config is byte for byte what it was, no DNS record is written or
// deleted, the box tunnel's routes are the same; galerie.example.net is
// assigned to acme, and the default organisation's DNS view shows its
// record as assigned.
func TestMoveKeepsServing(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	const host = "galerie.example.net"
	r.cf.mu.Lock()
	r.cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "rec-galerie", ZoneID: zoneIDGalerie, Name: host, Type: "CNAME", Content: tunnelCNAME, Managed: true, Comment: ingress.ManagedComment}}}
	r.cf.mu.Unlock()
	before, _ := storedAssignment(t, r.fixture)
	_, confBefore := caddyJSON(t, before)
	if !strings.Contains(confBefore, host) {
		t.Fatalf("fixture: sg-caddy does not route %s", host)
	}
	ensured, routes, cnames, deleted, _ := cfState(r.cf)
	tunnelBefore, err := r.svc.tunnelHosts(ctx, r.nodeID, "")
	if err != nil {
		t.Fatal(err)
	}

	r.move(t, "perline")

	after, _ := storedAssignment(t, r.fixture)
	if _, conf := caddyJSON(t, after); conf != confBefore {
		t.Errorf("sg-caddy's config changed:\n%s\nwas\n%s", conf, confBefore)
	}
	ensured2, routes2, cnames2, deleted2, _ := cfState(r.cf)
	if !slices.Equal(ensured, ensured2) || !slices.Equal(deleted, deleted2) {
		t.Errorf("DNS written: ensured %v -> %v, deleted %v -> %v", ensured, ensured2, deleted, deleted2)
	}
	if len(cnames) != len(cnames2) || cnames2[host] != cnames[host] {
		t.Errorf("records %v, were %v", cnames2, cnames)
	}
	if !slices.Equal(routes, routes2) {
		t.Errorf("the tunnel's routes %v, were %v", routes2, routes)
	}
	tunnelAfter, err := r.svc.tunnelHosts(ctx, r.nodeID, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tunnelBefore, tunnelAfter) || !slices.Contains(tunnelAfter, host) {
		t.Errorf("tunnel hosts %v, were %v", tunnelAfter, tunnelBefore)
	}
	held, ok, err := r.st.HostHolder(ctx, host)
	if err != nil || !ok || held.Org != r.acme.ID || held.Subtree {
		t.Errorf("%s held by %+v (%v, %v), want acme exactly", host, held, ok, err)
	}
	v, err := r.svc.DNS(ctx, operatorOf(org))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(v.Records, func(row DNSRow) bool { return row.Host == host })
	if i < 0 || !v.Records[i].Assigned {
		t.Errorf("the default organisation's DNS rows %+v: want %s assigned", v.Records, host)
	}
}

// TestMoveRecordsFollow: perline's deployments, runs, imports, job states,
// overrides, specs, objects and backup runs are acme's; the default
// organisation has no galerie, and keeps none of its rows. The backup runs
// from before the move are listed in acme as taken before it (ruling
// T4-1), and the default organisation's backup list holds no galerie.
func TestMoveRecordsFollow(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	owner := OwnerActor(org, SourceCLI)
	if _, err := r.svc.StartRun(ctx, owner, "galerie", RunRequest{Service: "api", Command: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	db := store.Unscoped(r.st, "test: galerie's finished work")
	now := time.Now().UnixNano()
	for _, q := range []string{
		`UPDATE runs SET state='done' WHERE org_id='` + org + `' AND app='galerie'`,
		`INSERT INTO imports (org_id, id, node_id, app, resource, spec, actor, created_at, done_at, ok) VALUES ('` + org + `', 'im-1', 'n', 'galerie', 'db', '{}', 'owner', 1, 2, 1)`,
		`INSERT INTO job_state (org_id, app, job, last_fire) VALUES ('` + org + `', 'galerie', 'nightly', 1)`,
	} {
		if err := storetest.Exec(ctx, r.st, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.svc.SetEnv(ctx, owner, "galerie", "web.GREETING", "hello"); err != nil {
		t.Fatal(err)
	}
	if err := r.st.ForNode(r.nodeID).PutBackupRun(ctx, org, store.BackupRun{App: "galerie", Resource: "db", Target: backup.LocalTarget,
		Kind: backup.KindBackup, OK: true, At: time.Unix(0, now)}); err != nil {
		t.Fatal(err)
	}
	tables := []string{"specs", "deployments", "runs", "imports", "overrides", "job_state", "app_fragments", "backup_runs", "secrets", "objects"}
	id := appIDOf(t, r.st, org, "galerie")
	count := func(orgID, app string) map[string]int {
		out := map[string]int{}
		for _, table := range tables {
			q, arg := `SELECT COUNT(*) FROM `+table+` WHERE org_id=? AND app=?`, app
			if table == "objects" {
				// Its rows name the app by id.
				q, arg = `SELECT COUNT(*) FROM objects WHERE org_id=? AND app_id=?`, id
			}
			var n int
			if err := db.QueryRowContext(ctx, q, orgID, arg).Scan(&n); err != nil {
				t.Fatalf("%s: %v", table, err)
			}
			out[table] = n
		}
		return out
	}
	was := count(org, "galerie")
	for _, table := range tables {
		if was[table] == 0 {
			t.Fatalf("fixture: galerie has no row in %s", table)
		}
	}

	r.move(t, "perline")

	if got := count(r.acme.ID, "perline"); !maps.Equal(got, was) {
		t.Errorf("acme's rows of perline %v, galerie had %v", got, was)
	}
	for table, n := range count(org, "galerie") {
		if n != 0 {
			t.Errorf("the default organisation keeps %d rows of galerie in %s", n, table)
		}
	}
	if _, err := r.svc.App(ctx, owner, "galerie"); err == nil {
		t.Error("galerie is still an app of the default organisation")
	} else if se := (*ServiceError)(nil); !errors.As(err, &se) || se.Kind != KindNotFound {
		t.Errorf("galerie in the default organisation: %v, want not found", err)
	}
	acme := OwnerActor(r.acme.ID, SourceCLI)
	if rs, err := r.svc.Runs(ctx, acme, "perline", ""); err != nil || len(rs) != 1 {
		t.Errorf("perline's runs %d, %v; want galerie's one", len(rs), err)
	}
	if deps, err := allApps(r.st, r.acme.ID).Deployments(ctx, "perline"); err != nil || len(deps) == 0 {
		t.Errorf("perline's deployments %d, %v", len(deps), err)
	}
	bs, err := r.svc.Backups(ctx, acme)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(bs, func(b BackupStatus) bool { return b.Resource == "perline/db" })
	if i < 0 || bs[i].PreMoveSnapshots != 1 {
		t.Errorf("acme's backup list %+v: want perline/db with its run from before the move", bs)
	}
	ds, err := r.svc.Backups(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(ds, func(b BackupStatus) bool { return strings.HasPrefix(b.Resource, "galerie/") }) {
		t.Errorf("the default organisation's backup list %+v holds galerie", ds)
	}
}

// TestMoveDropsKnownCommands: a command olga ran in galerie lets her agent
// run it again there without a hold; after the move, the same command in
// perline is held again: the source's history never decides a hold in the
// target, and acme keeps no known command of perline. (A rename keeps
// them: TestRehomeRenameInPlace.)
func TestMoveDropsKnownCommands(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	req := RunRequest{Service: "api", Command: []string{"rake", "db:migrate"}}
	if err := allApps(r.st, org).RecordCommand(ctx, r.olga.ID, "galerie", reqKey(req)); err != nil {
		t.Fatal(err)
	}
	agent := func(orgID string) Actor {
		a := r.actor(t, orgID, r.olga.ID, "olga", false)
		a.Source, a.GrantID, a.ClientID, a.ClientName = "oauth", "g1", "c1", "Claude Code"
		return a
	}
	run := func(orgID, app string) Risk {
		return assess(t, r.fixture, agent(orgID), "StartRun", held(t, "POST", "POST /v1/apps/{app}/runs", map[string]string{"app": app}, nil, req))
	}
	if rk := run(org, "galerie"); rk.Risky {
		t.Fatalf("fixture: olga's known command in galerie is held (%s)", rk.Summary)
	}

	r.move(t, "perline")

	if rk := run(r.acme.ID, "perline"); !rk.Risky {
		t.Errorf("olga's command known in the source is not held in the target after the move (%s)", rk.Summary)
	}
	if ok, err := allApps(r.st, r.acme.ID).KnownCommand(ctx, r.olga.ID, "perline", reqKey(req)); err != nil || ok {
		t.Errorf("acme knows olga's command in perline: %v, %v", ok, err)
	}
	var left int
	if err := store.Unscoped(r.st, "test: known commands left in the source").QueryRowContext(ctx,
		`SELECT COUNT(*) FROM approved_commands WHERE org_id=? AND app='galerie'`, org).Scan(&left); err != nil || left != 0 {
		t.Errorf("the default organisation keeps %d known commands of galerie (%v)", left, err)
	}
}

// TestMoveNeverLogsSecrets: no secret value (galerie's, its database's),
// ciphertext, password (both organisations' b2, acme's new local one),
// pull token or tunnel token reaches the answers of a move (refused, then
// done, over HTTP), its plan, the log or any audit entry of the default
// organisation, acme or the platform.
func TestMoveNeverLogsSecrets(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	r := newMoveRig(t, nil)
	ctx := context.Background()
	ciphers := storedCiphertexts(t, r.st)
	var opened []string
	rows, err := storetest.Read(t, r.st).QueryContext(ctx, `SELECT ciphertext FROM secrets WHERE org_id=? AND app='galerie'`, org)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var c []byte
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		opened = append(opened, string(c))
	}
	rows.Close()
	if len(opened) == 0 {
		t.Fatal("fixture: galerie has no secret")
	}
	c := testClient(t, r.http.URL, putToken(t, r.st, org, r.olga.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{}))
	p, err := c.PlanMove(ctx, "galerie", "acme", "perline")
	if err != nil {
		t.Fatal(err)
	}
	var answers []string
	for _, digest := range []string{"", "sha256:stale", p.Digest} {
		code, _, body := r.call(t, c.Token, http.MethodPost, "/v1/apps/galerie/move", `{"to":"acme","name":"perline","plan":"`+digest+`"}`, nil)
		answers = append(answers, body)
		if digest == p.Digest && code != http.StatusOK {
			t.Fatalf("move = %d %s", code, body)
		} else if digest != p.Digest && code == http.StatusOK {
			t.Fatalf("move on %q = %d", digest, code)
		}
	}
	localPW, err := r.vault.Resolve(ctx, allApps(r.st, r.acme.ID), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil {
		t.Fatalf("acme's local backup password after the move: %v", err)
	}
	canaries := append([]string{sessionSecret, dbPassword, b2Password, acmeB2Password, dPullToken, acmePullToken, tunnelToken, localPW}, opened...)
	canaries = append(append(canaries, ciphers...), storedCiphertexts(t, r.st)...)
	texts := map[string]string{
		"the answers":                          strings.Join(answers, "\n"),
		"the plan":                             toJSON(t, p),
		"the log":                              buf.String(),
		"the default organisation's audit log": toJSON(t, logOf(t, r.fixture, org)),
		"acme's audit log":                     toJSON(t, logOf(t, r.fixture, r.acme.ID)),
		"the platform log":                     toJSON(t, r.platformActions(t)),
	}
	for what, text := range texts {
		for _, s := range canaries {
			if strings.Contains(text, s) {
				t.Errorf("%s carry a secret, a password, a token or a ciphertext", what)
			}
		}
	}
}

// storedCiphertexts is every encrypted value in the vault as it is stored
// now, in each form a message could carry it: raw, hex, base64, %v and %q
// (that one in JSON too). A move or
// a rename encrypts an app's values again, so ask before and after.
func storedCiphertexts(t *testing.T, st *store.Store) []string {
	t.Helper()
	rows, err := store.Unscoped(st, "look for ciphertexts in output").QueryContext(context.Background(), `SELECT value_enc FROM secrets`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		quoted := strings.Trim(fmt.Sprintf("%q", b), `"`)
		out = append(out, strings.Trim(fmt.Sprintf("%v", b), "[]"), quoted, strings.Trim(toJSON(t, quoted), `"`), string(b), hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)),
			base64.RawStdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("fixture: the vault is empty")
	}
	return out
}

// TestMoveRefusesChangedPlan: a move whose plan changed since it was made
// (a binding on galerie added: one more line of access dropped), or that
// carries no plan, is refused, with nothing changed.
func TestMoveRefusesChangedPlan(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	p := r.plan(t, "perline")
	dee := putMember(t, r.st, org, "dee", RoleViewer, false)
	if err := allApps(r.st, org).SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp,
		ScopeID: appIDOf(t, r.st, org, "galerie")}}); err != nil {
		t.Fatal(err)
	}
	before := dumpDB(t, r.st)
	if se := r.moveErr(t, p.Digest); se.Kind != KindConflict || se.Message != movePlanChanged || se.Code != CodePlanChanged {
		t.Errorf("a changed plan: %v (%v)", se, se.Kind)
	}
	if se := r.moveErr(t, ""); se.Kind != KindInvalid || se.Message != moveNeedsPlan {
		t.Errorf("no plan: %v (%v)", se, se.Kind)
	}
	sameDB(t, "after the refused moves", before, dumpDB(t, r.st))
	if again := r.plan(t, "perline"); again.Digest == p.Digest || !slices.Contains(again.Dropped, "dee: deployer on galerie") {
		t.Errorf("the plan after the binding: %+v", again)
	}
}

// TestMoveBack: perline, moved into acme, cannot be moved again in this
// release (ruling T1-1: an app moves at most once, so no organisation in
// the middle can take its backup tags), back into the default
// organisation included: the move is refused with nothing changed, and
// its data identity is the one it was made with.
func TestMoveBack(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	r.move(t, "perline")
	inAcme := r.actor(t, r.acme.ID, r.olga.ID, "olga", true)
	before := dumpDB(t, r.st)
	for _, a := range []Actor{inAcme} {
		_, err := r.svc.PlanMove(ctx, a, "perline", MoveRequest{To: r.slugOfOrg(t, org), Name: "galerie"})
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindConflict ||
			se.Message != `app "perline" was moved into this organisation already; an app moves at most once in this release` {
			t.Errorf("the move back: %v", err)
		}
		if _, err := r.svc.MoveApp(ctx, a, "perline", MoveRequest{To: r.slugOfOrg(t, org), Name: "galerie", Plan: "sha256:x"}); !errors.As(err, &se) || se.Kind != KindConflict {
			t.Errorf("the move back, confirmed: %v", err)
		}
	}
	sameDB(t, "after the refused move back", before, dumpDB(t, r.st))
	if d, err := allApps(r.st, r.acme.ID).AppData(ctx, "perline"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie"}) {
		t.Errorf("perline's data identity %+v, %v", d, err)
	}
}

// TestMoveAudited: one app.move in the default organisation (no app id:
// galerie is no longer its; where it went, as what, the access dropped,
// the warnings), one in acme (perline's id; where it came from), one in
// the platform log (the id and both organisations); the node grant and the
// host assignment the move made carry move: true. Every chain verifies.
func TestMoveAudited(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	r.moveAccess(t)
	id := appIDOf(t, r.st, org, "galerie")
	d := r.slugOfOrg(t, org)
	res := r.move(t, "perline")
	one := func(orgID, what string) audit.Entry {
		t.Helper()
		es := auditEntries(t, r.fixture, orgID, appMoveAction)
		if len(es) != 1 {
			t.Fatalf("%d app.move entries in %s", len(es), what)
		}
		return es[0]
	}
	src := one(org, "the default organisation")
	if src.AppID != "" || src.Target != "galerie" || src.Data["to"] != "acme" || src.Data["name"] != "perline" ||
		!slices.Equal(anyStrings(src.Data["dropped"]), res.Plan.Dropped) || !slices.Equal(anyStrings(src.Data["warnings"]), res.Plan.Warnings) {
		t.Errorf("the default organisation's entry %+v", src)
	}
	dst := one(r.acme.ID, "acme")
	if dst.AppID != id || dst.Target != "perline" || dst.Data["from"] != d || dst.Data["from_name"] != "galerie" ||
		!slices.Equal(anyStrings(dst.Data["warnings"]), res.Plan.Warnings) || dst.Data["dropped"] != nil {
		t.Errorf("acme's entry %+v", dst)
	}
	var plat []audit.Entry
	for _, e := range r.platformActions(t) {
		if e.Action == appMoveAction {
			plat = append(plat, e)
		}
	}
	if len(plat) != 1 || plat[0].Data["app_id"] != id || plat[0].Data["from"] != d || plat[0].Data["to"] != "acme" {
		t.Errorf("the platform's entries %+v", plat)
	}
	for _, c := range []struct {
		orgID, action, what string
	}{{r.acme.ID, "node.grant", "acme"}, {platformOrg, "node.grant", "the platform"}, {r.acme.ID, "host.assign", "acme"}, {platformOrg, "host.assign", "the platform"}} {
		es := auditEntries(t, r.fixture, c.orgID, c.action)
		if len(es) != 1 || es[0].Data["move"] != true {
			t.Errorf("%s's %s entries %+v, want one with move: true", c.what, c.action, es)
		}
	}
	if es, err := r.log.List(ctx, allApps(r.st, r.acme.ID), audit.Filter{AppID: id}); err != nil ||
		!slices.ContainsFunc(es, func(e audit.Entry) bool { return e.Action == appMoveAction }) {
		t.Errorf("perline's history by id holds no app.move: %v", err)
	}
	for _, o := range []string{org, r.acme.ID, platformOrg} {
		if _, err := r.log.Verify(ctx, allApps(r.st, o)); err != nil {
			t.Errorf("the chain of %s: %v", o, err)
		}
	}
}

// TestMoveMovesUncheckedInMemory: galerie, kept in memory as a fragment the
// sealing backfill could not check (deployed again since, so the move goes
// ahead), is perline's in acme after the move: its containers stay sealed
// and the default organisation keeps no trace of it, so a new galerie
// there inherits nothing.
func TestMoveMovesUncheckedInMemory(t *testing.T) {
	r := newMoveRig(t, nil)
	r.svc.unchecked.add(org, r.nodeID, "galerie")
	r.move(t, "perline")
	if got := r.svc.unchecked.apps(org, ""); len(got) != 0 {
		t.Errorf("unchecked in the default organisation after the move: %v", got)
	}
	if got := r.svc.unchecked.apps(r.acme.ID, r.nodeID); !slices.Equal(got, []string{"perline"}) {
		t.Errorf("unchecked in acme after the move: %v, want perline", got)
	}
}

// TestMoveSettleOutlivesTheRequest: the settle after the commit does not
// end with the caller's context (a client gone): the move settles.
func TestMoveSettleOutlivesTheRequest(t *testing.T) {
	r := newMoveRig(t, nil)
	p := r.plan(t, "perline")
	ctx, cancel := context.WithCancel(context.Background())
	r.svc.moveFault = func(step string) error {
		if step == "settle" {
			cancel()
		}
		return nil
	}
	res, err := r.svc.MoveApp(ctx, r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: p.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != "" {
		t.Errorf("state %q after the client went: the settle ended with its context", res.State)
	}
}

// From a web session, a move needs the proof of its person (needProof): the
// app's secrets go with it into the other organisation, whose members then
// read them. Its plan does not; a token is never asked.
func TestMoveFromAWebSessionNeedsTheProof(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	now := r.svc.now()
	for _, s := range []struct {
		hash   string
		proved bool
	}{{"lapsed", false}, {"proved", true}} {
		if err := r.st.PutSession(ctx, org, r.olga.ID, s.hash, now, now.Add(-time.Hour), now.Add(-time.Hour), s.proved); err != nil {
			t.Fatal(err)
		}
	}
	ui := r.op
	ui.Source, ui.SessionHash = SourceUI, "lapsed"
	p, err := r.svc.PlanMove(ctx, ui, "galerie", MoveRequest{To: "acme"})
	if err != nil {
		t.Fatalf("a plan from a lapsed session: %v", err)
	}
	if _, err := r.svc.MoveApp(ctx, ui, "galerie", MoveRequest{To: "acme", Plan: p.Digest}); !errors.Is(err, ErrProofNeeded) {
		t.Fatalf("a move from a lapsed session = %v, want the proof asked for", err)
	}
	if !galerieSecretIn(t, r, org, "galerie") {
		t.Fatal("the refused move moved the app")
	}
	ui.SessionHash = "proved"
	if _, err := r.svc.MoveApp(ctx, ui, "galerie", MoveRequest{To: "acme", Plan: p.Digest}); err != nil {
		t.Fatalf("a move from a proved session: %v", err)
	}
}
