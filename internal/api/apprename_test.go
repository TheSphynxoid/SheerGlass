package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// A rename (RenameApp) changes records only: galerie, deployed on the
// fixture's node (web; api mounting the volume media; db, a postgres),
// becomes perline with every container kept as it runs, on a node that
// rolls and on one that does not.

// perlineGalerieSpec is galerie's spec under the name perline: what its
// owner deploys after renaming it.
func perlineGalerieSpec(t *testing.T) string {
	t.Helper()
	return strings.Replace(galerieSpec(t), "name: galerie", "name: perline", 1)
}

// galerieToRename is a fixture (opt changes it) whose node rolls or not,
// with galerie deployed and done on it.
func galerieToRename(t *testing.T, rolling bool, opt func(*fixtureConf)) *fixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, opt)
	ctx := context.Background()
	if rolling {
		if _, err := f.st.SetNodeRolling(ctx, f.nodeID, true); err != nil {
			t.Fatal(err)
		}
	}
	deployGalerie(t, f)
	return f
}

// deployGalerie deploys galerie on f's node, done.
func deployGalerie(t *testing.T, f *fixture) {
	t.Helper()
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
}

// rawFragments is app's stored fragments in the default organisation, by
// node.
func rawFragments(t *testing.T, f *fixture, app string) map[string]string {
	t.Helper()
	rows, err := storetest.Read(t, f.st).QueryContext(context.Background(),
		`SELECT node_id, fragment FROM app_fragments WHERE org_id=? AND app=?`, org, app)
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

// relabelledJSON is raw (a stored fragment) with the org and app label
// values of every labelled container and network set to orgID and name,
// as JSON: what a rename may change, and nothing else.
func relabelledJSON(t *testing.T, raw, orgID, name string) string {
	t.Helper()
	var a model.Assignment
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	set := func(l map[string]string) {
		if _, ok := l[resolve.LabelApp]; ok {
			l[resolve.LabelOrg], l[resolve.LabelApp] = orgID, name
		}
	}
	for i := range a.Containers {
		set(a.Containers[i].Labels)
	}
	for i := range a.Networks {
		set(a.Networks[i].Labels)
	}
	return toJSON(t, a)
}

// asJSON is raw (a stored fragment) as toJSON writes it.
func asJSON(t *testing.T, raw string) string {
	t.Helper()
	var a model.Assignment
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	return toJSON(t, a)
}

// networksWithoutLabels is a's networks, labels left out.
func networksWithoutLabels(a *model.Assignment) []model.NetworkSpec {
	out := slices.Clone(a.Networks)
	for i := range out {
		out[i].Labels = nil
	}
	return out
}

// TestAppRenameRecreatesNothing: galerie renamed to perline. Its stored
// fragments differ only in the org and app label values; its node is
// composed once more, keeping every container as it runs (same name,
// config hash, prior hash and build version, no PriorName), every volume
// and network; on a node that does not roll the config hash sent is the
// fragment's, byte for byte. Its names are final, its state is settled,
// its data keeps its identity, and a settling pass afterwards changes
// nothing.
func TestAppRenameRecreatesNothing(t *testing.T) {
	for _, rolling := range []bool{true, false} {
		name := "a node that does not roll"
		if rolling {
			name = "a node that rolls"
		}
		t.Run(name, func(t *testing.T) {
			f := galerieToRename(t, rolling, nil)
			ctx := context.Background()
			all := allApps(f.st, org)
			id := appIDOf(t, f.st, org, "galerie")
			fragsBefore := rawFragments(t, f, "galerie")
			before, g := storedAssignment(t, f)
			if len(fragsBefore) == 0 || len(before.Containers) == 0 {
				t.Fatal("fixture: galerie runs nothing")
			}

			res, err := f.owner.RenameApp(ctx, "galerie", "perline")
			if err != nil {
				t.Fatal(err)
			}
			if *res != (RenameResult{From: "galerie", To: "perline", Secrets: 1, Next: nextAfterRename("galerie", "perline")}) {
				t.Errorf("result %+v", *res)
			}

			if left := rawFragments(t, f, "galerie"); len(left) != 0 {
				t.Errorf("fragments left under galerie on %d nodes", len(left))
			}
			fragsAfter := rawFragments(t, f, "perline")
			if len(fragsAfter) != len(fragsBefore) {
				t.Fatalf("perline's fragments on %d nodes, galerie's were on %d", len(fragsAfter), len(fragsBefore))
			}
			for node, raw := range fragsBefore {
				if want, got := relabelledJSON(t, raw, org, "perline"), asJSON(t, fragsAfter[node]); got != want {
					// Not printed: a fragment holds the app's env.
					t.Errorf("node %s: the fragment changed beyond its org and app labels", node)
				}
			}

			after, g2 := storedAssignment(t, f)
			if g2 != g+1 {
				t.Errorf("generation %d -> %d, want raised once", g, g2)
			}
			sameContainers(t, "renamed", before, after, nil)
			if same, err := sameJSON(before.Volumes, after.Volumes); err != nil || !same {
				t.Errorf("volumes %v, were %v", volumeNames(after), volumeNames(before))
			}
			if same, err := sameJSON(networksWithoutLabels(before), networksWithoutLabels(after)); err != nil || !same {
				t.Errorf("networks changed: %+v, were %+v", after.Networks, before.Networks)
			}
			relabelled := 0
			for _, c := range after.Containers {
				switch c.Labels[resolve.LabelApp] {
				case "galerie":
					t.Errorf("%s still labelled galerie", c.Name)
				case "perline":
					relabelled++
					if c.Labels[resolve.LabelOrg] != org {
						t.Errorf("%s: org label %q", c.Name, c.Labels[resolve.LabelOrg])
					}
				}
			}
			if relabelled != 4 {
				t.Errorf("%d containers labelled perline, want galerie's 4", relabelled)
			}
			// The node knows the app by its id, the same before and after.
			for _, as := range []*model.Assignment{before, after} {
				for _, c := range as.Containers {
					if l := c.Labels[resolve.LabelApp]; (l == "galerie" || l == "perline") && c.AppID != id {
						t.Errorf("%s sent with app id %q, want %q", c.Name, c.AppID, id)
					}
				}
			}
			if !rolling {
				// The legacy hash covers the labels: the node is sent the
				// hash stored at the deploy, not one taken anew.
				for _, raw := range fragsBefore {
					var fr model.Assignment
					if err := json.Unmarshal([]byte(raw), &fr); err != nil {
						t.Fatal(err)
					}
					for _, c := range fr.Containers {
						if a, ok := container(after, c.Name); !ok || a.ConfigHash != keyedOf(t, f.st, c.ConfigHash) || a.BuildVersion != 0 || a.PriorHash != "" {
							t.Errorf("%s sent with hash %q build %d prior %q, the fragment's is %q", c.Name, a.ConfigHash, a.BuildVersion, a.PriorHash, c.ConfigHash)
						}
					}
				}
			}

			if m, err := all.AppNames(ctx, "perline"); err != nil || m != store.NamesFinal {
				t.Errorf("perline's names %q, %v; want final", m, err)
			}
			if st, since, err := all.AppState(ctx, "perline"); err != nil || st != store.AppStateNone || !since.IsZero() {
				t.Errorf("state %q since %v, %v; want settled", st, since, err)
			}
			if d, err := all.AppData(ctx, "perline"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie"}) {
				t.Errorf("perline's data identity %+v, %v; want galerie's", d, err)
			}
			if got := appIDOf(t, f.st, org, "perline"); got != id {
				t.Errorf("perline's id %s, galerie's was %s", got, id)
			}
			if _, err := all.AppIDByName(ctx, "galerie"); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("galerie after the rename: %v, want not found", err)
			}
			if err := f.srv.Service().SettleApps(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, g3 := storedAssignment(t, f); g3 != g2 {
				t.Errorf("a settling pass raised the generation %d -> %d", g2, g3)
			}
		})
	}
}

// TestRenameThenDeployKeepsData (Review Focus 1, ruling R-2): galerie
// (the real postgres driver) renamed to perline on a node that rolls,
// then its spec deployed under the name perline. Every container is kept
// as it runs; the database stays at <org>/galerie/db-pgdata with the role
// and database galerie (its env, its health check), api's DATABASE_URL is
// unchanged, and the backup jobs (app, user, database, tags) are
// galerie's as before, byte for byte.
func TestRenameThenDeployKeepsData(t *testing.T) {
	f := galerieToRename(t, true, func(c *fixtureConf) {
		c.Options.Data = postgres.New(fixedPassword{}, postgres.Options{})
	})
	ctx := context.Background()
	before, _ := storedAssignment(t, f)
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "perline", perlineGalerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "perline")
	after, _ := storedAssignment(t, f)
	sameContainers(t, "deployed after the rename", before, after, nil)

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
	if db.Health == nil || !slices.Equal(db.Health.Cmd, []string{"pg_isready", "-U", "galerie", "-d", "galerie"}) {
		t.Errorf("db's health check %+v", db.Health)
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
	if api.Env["DATABASE_URL"] != wasAPI.Env["DATABASE_URL"] || api.Env["POSTGRES_USER"] != "galerie" || api.Env["POSTGRES_DB"] != "galerie" {
		t.Error("api's database env changed") // not printed: the URL holds the password
	}
	if same, err := sameJSON(plainView(before).Backups, plainView(after).Backups); err != nil || !same {
		t.Errorf("backup jobs changed: %d were %d", len(after.Backups), len(before.Backups))
	}
	jobs := jobsOf(after, org)
	dbJob := jobs["db"]
	if dbJob.App != "galerie" || dbJob.User != "galerie" || dbJob.Database != "galerie" ||
		backup.Tags(dbJob.Org, dbJob.App, dbJob.Resource) != "org="+org+",app=galerie,resource=db" {
		t.Errorf("db's backup job: app %q user %q database %q", dbJob.App, dbJob.User, dbJob.Database)
	}
	if jobs["media"].App != "galerie" || jobs["media"].Path != org+"/galerie/media" {
		t.Errorf("media's backup job: app %q path %q", jobs["media"].App, jobs["media"].Path)
	}
}

// TestRenameRewritesSpecName: every stored version of the spec says the
// new name, keeps its number, and parses; none is left under the old
// name.
func TestRenameRewritesSpecName(t *testing.T) {
	f := galerieToRename(t, false, nil)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", "# the second version\n"+galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	all := allApps(f.st, org)
	for v := 1; v <= 2; v++ {
		raw, err := all.Spec(ctx, "perline", v)
		if err != nil {
			t.Fatalf("version %d: %v", v, err)
		}
		a, err := spec.Parse(raw)
		if err != nil || a.Name != "perline" {
			t.Errorf("version %d parses to %v, %v; want perline", v, a, err)
		}
		if v == 2 && !strings.HasPrefix(string(raw), "# the second version\n") {
			t.Errorf("version 2 lost its comment")
		}
		if _, err := all.Spec(ctx, "galerie", v); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("galerie's version %d after the rename: %v", v, err)
		}
	}
	if _, err := all.Spec(ctx, "perline", 3); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a third version: %v", err)
	}
}

// TestRenameKeepsAccess: a binding on the app, a token and an agent grant
// limited to it name the app by its id: after the rename each reaches
// perline, and galerie answers as an app that does not exist.
func TestRenameKeepsAccess(t *testing.T) {
	f := galerieToRename(t, false, nil)
	ctx := context.Background()
	all := allApps(f.st, org)
	id := appIDOf(t, f.st, org, "galerie")
	dee := putMember(t, f.st, org, "dee", RoleViewer, false)
	if err := all.SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: id}}); err != nil {
		t.Fatal(err)
	}
	deeTok := putToken(t, f.st, org, dee.ID, kindPersonal, "laptop", []string{"read", "deploy"}, time.Time{})
	ada := putMember(t, f.st, org, "ada", RoleAdmin, false)
	limited, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all.PutAPIToken(ctx, store.APIToken{Hash: hashToken(limited), OrgID: org, AccountID: ada.ID, Kind: kindPersonal,
		Name: "ci", Scopes: []string{"read", "deploy"}, Apps: []string{id}}); err != nil {
		t.Fatal(err)
	}
	agent := putAgent(t, f.st, org, ada.ID, []string{"read"}, time.Time{})
	for _, q := range []string{`UPDATE agent_grants SET apps=? WHERE id=?`, `UPDATE api_tokens SET apps=? WHERE grant_id=?`} {
		if _, err := store.Unscoped(f.st, "test: an agent limited to the app").ExecContext(ctx, q, `["`+id+`"]`, agent.GrantID); err != nil {
			t.Fatal(err)
		}
	}

	// Limited to the app, an admin's token does not rename it: a rename
	// needs app.manage at organisation scope.
	if code, _, body := f.call(t, limited, http.MethodPost, "/v1/apps/galerie/rename", `{"name":"perline"}`, nil); code != http.StatusForbidden {
		t.Errorf("a rename with a token limited to the app = %d %s, want 403", code, body)
	}
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	for who, tok := range map[string]string{"dee's binding on the app": deeTok, "ada's token limited to it": limited, "ada's agent limited to it": agent.Token} {
		if code, _, body := f.call(t, tok, http.MethodGet, "/v1/apps/perline", "", nil); code != http.StatusOK {
			t.Errorf("%s: GET perline = %d %s", who, code, body)
		}
		if code, _, body := f.call(t, tok, http.MethodGet, "/v1/apps/galerie", "", nil); code != http.StatusNotFound {
			t.Errorf("%s: GET galerie = %d %s, want 404", who, code, body)
		}
	}
}

// TestRenameExpiresHolds: an agent's pending hold and its approved one on
// galerie expire with the rename; the approved one's ticket is refused,
// whichever name the agent sends it to.
func TestRenameExpiresHolds(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	deployGalerie(t, h.fixture)
	pending := h.hold(t)
	approved := h.hold(t)
	h.approve(t, approved)
	if _, err := h.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{pending, approved} {
		if got, err := h.st.Hold(ctx, id); err != nil || got.State != "expired" {
			t.Errorf("hold %s: %q, %v; want expired", id, got.State, err)
		}
	}
	for _, path := range []string{revealPath, strings.Replace(revealPath, "galerie", "perline", 1)} {
		code, _, body := h.call(t, h.agent.Token, http.MethodPost, path, "", map[string]string{"Approval": approved})
		if code == http.StatusOK || strings.Contains(body, sessionSecret) {
			t.Errorf("the ticket on %s after the rename = %d %s", path, code, body)
		}
	}
	if got, _ := h.st.Hold(ctx, approved); got.State != "expired" {
		t.Errorf("the approved hold %q after its ticket was tried, want expired", got.State)
	}
}

// renameErr is the *Error of renaming galerie to name, through the API.
func renameErr(t *testing.T, f *fixture, name string) *Error {
	t.Helper()
	_, err := f.owner.RenameApp(context.Background(), "galerie", name)
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("rename to %s: %v, want refused", name, err)
	}
	return e
}

// legacyFragmentOf strips every container of galerie's fragment on node of
// its secret env names, as a server before sealing stored it.
func legacyFragmentOf(t *testing.T, f *fixture, node string) {
	t.Helper()
	ctx := context.Background()
	err := f.st.Tx(ctx, func(tx *store.Store) error {
		return rewriteFragments(ctx, allApps(f.st, org).In(tx), "galerie", func(a *model.Assignment) (bool, error) {
			for i := range a.Containers {
				a.Containers[i].SecretEnv, a.Containers[i].Sealed = nil, nil
			}
			return true, nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRenameRefusals: each refusal's text, exactly; nothing of galerie's
// changes, and no perline is made.
func TestRenameRefusals(t *testing.T) {
	type refusal struct {
		setup  func(t *testing.T, f *fixture)
		to     string
		status int
		want   string
	}
	exec := func(t *testing.T, f *fixture, q string, args ...any) {
		t.Helper()
		if _, err := store.Unscoped(f.st, "test: a refusal's state").ExecContext(context.Background(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]refusal{
		"invalid": {to: "Perline_", status: http.StatusBadRequest,
			want: `app name "Perline_" must match ^[a-z][a-z0-9-]{0,30}$`},
		"its own name": {to: "galerie", status: http.StatusBadRequest, want: `app "galerie" is already called galerie`},
		"taken": {to: "blog", status: http.StatusConflict, want: `app "blog" already exists in this organisation`,
			setup: func(t *testing.T, f *fixture) {
				if _, err := f.owner.Deploy(context.Background(), "blog", blogSpec, nil); err != nil {
					t.Fatal(err)
				}
			}},
		"busy": {to: "perline", status: http.StatusConflict, want: `app "galerie" is being renamed; try again once it settles (sheerglass app galerie)`,
			setup: func(t *testing.T, f *fixture) { setState(t, f.st, "galerie", store.AppRenaming) }},
		"moving": {to: "perline", status: http.StatusConflict, want: `app "galerie" is being moved; try again once it settles (sheerglass app galerie)`,
			setup: func(t *testing.T, f *fixture) { setState(t, f.st, "galerie", store.AppMoving) }},
		"in flight": {to: "perline", status: http.StatusConflict,
			want: `app "galerie" has a backup request in progress; wait for it to finish, then rename it`,
			setup: func(t *testing.T, f *fixture) {
				if _, err := f.owner.RunBackup(context.Background(), "galerie", "db"); err != nil {
					t.Fatal(err)
				}
			}},
		"a deployment and a run": {to: "perline", status: http.StatusConflict,
			want: `app "galerie" has a deployment, a run in progress; wait for it to finish, then rename it`,
			setup: func(t *testing.T, f *fixture) {
				if _, err := f.owner.StartRun(context.Background(), "galerie", RunRequest{Service: "api", Command: []string{"true"}}); err != nil {
					t.Fatal(err)
				}
				exec(t, f, `UPDATE deployments SET state='running' WHERE org_id=? AND app='galerie'`, org)
			}},
		"prefix rename": {to: "perline", status: http.StatusConflict,
			want: `app "galerie" has containers being renamed to the organisation's prefix; try again once sheerglass ps --app galerie shows none pending`,
			setup: func(t *testing.T, f *fixture) {
				exec(t, f, `UPDATE objects SET next_name='sg-next-web' WHERE org_id=? AND ref='web' AND kind='container'`, org)
			}},
		"unrecorded": {to: "perline", status: http.StatusConflict,
			setup: func(t *testing.T, f *fixture) {
				exec(t, f, `DELETE FROM objects WHERE org_id=? AND ref='web' AND kind='container'`, org)
			}},
		"unsealed, in this process": {to: "perline", status: http.StatusConflict,
			want: `app "galerie" has a deployment from before sealed secrets that is not yet checked; deploy it once, then rename it`,
			setup: func(t *testing.T, f *fixture) {
				legacyFragmentOf(t, f, f.nodeID)
				f.srv.Service().unchecked.add(org, f.nodeID, "galerie")
			}},
		"unsealed, recorded": {to: "perline", status: http.StatusConflict,
			want: `app "galerie" has a deployment from before sealed secrets that is not yet checked; deploy it once, then rename it`,
			setup: func(t *testing.T, f *fixture) {
				legacyFragmentOf(t, f, f.nodeID)
				var dep string
				if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(),
					`SELECT deployment FROM app_fragments WHERE org_id=? AND app='galerie'`, org).Scan(&dep); err != nil {
					t.Fatal(err)
				}
				if _, err := f.log.Append(context.Background(), audit.Entry{OrgID: org, Actor: ActorSystem, Action: legacyUncheckedAction,
					Target: "galerie", App: "galerie", Data: map[string]any{"deployment": dep, "node": f.nodeID}}); err != nil {
					t.Fatal(err)
				}
			}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := galerieToRename(t, false, nil)
			if c.setup != nil {
				c.setup(t, f)
			}
			want := c.want
			if name == "unrecorded" {
				web := names.Object(orgPrefix(t, f), "galerie", "web")
				want = `app "galerie" runs objects whose names were never recorded (container ` + web +
					`), so it cannot be renamed; see "Containers on a node" in docs/install.md`
			}
			before := storedCounts(t, f, "galerie")
			fragsBefore := rawFragments(t, f, "galerie")
			e := renameErr(t, f, c.to)
			if e.Status != c.status || e.Message != want {
				t.Errorf("= %d %q\nwant %d %q", e.Status, e.Message, c.status, want)
			}
			if after := storedCounts(t, f, "galerie"); !maps.Equal(after, before) {
				t.Errorf("rows after the refusal %v, were %v", after, before)
			}
			if after := rawFragments(t, f, "galerie"); !maps.Equal(after, fragsBefore) {
				t.Error("galerie's fragments changed")
			}
			if _, err := allApps(f.st, org).AppIDByName(context.Background(), "perline"); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("perline after a refusal: %v", err)
			}
			if c.to != "blog" {
				if _, err := allApps(f.st, org).AppIDByName(context.Background(), c.to); err == nil && c.to != "galerie" {
					t.Errorf("an app %s was made", c.to)
				}
			}
		})
	}
}

// orgPrefix is the default organisation's prefix.
func orgPrefix(t *testing.T, f *fixture) string {
	t.Helper()
	o, err := f.st.Org(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	return o.Prefix
}

// TestRenameAudited: one app.rename entry, written in the rename's
// transaction, carrying the app's id: from, to, and the names of the
// secrets that followed it.
func TestRenameAudited(t *testing.T) {
	f := galerieToRename(t, false, nil)
	ctx := context.Background()
	id := appIDOf(t, f.st, org, "galerie")
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	var es []audit.Entry
	for _, e := range f.auditActions(t) {
		if e.Action == appRenameAction {
			es = append(es, e)
		}
	}
	if len(es) != 1 {
		t.Fatalf("%d app.rename entries", len(es))
	}
	e := es[0]
	if e.AppID != id || e.Target != "perline" || e.Data["from"] != "galerie" || e.Data["to"] != "perline" ||
		!slices.Equal(anyStrings(e.Data["secrets"]), []string{"SESSION_SECRET"}) {
		t.Errorf("entry %+v", e)
	}
	if es, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{App: "perline", AppID: id}); err != nil ||
		!slices.ContainsFunc(es, func(e audit.Entry) bool { return e.Action == "deploy.start" }) {
		t.Errorf("perline's history by id holds no deploy of galerie's: %v", err)
	}
	if _, err := f.log.Verify(ctx, allApps(f.st, org)); err != nil {
		t.Errorf("the chain: %v", err)
	}
}

// TestRenameNeverLogsSecrets: no secret value (the app's, the database's)
// and no ciphertext reaches the answer, the log or an audit entry of a
// rename, or of a refused one.
func TestRenameNeverLogsSecrets(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	f := galerieToRename(t, false, nil)
	ctx := context.Background()
	ciphers := storedCiphertexts(t, f.st)
	var opened []string
	rows, err := storetest.Read(t, f.st).QueryContext(ctx, `SELECT ciphertext FROM secrets WHERE org_id=? AND app='galerie'`, org)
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
	var answers []string
	for _, to := range []string{"Bad_", "perline"} {
		code, _, body := f.call(t, f.owner.Token, http.MethodPost, "/v1/apps/galerie/rename", `{"name":"`+to+`"}`, nil)
		answers = append(answers, body)
		if to == "perline" && code != http.StatusOK {
			t.Fatalf("rename = %d %s", code, body)
		}
	}
	entries := toJSON(t, f.auditActions(t))
	secrets := append([]string{sessionSecret, dbPassword}, opened...)
	secrets = append(append(secrets, ciphers...), storedCiphertexts(t, f.st)...)
	for what, text := range map[string]string{"the answers": strings.Join(answers, "\n"), "the log": buf.String(), "the audit log": entries} {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s carry a secret or a ciphertext", what)
			}
		}
	}
}

// TestRenameHeldForAgents: an agent's rename is held; once approved, the
// same request renames the app, and a request with another name is
// refused with the ticket left unused.
func TestRenameHeldForAgents(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	deployGalerie(t, h.fixture)
	const path = "/v1/apps/galerie/rename"
	code, _, body := h.call(t, h.agent.Token, http.MethodPost, path, `{"name":"perline"}`, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(body), &hb) != nil || hb.Error != "approval_required" || hb.ApprovalID == "" {
		t.Fatalf("an agent's rename = %d %s, want held", code, body)
	}
	if hold, err := h.st.Hold(ctx, hb.ApprovalID); err != nil || hold.Method != "RenameApp" || hold.Summary != "rename the app `galerie` to `perline`" {
		t.Errorf("hold %+v, %v", hold, err)
	}
	if _, err := allApps(h.st, org).AppIDByName(ctx, "galerie"); err != nil {
		t.Fatalf("galerie after the held rename: %v", err)
	}
	h.approve(t, hb.ApprovalID)
	if code, _, body := h.call(t, h.agent.Token, http.MethodPost, path, `{"name":"other"}`, map[string]string{"Approval": hb.ApprovalID}); code != http.StatusForbidden {
		t.Errorf("another name with the ticket = %d %s", code, body)
	}
	if got, _ := h.st.Hold(ctx, hb.ApprovalID); got.State != "approved" {
		t.Errorf("after a changed request the hold is %q, want approved", got.State)
	}
	code, _, body = h.call(t, h.agent.Token, http.MethodPost, path, `{"name":"perline"}`, map[string]string{"Approval": hb.ApprovalID})
	if code != http.StatusOK {
		t.Fatalf("the approved rename = %d %s", code, body)
	}
	if _, err := allApps(h.st, org).AppIDByName(ctx, "perline"); err != nil {
		t.Errorf("perline after the approved rename: %v", err)
	}
	if got, _ := h.st.Hold(ctx, hb.ApprovalID); got.State != "used" {
		t.Errorf("the hold is %q, want used", got.State)
	}
}

// freshGalerieSpec is a new app galerie with a postgres of its own.
const freshGalerieSpec = `name: galerie
services:
  site:
    image: nginx:1.27
    env:
      DB_USER: ${resources.db.user}
resources:
  db:
    postgres: "17"
`

// TestNewAppOnFreedNameStartsClean (Review Focus 3): galerie, with a
// finished run, a backup run, a hold and its audit history, is renamed to
// perline; a new galerie made afterwards (by a deploy with new_app) has its own
// data identity, galerie-<first 6 of its id>, and holds nothing of
// perline's: no secret, no run, no backup run, no hold, no audit entry.
//
// Its deploy succeeds: its objects are named after its own data name
// (sg-<prefix>-galerie-<id6>-<rest>), so none clashes with perline's,
// which keep the names they were recorded under (sg-<prefix>-galerie-*);
// nothing of perline's changes. (Logs and metrics follow the app's id in
// Task 11.)
func TestNewAppOnFreedNameStartsClean(t *testing.T) {
	f := galerieToRename(t, true, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	all := allApps(f.st, org)
	oldID := appIDOf(t, f.st, org, "galerie")
	if _, err := svc.StartRun(ctx, owner, "galerie", RunRequest{Service: "api", Command: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test: the run finished").ExecContext(ctx, `UPDATE runs SET state='done' WHERE org_id=? AND app='galerie'`, org); err != nil {
		t.Fatal(err)
	}
	run, err := svc.RunBackup(ctx, owner, BackupRunRequest{App: "galerie", Resource: "db"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{RequestID: run.RequestID, Org: org, App: "galerie", Resource: "db",
		Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true, SizeBytes: 7}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := all.PutHold(ctx, store.ApprovalHold{ID: "hold-galerie", OrgID: org, GrantID: "g", AccountID: "a", Method: "Deploy",
		RequestHash: "h", State: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour), AppID: oldID}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	before, _ := storedAssignment(t, f)
	perlineObjs, err := all.Objects(ctx, "perline")
	if err != nil {
		t.Fatal(err)
	}

	res, err := f.owner.DeployNew(ctx, "galerie", freshGalerieSpec, nil, "")
	depID := res.DeploymentID
	if err != nil {
		t.Fatalf("the new galerie's deploy: %v", err)
	}
	newID := appIDOf(t, f.st, org, "galerie")
	if newID == oldID {
		t.Fatal("the new galerie has perline's id")
	}
	prefix := orgPrefix(t, f)
	data := "galerie-" + newID[:6]
	after, _ := storedAssignment(t, f)
	// perline's containers run as they did; the new galerie's are its own.
	kept := &model.Assignment{}
	var added []string
	for _, c := range after.Containers {
		if _, ok := container(before, c.Name); ok {
			kept.Containers = append(kept.Containers, c)
		} else {
			added = append(added, c.Name)
		}
	}
	sameContainers(t, "perline after the new galerie's deploy", before, kept, nil)
	slices.Sort(added)
	if want := []string{names.Object(prefix, data, "db"), names.Object(prefix, data, "site")}; !slices.Equal(added, want) {
		t.Errorf("the new galerie's containers %v, want %v", added, want)
	}
	if now, err := all.Objects(ctx, "perline"); err != nil || !slices.Equal(now, perlineObjs) {
		t.Errorf("perline's recorded names %+v, %v; were %+v", now, err, perlineObjs)
	}
	gobjs, err := all.Objects(ctx, "galerie")
	if err != nil || len(gobjs) == 0 {
		t.Fatalf("the new galerie's recorded names %+v, %v", gobjs, err)
	}
	for _, o := range gobjs {
		if !strings.HasPrefix(o.Name, names.Object(prefix, data, "")) {
			t.Errorf("the new galerie's %s %s is named %s, not after its data name %s", o.Kind, o.Ref, o.Name, data)
		}
	}
	if d, err := all.AppData(ctx, "galerie"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie-" + newID[:6]}) {
		t.Errorf("the new galerie's data identity %+v, %v", d, err)
	}
	if d, err := all.AppData(ctx, "perline"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie"}) {
		t.Errorf("perline's data identity %+v, %v", d, err)
	}
	if ss, err := f.vault.List(ctx, all, "galerie"); err != nil || len(ss) != 0 {
		t.Errorf("the new galerie's secrets %+v, %v", ss, err)
	}
	if rs, err := svc.Runs(ctx, owner, "galerie", ""); err != nil || len(rs) != 0 {
		t.Errorf("the new galerie's runs %+v, %v", rs, err)
	}
	if rs, err := svc.Runs(ctx, owner, "perline", ""); err != nil || len(rs) != 1 {
		t.Errorf("perline's runs %+v, %v; want the one galerie ran", rs, err)
	}
	for app, want := range map[string]int{"galerie": 0, "perline": 1} {
		var n int
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs WHERE org_id=? AND app=?`, org, app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("%s's backup runs: %d, want %d", app, n, want)
		}
	}
	// The new galerie's db is its own: no backup has run for it.
	if bs, err := svc.Backups(ctx, owner); err != nil || slices.ContainsFunc(bs, func(b BackupStatus) bool {
		return strings.HasPrefix(b.Resource, "galerie/") && (!b.LastOK.IsZero() || b.SizeBytes != 0)
	}) {
		t.Errorf("backup statuses of galerie %+v, %v", bs, err)
	}
	hs, err := all.Holds(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.AppID == newID {
			t.Errorf("hold %s is the new galerie's", h.ID)
		}
	}
	es, err := f.log.List(ctx, all, audit.Filter{App: "galerie", AppID: newID})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.AppID != newID {
			t.Errorf("the new galerie's history holds %s of app %q", e.Action, e.AppID)
		}
	}
	// Its history is its own spec and deploy, nothing of perline's.
	code, _, body := f.call(t, f.owner.Token, http.MethodGet, "/v1/audit?app=galerie", "", nil)
	var got struct {
		Entries []struct {
			Action string `json:"action"`
			Data   struct {
				Deployment string `json:"deployment"`
			} `json:"data"`
		} `json:"entries"`
	}
	if code != http.StatusOK {
		t.Fatalf("GET /v1/audit?app=galerie = %d: %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	for _, e := range got.Entries {
		if (e.Action != "spec.put" && e.Action != "deploy.start") || (e.Action == "deploy.start" && e.Data.Deployment != depID) {
			t.Errorf("GET /v1/audit?app=galerie holds %s %q, not the new galerie's own: %s", e.Action, e.Data.Deployment, body)
		}
	}
}

// TestRenameAfterPrefixRename: galerie of a v0.15.3 box after the prefix
// rename, as it runs on the box (its caddy and web renamed to the
// organisation's prefix, its api and db, which mount volumes, kept under
// their legacy names), on nodes that roll. It is renamed to perline: no
// container is recreated or renamed; its names are final, so the prefix
// rename passes leave it alone, a recorded name is read from its record
// (names.go) and a new object is named after its data name,
// sg-<prefix>-galerie-<rest>; and a
// redeploy of its rewritten spec keeps its data's containers (db) as
// they run, at the same volumes.
//
// The rig runs telemetry: a service's env names its app
// (OTEL_RESOURCE_ATTRIBUTES, OTEL_SERVICE_NAME), so that redeploy
// recreates api, web and caddy. That is a known gap, not pinned here (see
// task 7's report); the data's containers carry no such env.
func TestRenameAfterPrefixRename(t *testing.T) {
	r := newRenameRig(t)
	owner := OwnerActor(org, SourceCLI)
	done := &fixture{st: r.st}
	if _, err := r.svc.Redeploy(r.ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	markDone(t, done, "galerie")
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	start := later(0)
	r.pass(start)
	nCaddy, nWeb := r.newName("galerie", "caddy"), r.newName("galerie", "web")
	r.applied(r.box, r.gen(r.box), []string{nCaddy, nWeb, r.newName("shop", "web")})
	r.pass(start.Add(renameRetry + time.Minute))
	if o := r.objects("galerie"); o["caddy"].Name != nCaddy || o["web"].Name != nWeb || o["db"].Name != "sg-galerie-db" || o["api"].Name != "sg-galerie-api" {
		t.Fatalf("fixture: galerie's names %+v", o)
	}
	before, g := r.stored(r.box)

	res, err := r.svc.RenameApp(r.ctx, owner, "galerie", RenameRequest{Name: "perline"})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != store.AppStateNone {
		t.Errorf("state %q after the rename", res.State)
	}
	after, g2 := r.stored(r.box)
	if g2 != g+1 {
		t.Errorf("generation %d -> %d, want raised once", g, g2)
	}
	sameContainers(t, "renamed", before, after, nil)
	if len(r.priorNames(r.box)) != 0 {
		t.Errorf("the box is sent renames %v", r.priorNames(r.box))
	}

	all := allApps(r.st, org)
	if legacy, err := all.LegacyApps(r.ctx); err != nil || slices.Contains(legacy, "perline") {
		t.Errorf("legacy apps %v, %v: perline among them", legacy, err)
	}
	nm, err := r.svc.appNames(r.ctx, all, "perline")
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{"db": "sg-galerie-db", "api": "sg-galerie-api", "web": nWeb, "caddy": nCaddy,
		"cache": names.Object(r.prefix, "galerie", "cache")} {
		if got := nm.Name(names.Container, ref); got != want {
			t.Errorf("perline's container %s is named %s, want %s", ref, got, want)
		}
	}
	for i := range 2 {
		r.pass(start.Add(time.Duration(i+2) * renameRetry))
	}
	if _, g3 := r.stored(r.box); g3 != g2 {
		t.Errorf("the prefix rename passes raised the generation %d -> %d", g2, g3)
	}
	for ref, o := range r.objects("perline") {
		if o.NextName != "" {
			t.Errorf("perline's %s given a target %s", ref, o.NextName)
		}
	}

	if _, err := r.svc.Redeploy(r.ctx, owner, "perline", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	markDone(t, done, "perline")
	redeployed, _ := r.stored(r.box)
	services := map[string]bool{}
	for _, c := range before.Containers {
		if c.Labels[resolve.LabelService] != "" {
			services[c.Name] = true
		}
	}
	if !services["sg-galerie-api"] || services["sg-galerie-db"] {
		t.Fatalf("fixture: services %v", services)
	}
	sameContainers(t, "redeployed", before, redeployed, services)
	if same, err := sameJSON(before.Volumes, redeployed.Volumes); err != nil || !same {
		t.Errorf("volumes %v, were %v", volumeNames(redeployed), volumeNames(before))
	}
}

// insertPreIDAudit appends to org's chain an entry as a binary before v3
// wrote it (digest v2, no app id), with data, at now.
func insertPreIDAudit(t *testing.T, st *store.Store, orgID, action, target string, data map[string]any) int64 {
	t.Helper()
	ctx := context.Background()
	var seq int64
	var prev string
	if err := storetest.Read(t, st).QueryRowContext(ctx, `SELECT seq, hash FROM audit WHERE org_id=? ORDER BY seq DESC LIMIT 1`, orgID).Scan(&seq, &prev); err != nil {
		t.Fatal(err)
	}
	seq++
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	m := map[string]any{"seq": seq, "org_id": orgID, "actor": ActorSystem, "action": action, "target": target,
		"data": json.RawMessage(raw), "at": at.Format(time.RFC3339Nano), "v": audit.DigestV2, "source": audit.SourceCLI}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	if err := storetest.Exec(ctx, st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, orgID, seq, ActorSystem, audit.SourceCLI, audit.DigestV2, action, target, string(raw), at.UnixNano(), prev, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	return seq
}

// TestRenameKeepsLegacyWarnings: galerie's backfill entry from before app
// ids (a container sealed whole, its deployment still running) warns of
// galerie; after the rename it warns of perline, through a copy of the
// entry the rename wrote under the app's id. A new galerie is warned of
// nothing.
func TestRenameKeepsLegacyWarnings(t *testing.T) {
	f := galerieToRename(t, false, nil)
	ctx := context.Background()
	var dep string
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT deployment FROM app_fragments WHERE org_id=? AND app='galerie'`, org).Scan(&dep); err != nil {
		t.Fatal(err)
	}
	web := names.Object(orgPrefix(t, f), "galerie", "web")
	seq := insertPreIDAudit(t, f.st, org, legacySealedAction, "galerie",
		map[string]any{"deployment": dep, "node": f.nodeID, "all_sealed": []string{web}})
	if msg := warningOf(t, f, WarnLegacySealedWhole); !strings.HasPrefix(msg, "App galerie ") {
		t.Fatalf("fixture: warning %q, want one of galerie", msg)
	}
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	if msg := warningOf(t, f, WarnLegacySealedWhole); !strings.HasPrefix(msg, "App perline ") {
		t.Errorf("warning after the rename %q, want one of perline", msg)
	}
	id := appIDOf(t, f.st, org, "perline")
	var carried []audit.Entry
	for _, e := range f.auditActions(t) {
		if e.Action == legacySealedAction && e.AppID == id {
			carried = append(carried, e)
		}
	}
	if len(carried) != 1 || carried[0].Data[legacyCarriedKey] != float64(seq) || carried[0].Data["deployment"] != dep ||
		!slices.Equal(anyStrings(carried[0].Data["all_sealed"]), []string{web}) {
		t.Errorf("carried entries %+v", carried)
	}
	if _, err := f.log.Verify(ctx, allApps(f.st, org)); err != nil {
		t.Errorf("the chain: %v", err)
	}
	if _, err := allApps(f.st, org).EnsureApp(ctx, "galerie"); err != nil {
		t.Fatal(err)
	}
	if msg := warningOf(t, f, WarnLegacySealedWhole); strings.Contains(msg, "galerie") {
		t.Errorf("a new galerie is warned of: %q", msg)
	}
}

// TestRenameMovesUncheckedInMemory: a fragment of galerie this process
// could not check, since deployed again (so no longer legacy, and the
// rename goes ahead), is still kept in memory: after the rename it is
// perline's, so Status warns of perline and its containers stay sealed on
// a keyed node, and a new galerie inherits none of it.
func TestRenameMovesUncheckedInMemory(t *testing.T) {
	f := galerieToRename(t, false, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	svc.unchecked.add(org, f.nodeID, "galerie")
	if _, err := f.owner.RenameApp(ctx, "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	if got := svc.unchecked.apps(org, f.nodeID); !slices.Equal(got, []string{"perline"}) {
		t.Errorf("unchecked on the node after the rename: %v, want perline", got)
	}
	if msg := warningOf(t, f, WarnLegacyUnchecked); !strings.HasPrefix(msg, "App perline ") {
		t.Errorf("warning %q, want one of perline", msg)
	}
	if _, err := allApps(f.st, org).EnsureApp(ctx, "galerie"); err != nil {
		t.Fatal(err)
	}
	if msg := warningOf(t, f, WarnLegacyUnchecked); strings.Contains(msg, "galerie") {
		t.Errorf("a new galerie is warned of: %q", msg)
	}
}
