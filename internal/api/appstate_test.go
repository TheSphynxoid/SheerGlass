package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// shopJob is an hourly job of shop's api.
const shopJob = `jobs:
  nightly:
    service: api
    command: [rake, nightly]
    schedule: "0 * * * *"
`

// deployedShop is a fixture with shop (galerie's spec under the name
// shop, with an hourly job) deployed and done.
func deployedShop(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "shop", "SESSION_SECRET", sessionSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "shop", shopAppSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "shop")
	return f
}

func shopAppSpec(t *testing.T) string {
	t.Helper()
	return strings.Replace(galerieSpec(t), "name: galerie", "name: shop", 1) + "\n" + shopJob
}

// setState sets app's state in the default organisation.
func setState(t *testing.T, st *store.Store, app, state string) {
	t.Helper()
	if err := allApps(st, org).SetAppState(context.Background(), app, state, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// storedCounts is how many rows of app each table holds, and the node's
// assignment generation.
func storedCounts(t *testing.T, f *fixture, app string) map[string]int64 {
	t.Helper()
	ctx := context.Background()
	q := store.Unscoped(f.st, "test: counts every row an app's node work writes")
	out := map[string]int64{}
	for _, table := range []string{"specs", "deployments", "runs", "imports", "backup_requests", "overrides", "job_state", "app_fragments"} {
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id=? AND app=?`, org, app).Scan(&n); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		out[table] = n
	}
	_, g, err := f.st.Assignment(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	out["generation"] = g
	out["audit"] = int64(len(f.auditActions(t)))
	return out
}

// While an app is being moved, every piece of node work on it is refused
// with the busy text (409), and nothing is stored: no spec, deployment,
// run, import, backup request, override, job state, fragment, assignment
// or audit entry. The scheduler starts no run of it.
func TestDeployRefusedWhileMoving(t *testing.T) {
	f := deployedShop(t)
	ctx := context.Background()
	setState(t, f.st, "shop", store.AppMoving)
	before := storedCounts(t, f, "shop")
	const want = `app "shop" is being moved; try again once it settles (sheerglass app shop)`
	for name, call := range map[string]func() error{
		"Deploy":   func() error { _, err := f.owner.Deploy(ctx, "shop", shopAppSpec(t), galerieImages); return err },
		"Redeploy": func() error { _, err := f.owner.Redeploy(ctx, "shop", RedeployRequest{}, false); return err },
		"SetDomain": func() error {
			_, err := f.owner.SetDomain(ctx, "shop", "caddy", "shop.example.com", false)
			return err
		},
		"StartRun": func() error {
			_, err := f.owner.StartRun(ctx, "shop", RunRequest{Service: "api", Command: []string{"rake", "db:migrate"}})
			return err
		},
		"RunJob": func() error { _, err := f.owner.RunJob(ctx, "shop", "nightly"); return err },
		"Import": func() error {
			_, err := f.owner.Import(ctx, "shop", "db", ImportRequest{Kind: backup.ImportPostgres, FromContainer: "old-db", Database: "shop", User: "shop"})
			return err
		},
		"RunBackup":   func() error { _, err := f.owner.RunBackup(ctx, "shop", "db"); return err },
		"CheckBackup": func() error { _, err := f.owner.CheckBackup(ctx, "shop", "media", false); return err },
		"CopyOut": func() error {
			rc, _, err := f.owner.CopyOut(ctx, "shop", "media", "", 0)
			if rc != nil {
				rc.Close()
			}
			return err
		},
	} {
		var e *Error
		if err := call(); !errors.As(err, &e) || e.Status != http.StatusConflict || e.Message != want {
			t.Errorf("%s while moving: %v, want 409 %q", name, err, want)
		}
	}
	// The scheduler, an hour on: shop fires nothing and keeps no state.
	f.tick(t, baseTime())
	f.tick(t, baseTime().Add(time.Hour))
	if after := storedCounts(t, f, "shop"); !maps.Equal(after, before) {
		t.Errorf("rows after the refusals %v, were %v", after, before)
	}
}

// A job whose app is renamed between the tick's look and its run's
// transaction is not run and not recorded as failed: its last fire stays,
// so it fires at a later tick.
func TestJobTickWaitsForChangingApp(t *testing.T) {
	f := deployedShop(t)
	ctx := context.Background()
	now := baseTime()
	f.tick(t, now) // records the job's schedule
	sc := allApps(f.st, org)
	st, ok, err := sc.JobState(ctx, "shop", "nightly")
	if err != nil || !ok {
		t.Fatalf("job state %v %v", ok, err)
	}
	setState(t, f.st, "shop", store.AppRenaming)
	sp, err := storedApp(ctx, sc, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Service().tickJob(ctx, sc, "shop", "nightly", sp.Jobs["nightly"], now.Add(time.Hour)); err != nil {
		t.Fatalf("tickJob: %v", err)
	}
	runs, err := sc.Runs(ctx, "shop", "nightly", 0)
	if err != nil || len(runs) != 0 {
		t.Errorf("runs %+v, %v; want none", runs, err)
	}
	if got, _, _ := sc.JobState(ctx, "shop", "nightly"); !got.LastFire.Equal(st.LastFire) {
		t.Errorf("last fire %v, want %v", got.LastFire, st.LastFire)
	}
	// Settled: the job fires.
	setStateNone(t, f.st, "shop")
	f.tick(t, now.Add(time.Hour))
	if runs, _ := sc.Runs(ctx, "shop", "nightly", 0); len(runs) != 1 || runs[0].State != store.RunQueued {
		t.Errorf("runs after settling %+v, want one queued", runs)
	}
}

func setStateNone(t *testing.T, st *store.Store, app string) {
	t.Helper()
	if err := allApps(st, org).SetAppState(context.Background(), app, store.AppStateNone, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

// The refusals' texts.
func TestAppStateRefusalTexts(t *testing.T) {
	if err := busyRefusal("shop", store.AppRenaming); err.Error() != `app "shop" is being renamed; try again once it settles (sheerglass app shop)` {
		t.Errorf("renaming: %q", err)
	}
	var se *ServiceError
	if err := busyRefusal("shop", store.AppMoving); !errors.As(err, &se) || se.Kind != KindConflict {
		t.Errorf("busy refusal %v is not a conflict", err)
	}
	for _, c := range []struct {
		verb string
		b    store.Busy
		want string
	}{
		{"move", store.Busy{}, ""},
		{"move", store.Busy{Deployments: 1}, `app "shop" has a deployment in progress; wait for it to finish, then move it`},
		{"rename", store.Busy{Deployments: 2, Runs: 1, Imports: 1, BackupRequests: 3, PrefixRename: true},
			`app "shop" has a deployment, a run, an import, a backup request in progress; wait for it to finish, then rename it`},
		{"rename", store.Busy{Imports: 1, BackupRequests: 1}, `app "shop" has an import, a backup request in progress; wait for it to finish, then rename it`},
		{"move", store.Busy{PrefixRename: true},
			`app "shop" has containers being renamed to the organisation's prefix; try again once sheerglass ps --app shop shows none pending`},
	} {
		err := inFlightRefusal("shop", c.verb, c.b)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%+v: %v, want none", c.b, err)
		case c.want != "" && (err == nil || err.Error() != c.want):
			t.Errorf("%+v: %v, want %q", c.b, err, c.want)
		case err != nil && (!errors.As(err, &se) || se.Kind != KindConflict):
			t.Errorf("%+v: %v is not a conflict", c.b, err)
		}
	}
}

// The prefix rename pass leaves an app being renamed alone: it sets no
// target and sends nothing; a send already decided is refused in its own
// transaction.
func TestRenamePassSkipsChangingApp(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	setState(t, r.st, "galerie", store.AppRenaming)
	r.pass(later(0))
	r.pass(later(renameRetry))
	if n := r.nextNames("galerie"); len(n) != 0 {
		t.Errorf("galerie, renaming, got next names %v", n)
	}
	if got := r.nextNames("shop"); len(got) == 0 {
		t.Error("shop, settled, got no next names")
	}
	for c := range r.priorNames(r.box) {
		if strings.Contains(c, "galerie") {
			t.Errorf("a rename of galerie's %s was sent", c)
		}
	}

	// A target set before the app began changing is not sent.
	setStateNone(t, r.st, "galerie")
	r.pass(later(2 * renameRetry))
	refs := r.nextNames("galerie")
	if len(refs) == 0 {
		t.Fatal("fixture: galerie has no next names once settled")
	}
	setState(t, r.st, "galerie", store.AppRenaming)
	var ids []string
	for ref := range refs {
		ids = append(ids, ref)
	}
	before, g := r.stored(r.box)
	r.svc.renames.mu.Lock()
	err := r.svc.sendRenames(r.ctx, allApps(r.st, org), "galerie", r.box, []string{r.box}, ids)
	r.svc.renames.mu.Unlock()
	if err == nil || err.Error() != `app "galerie" is being renamed; try again once it settles (sheerglass app galerie)` {
		t.Errorf("sendRenames while renaming: %v", err)
	}
	after, g2 := r.stored(r.box)
	if g2 != g || len(r.priorNames(r.box)) != len(priorNamesOf(before)) {
		t.Errorf("box's assignment moved: gen %d -> %d, prior names %v", g, g2, priorNamesOf(after))
	}
}

func priorNamesOf(a *model.Assignment) map[string]string {
	out := map[string]string{}
	for _, c := range a.Containers {
		if c.PriorName != "" {
			out[c.Name] = c.PriorName
		}
	}
	return out
}

// relabel sets the sheerglass.org and sheerglass.app labels of every
// container and network of app's stored fragments to orgID and
// name, as a move's transaction does, with nothing composed.
func relabel(t *testing.T, st *store.Store, app, orgID, name string) {
	t.Helper()
	ctx := context.Background()
	err := st.Tx(ctx, func(tx *store.Store) error {
		return rewriteFragments(ctx, allApps(st, org).In(tx), app, func(f *model.Assignment) (bool, error) {
			set := func(l map[string]string) {
				if l[resolve.LabelApp] == app {
					l[resolve.LabelOrg], l[resolve.LabelApp] = orgID, name
				}
			}
			for i := range f.Containers {
				set(f.Containers[i].Labels)
			}
			for i := range f.Networks {
				set(f.Networks[i].Labels)
			}
			return true, nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Review Focus 4: the server dies after a move's commit (the app's state
// set and its fragments relabelled) and before its compose. SettleApps
// composes the node from the stored fragments: its assignment carries the
// new labels, its generation is raised once, and every container is kept
// as it runs (same names, hashes and build versions, no PriorName); the
// state is cleared and a deploy is taken again. A second pass changes
// nothing.
func TestSettleAfterCrash(t *testing.T) {
	f := deployedShop(t)
	ctx := context.Background()
	before, g := storedAssignment(t, f)
	setState(t, f.st, "shop", store.AppMoving)
	relabel(t, f.st, "shop", "o-acme", "perline")
	if _, g1 := storedAssignment(t, f); g1 != g {
		t.Fatalf("fixture: the relabel raised the generation %d -> %d", g, g1)
	}

	svc := f.srv.Service()
	if err := svc.SettleApps(ctx, time.Now()); err != nil {
		t.Fatalf("SettleApps: %v", err)
	}
	after, g2 := storedAssignment(t, f)
	if g2 != g+1 {
		t.Errorf("generation %d -> %d, want raised once", g, g2)
	}
	sameContainers(t, "settled", before, after, nil)
	relabelled := 0
	for _, c := range after.Containers {
		switch c.Labels[resolve.LabelApp] {
		case "shop":
			t.Errorf("%s still labelled shop", c.Name)
		case "perline":
			if c.Labels[resolve.LabelOrg] != "o-acme" {
				t.Errorf("%s: org label %q", c.Name, c.Labels[resolve.LabelOrg])
			}
			relabelled++
		}
	}
	if relabelled == 0 {
		t.Error("no container carries the new labels")
	}
	for _, p := range []struct {
		part     string
		old, new any
	}{{"networks", len(before.Networks), len(after.Networks)}, {"volumes", volumeNames(before), volumeNames(after)}} {
		if same, err := sameJSON(p.old, p.new); err != nil || !same {
			t.Errorf("%s differ: %v -> %v", p.part, p.old, p.new)
		}
	}
	if st, since, err := allApps(f.st, org).AppState(ctx, "shop"); err != nil || st != store.AppStateNone || !since.IsZero() {
		t.Errorf("state after settling %q %v %v", st, since, err)
	}
	if err := svc.SettleApps(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, g3 := storedAssignment(t, f); g3 != g2 {
		t.Errorf("a second pass raised the generation %d -> %d", g2, g3)
	}
	if _, err := f.owner.Deploy(ctx, "shop", shopAppSpec(t), galerieImages); err != nil {
		t.Errorf("deploy after settling: %v", err)
	}
}

func volumeNames(a *model.Assignment) []string {
	var out []string
	for _, v := range a.Volumes {
		out = append(out, v.Name+"="+v.Path)
	}
	return out
}

// With no app renaming or moving, SettleApps composes nothing: no
// generation is raised.
func TestSettleLeavesQuietAppsAlone(t *testing.T) {
	f := deployedShop(t)
	_, g := storedAssignment(t, f)
	if err := f.srv.Service().SettleApps(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, g2 := storedAssignment(t, f); g2 != g {
		t.Errorf("generation %d -> %d with nothing to settle", g, g2)
	}
}

// GET /v1/apps/<app> carries state and state_since while the app is being
// moved, and neither key once it is settled.
func TestAppDetailShowsState(t *testing.T) {
	f := deployedShop(t)
	get := func() map[string]any {
		t.Helper()
		code, _, body := f.call(t, f.owner.Token, http.MethodGet, "/v1/apps/shop", "", nil)
		if code != http.StatusOK {
			t.Fatalf("GET: %d %s", code, body)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, k := range []string{"state", "state_since"} {
		if v, ok := get()[k]; ok {
			t.Errorf("settled: %s = %v, want no key", k, v)
		}
	}
	at := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	if err := allApps(f.st, org).SetAppState(context.Background(), "shop", store.AppMoving, at); err != nil {
		t.Fatal(err)
	}
	m := get()
	if m["state"] != "moving" || m["state_since"] != at.Format(time.RFC3339) {
		t.Errorf("moving: state %v, state_since %v; want moving, %s", m["state"], m["state_since"], at.Format(time.RFC3339))
	}
	setStateNone(t, f.st, "shop")
	for _, k := range []string{"state", "state_since"} {
		if v, ok := get()[k]; ok {
			t.Errorf("settled again: %s = %v, want no key", k, v)
		}
	}
}
