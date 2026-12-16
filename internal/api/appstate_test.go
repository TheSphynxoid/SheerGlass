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
	if err := f.srv.Service().tickJob(ctx, sc, "shop", shopID(t, f), "nightly", sp.Jobs["nightly"], now.Add(time.Hour)); err != nil {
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

// Review Focus 4: the server dies after a move's commit (galerie moved
// into acme as perline: its rows, its state moving and its fragments
// relabelled) and before its compose. Until it is settled its node work is
// refused with the busy text. SettleApps composes the node from the stored
// fragments: its assignment carries the new labels, its generation is
// raised once, and every container is kept as it runs (same names, hashes
// and build versions, no PriorName); the state is cleared and a deploy is
// taken again. A second pass changes nothing.
func TestSettleAfterCrash(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	before, g := storedAssignment(t, r.fixture)
	r.svc.moveFault = func(step string) error {
		if step == "settle" {
			return errors.New("the server died")
		}
		return nil
	}
	if res := r.move(t, "perline"); res.State != store.AppMoving {
		t.Fatalf("the move's state %q, want moving: the settle ran", res.State)
	}
	r.svc.moveFault = nil
	if _, g1 := storedAssignment(t, r.fixture); g1 != g {
		t.Fatalf("the move composed the node before its settle: generation %d -> %d", g, g1)
	}
	acme := OwnerActor(r.acme.ID, SourceCLI)
	perline := strings.Replace(galerieOffboxSpec(t), "name: galerie", "name: perline", 1)
	_, err := r.svc.Deploy(ctx, acme, "perline", DeployRequest{Spec: perline, Images: moveImages})
	var se *ServiceError
	if !errors.As(err, &se) || se.Message != `app "perline" is being moved; try again once it settles (sheerglass app perline)` {
		t.Errorf("a deploy while moving: %v", err)
	}

	if err := r.svc.SettleApps(ctx, time.Now()); err != nil {
		t.Fatalf("SettleApps: %v", err)
	}
	after, g2 := storedAssignment(t, r.fixture)
	if g2 != g+1 {
		t.Errorf("generation %d -> %d, want raised once", g, g2)
	}
	sameContainers(t, "settled", before, after, nil)
	relabelled := 0
	for _, c := range after.Containers {
		switch c.Labels[resolve.LabelApp] {
		case "galerie":
			t.Errorf("%s still labelled galerie", c.Name)
		case "perline":
			if c.Labels[resolve.LabelOrg] != r.acme.ID {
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
	if st, since, err := allApps(r.st, r.acme.ID).AppState(ctx, "perline"); err != nil || st != store.AppStateNone || !since.IsZero() {
		t.Errorf("state after settling %q %v %v", st, since, err)
	}
	if err := r.svc.SettleApps(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, g3 := storedAssignment(t, r.fixture); g3 != g2 {
		t.Errorf("a second pass raised the generation %d -> %d", g2, g3)
	}
	if _, err := r.svc.Deploy(ctx, acme, "perline", DeployRequest{Spec: perline, Images: moveImages}); err != nil {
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

// renameByHand commits, as a rename's transaction would, shop's apps row
// under the name perline in state renaming (nothing else is moved).
func renameByHand(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := store.Unscoped(st, "test: a rename commits between a method's reads and its transaction").ExecContext(context.Background(),
		`UPDATE apps SET name='perline', state='renaming', state_at=1 WHERE org_id=? AND name='shop'`, org); err != nil {
		t.Fatal(err)
	}
}

// onHeld runs fn once, at the n-th (1-based) call of the held-work test
// hook at stage (heldRead: after the app's id is read, before the method's
// other reads; heldTx: before its transaction).
func onHeld(t *testing.T, f *fixture, stage string, n int, fn func()) {
	t.Helper()
	svc := f.srv.Service()
	calls := 0
	hook := func(at, _ string) {
		if at != stage {
			return
		}
		calls++
		if calls == n {
			fn()
		}
	}
	svc.beforeHeldTx.Store(&hook)
	t.Cleanup(func() { svc.beforeHeldTx.Store(nil) })
}

func shopID(t *testing.T, f *fixture) string {
	t.Helper()
	id, err := allApps(f.st, org).AppIDByName(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// heldCalls are the node work methods of shop the race tests call.
func heldCalls(ctx context.Context) map[string]func(f *fixture) error {
	return map[string]func(f *fixture) error{
		"StartRun": func(f *fixture) error {
			_, err := f.owner.StartRun(ctx, "shop", RunRequest{Service: "api", Command: []string{"rake", "db:migrate"}})
			return err
		},
		"RunJob": func(f *fixture) error { _, err := f.owner.RunJob(ctx, "shop", "nightly"); return err },
		"Import": func(f *fixture) error {
			_, err := f.owner.Import(ctx, "shop", "db", ImportRequest{Kind: backup.ImportPostgres, FromContainer: "old-db", Database: "shop", User: "shop"})
			return err
		},
		"RunBackup":   func(f *fixture) error { _, err := f.owner.RunBackup(ctx, "shop", "db"); return err },
		"CheckBackup": func(f *fixture) error { _, err := f.owner.CheckBackup(ctx, "shop", "media", false); return err },
		"CopyOut": func(f *fixture) error {
			rc, _, err := f.owner.CopyOut(ctx, "shop", "media", "", 0)
			if rc != nil {
				rc.Close()
			}
			return err
		},
		"Redeploy": func(f *fixture) error { _, err := f.owner.Redeploy(ctx, "shop", RedeployRequest{}, false); return err },
	}
}

// Review I-1: node work on shop across a rename of shop that commits after
// the work read shop's id, either before its other reads (heldRead) or
// between them and its transaction (heldTx), is refused: never written
// under the freed name (no run, import, backup request, copy or audit
// entry), and the name is never made again. Refused at heldTx, it answers
// 404 not found, or that shop was renamed; at heldRead, its own reads find no shop first. A new app
// that took the name meanwhile is refused (409 at heldTx), never served
// with work read for the old one.
func TestHeldWorkSeesARenameCommittedMeanwhile(t *testing.T) {
	ctx := context.Background()
	const gone = `app "shop" not found`
	const changed = `app "shop" changed while this was being done; try again`
	for _, stage := range []string{heldRead, heldTx} {
		for name, call := range heldCalls(ctx) {
			t.Run(stage+"/"+name, func(t *testing.T) {
				f := deployedShop(t)
				before := storedCounts(t, f, "shop")
				onHeld(t, f, stage, 1, func() { renameByHand(t, f.st) })
				var e *Error
				err := call(f)
				switch {
				case !errors.As(err, &e):
					t.Errorf("%s across a rename: %v, want a refusal", name, err)
				case stage == heldTx && (e.Status != http.StatusNotFound || e.Message != gone && e.Code != CodeAppRenamed):
					t.Errorf("%s across a rename: %v, want 404 %q", name, err, gone)
				case e.Status != http.StatusNotFound && e.Status != http.StatusConflict:
					t.Errorf("%s across a rename: %v, want 404 or 409", name, err)
				}
				if after := storedCounts(t, f, "shop"); !maps.Equal(after, before) {
					t.Errorf("rows under the freed name %v, were %v", after, before)
				}
				if id, err := allApps(f.st, org).AppIDByName(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
					t.Errorf("an app shop exists again: %q %v", id, err)
				}
			})
			t.Run(stage+"/NameTaken/"+name, func(t *testing.T) {
				f := deployedShop(t)
				onHeld(t, f, stage, 1, func() {
					renameByHand(t, f.st)
					if _, err := allApps(f.st, org).EnsureApp(ctx, "shop"); err != nil {
						t.Fatal(err)
					}
				})
				err := call(f)
				var e *Error
				switch {
				case !errors.As(err, &e):
					t.Errorf("%s across a rename and a new shop: %v, want a refusal", name, err)
				case stage == heldTx && name != "Redeploy" && (e.Status != http.StatusConflict || e.Message != changed):
					t.Errorf("%s across a rename and a new shop: %v, want 409 %q", name, err, changed)
				}
				if b, err := allApps(f.st, org).AppBusy(ctx, "shop", time.Unix(0, 0)); err != nil || b.Any() {
					t.Errorf("the new shop holds work %+v, %v", b, err)
				}
			})
		}
	}

	// SetDomain: the override is stored, then the redeploy's transaction
	// runs after the rename (the second held transaction) and is refused;
	// the revert finds no shop and makes none.
	t.Run("SetDomainRevert", func(t *testing.T) {
		f := deployedShop(t)
		onHeld(t, f, heldTx, 2, func() { renameByHand(t, f.st) })
		_, err := f.owner.SetDomain(ctx, "shop", "caddy", "shop.example.com", false)
		var e *Error
		if !errors.As(err, &e) || e.Status != http.StatusNotFound || !strings.Contains(e.Message, gone) {
			t.Errorf("SetDomain across a rename: %v, want 404 %q", err, gone)
		}
		if id, err := allApps(f.st, org).AppIDByName(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the revert made shop again: %q %v", id, err)
		}
		for _, e := range f.auditActions(t) {
			if e.Action == "override.reset" || (e.Action == "override.set" && e.Data["reverted"] != nil) {
				t.Errorf("a revert was written under the freed name: %+v", e)
			}
		}
	})
}

// A scheduled job whose app is renamed between the tick's read of its id
// and any of its writes writes nothing under the freed name: neither the
// job state of its first sight, nor a run when it is due, nor a skip when
// its deadline passed.
func TestJobTickWritesNothingAcrossARename(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		first bool          // the job is seen for the first time
		late  time.Duration // how long after its due time the tick runs
	}{
		"first sight":       {first: true},
		"due":               {late: time.Minute},
		"past its deadline": {late: 50 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			f := deployedShop(t)
			sc := allApps(f.st, org)
			now := baseTime()
			if !c.first {
				f.tick(t, now.Add(-time.Hour)) // records the job's schedule
			}
			sp, err := storedApp(ctx, sc, "shop")
			if err != nil {
				t.Fatal(err)
			}
			j := sp.Jobs["nightly"]
			id, err := readAppID(ctx, sc, "shop")
			if err != nil || id == "" {
				t.Fatalf("shop's id %q %v", id, err)
			}
			before := storedCounts(t, f, "shop")
			renameByHand(t, f.st)
			err = f.srv.Service().tickJobWrites(ctx, sc, "shop", id, "nightly", j, jobScheduleKey(j), now.Add(c.late))
			// The tick fails one way or another (the app's change in a
			// write's transaction, or its spec not found by a read before
			// it); what matters is that it writes nothing.
			if err == nil {
				t.Error("tick across a rename: no error")
			}
			if after := storedCounts(t, f, "shop"); !maps.Equal(after, before) {
				t.Errorf("rows under the freed name %v, were %v", after, before)
			}
		})
	}
}
