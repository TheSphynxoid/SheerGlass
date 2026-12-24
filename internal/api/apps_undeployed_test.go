package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// undeployed sets a first secret for the app called name, which has never
// been deployed.
func undeployed(t *testing.T, f *fixture, name string) {
	t.Helper()
	if _, err := f.srv.Service().SetSecret(context.Background(), OwnerActor(org, SourceCLI), name, "API_KEY", "v4lue-of-"+name); err != nil {
		t.Fatal(err)
	}
}

// An app that holds only secrets so far is an app like any other, never
// deployed: listed, and read without an error. Nothing of it runs, so nothing
// counts or warns of it.
func TestUndeployedAppIsAnApp(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	owner := OwnerActor(org, SourceCLI)
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	before, err := f.srv.Service().Status(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	undeployed(t, f, "shop")
	undeployed(t, f, "blog")
	apps, err := f.owner.Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range apps {
		names = append(names, a.Name)
		if a.Name == "galerie" {
			continue
		}
		if a.Status != StatusNone || a.Node != "" || a.LatestDeployment != nil || a.Domains == nil || len(a.Domains) != 0 {
			t.Errorf("%s = %+v, want an app never deployed", a.Name, a)
		}
	}
	if !slices.Equal(names, []string{"blog", "galerie", "shop"}) {
		t.Errorf("apps = %v", names)
	}
	d, err := f.owner.App(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != StatusNone || d.SpecVersion != 0 || d.Spec == nil || len(d.Spec) != 0 || len(d.Containers) != 0 || len(d.Deployments) != 0 || len(d.Warnings) != 0 {
		t.Errorf("shop = %+v", d)
	}
	if ds, err := f.srv.Service().Deployments(ctx, owner, "shop", 0); err != nil || len(ds) != 0 {
		t.Errorf("shop's deployments = %v, %v", ds, err)
	}
	// An app nobody knows stays unknown, and so do SheerGlass's own names.
	for _, app := range []string{"nosuch", "_platform"} {
		if _, err := f.owner.App(ctx, app); err == nil {
			t.Errorf("%s is an app", app)
		}
	}
	after, err := f.srv.Service().Status(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Warnings) != len(before.Warnings) || len(after.Apps) != len(before.Apps) {
		t.Errorf("status: %d warnings and %d apps, were %d and %d", len(after.Warnings), len(after.Apps), len(before.Warnings), len(before.Apps))
	}
	items, err := f.srv.Service().Checklist(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Title == "Deploy your first app" && it.Done {
			t.Error("an app with only a secret makes the first deploy done")
		}
	}
}

// It keeps its secrets through a rename. A move is for a deployed app.
func TestUndeployedAppRenamed(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	undeployed(t, f, "shop")
	if _, err := f.owner.RenameApp(ctx, "shop", "store"); err != nil {
		t.Fatal(err)
	}
	apps, err := f.owner.Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if at := slices.IndexFunc(apps, func(a AppSummary) bool { return a.Name == "store" && a.Status == StatusNone }); at < 0 ||
		slices.ContainsFunc(apps, func(a AppSummary) bool { return a.Name == "shop" }) {
		t.Errorf("apps after the rename = %+v", apps)
	}
	if ss, err := f.srv.Service().ListSecrets(ctx, OwnerActor(org, SourceCLI), "store"); err != nil || len(ss) != 1 {
		t.Errorf("its secrets after the rename = %v, %v", ss, err)
	}

	r := newMoveRig(t, nil)
	if _, err := r.svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "shop", "API_KEY", "v4lue-to-move"); err != nil {
		t.Fatal(err)
	}
	// A move carries a deployed app's hosts and backups: this one has none,
	// and is refused in words, with nothing changed.
	_, err = r.svc.PlanMove(ctx, r.op, "shop", MoveRequest{To: "acme", Name: "shop"})
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "never deployed") {
		t.Errorf("the plan of its move = %v, want a refusal", err)
	}
	if apps, err := r.svc.Apps(ctx, OwnerActor(org, SourceCLI)); err != nil || !slices.ContainsFunc(apps, func(a AppSummary) bool { return a.Name == "shop" }) {
		t.Errorf("apps after the refused move = %+v, %v", apps, err)
	}
}

// A member of one app sees a not deployed one only if it is theirs.
func TestUndeployedAppScoped(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	undeployed(t, f, "shop")
	undeployed(t, f, "blog")
	a := appActor(org, "vera", RoleViewer, appIDOf(t, f.st, org, "shop"))
	apps, err := f.srv.Service().Apps(ctx, a)
	if err != nil || len(apps) != 1 || apps[0].Name != "shop" {
		t.Errorf("apps = %+v, %v, want shop alone", apps, err)
	}
	if never, err := f.srv.Service().UndeployedApps(ctx, a); err != nil || !slices.Equal(never, []string{"shop"}) {
		t.Errorf("never deployed: %v, %v, want shop alone", never, err)
	}
	_, unknown := f.srv.Service().App(ctx, a, "nosuch")
	_, other := f.srv.Service().App(ctx, a, "blog")
	var u, o *ServiceError
	if !errors.As(unknown, &u) || !errors.As(other, &o) || u.Kind != KindNotFound || o.Kind != KindNotFound {
		t.Errorf("blog answers %v, an unknown app %v", other, unknown)
	}
}

// Making an app is one step: of several requests for one new name at the
// same moment one makes it, the others are refused, and the secret is the
// one of the request that was told it worked.
func TestMakeAppAtTheSameMoment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	const n = 8
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = svc.MakeApp(ctx, owner, "shop", "API_KEY", fmt.Sprint("v4lue-", i))
		}()
	}
	close(start)
	wg.Wait()
	made := -1
	for i, err := range errs {
		switch {
		case err == nil && made >= 0:
			t.Errorf("requests %d and %d both made the app", made, i)
		case err == nil:
			made = i
		case kindOf(err) != KindConflict || strings.Contains(err.Error(), "v4lue"):
			t.Errorf("request %d: %v, want a conflict without the value", i, err)
		}
	}
	if made < 0 {
		t.Fatal("no request made the app")
	}
	if v, err := f.vault.Resolve(ctx, allApps(f.st, org), "shop", "API_KEY"); err != nil || v != fmt.Sprint("v4lue-", made) {
		t.Errorf("the secret is %q, %v; request %d was told it worked", v, err, made)
	}
}

// What has the name already keeps it and its secrets: an app with a secret,
// one set between the request's checks and its write, and a deployed one.
func TestMakeAppNeverReplaces(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	undeployed(t, f, "shop")
	deployGalerie(t, f)
	onHeld(t, f, heldTx, 1, func() {
		if err := f.vault.Set(ctx, allApps(f.st, org), "blog", "OTHER", "v4lue-first", "dana"); err != nil {
			t.Fatal(err)
		}
	})
	for _, app := range []string{"blog", "shop", "galerie"} {
		err := svc.MakeApp(ctx, owner, app, "API_KEY", "v4lue-late")
		if kindOf(err) != KindConflict || !strings.Contains(err.Error(), app) {
			t.Errorf("%s: %v, want a conflict naming it", app, err)
		}
	}
	if v, err := f.vault.Resolve(ctx, allApps(f.st, org), "shop", "API_KEY"); err != nil || v != "v4lue-of-shop" {
		t.Errorf("shop's secret = %q, %v", v, err)
	}
	// Over the API, and for names that are no app's.
	if err := f.owner.MakeApp(ctx, "wiki", "API_KEY", "v4lue"); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.MakeApp(ctx, "wiki", "API_KEY", "v4lue-2"); kindOfHTTP(err) != 409 {
		t.Errorf("wiki again: %v, want 409", err)
	}
	for _, app := range []string{"_platform", "", "Not An App"} {
		if err := svc.MakeApp(ctx, owner, app, "API_KEY", "v"); kindOf(err) != KindInvalid {
			t.Errorf("MakeApp(%q) = %v, want invalid", app, err)
		}
	}
}

// A secret set while its app is renamed or removed doesn't make the app
// again under the freed name.
func TestSetSecretAfterTheAppIsGone(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	for name, set := range map[string]func() error{
		"secret": func() error { _, err := svc.SetSecret(ctx, owner, "shop", "LATE", "v4lue"); return err },
		"env":    func() error { return svc.SetEnv(ctx, owner, "shop", "web.MODE", "x") },
	} {
		// The second time shop is the first one's former name: made on purpose.
		if err := svc.MakeApp(ctx, owner, "shop", "API_KEY", "v4lue-of-shop"); err != nil {
			t.Fatal(err)
		}
		onHeld(t, f, heldTx, 1, func() {
			if _, err := store.Unscoped(f.st, "test: a rename commits meanwhile").ExecContext(ctx,
				`UPDATE apps SET name=? WHERE org_id=? AND name='shop'`, "gone-"+name, org); err != nil {
				t.Fatal(err)
			}
		})
		if err := set(); kindOf(err) != KindNotFound {
			t.Errorf("%s: %v, want not found", name, err)
		}
		if _, err := allApps(f.st, org).AppIDByName(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: shop is there again: %v", name, err)
		}
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM secrets WHERE app='shop'`); err != nil {
			t.Fatal(err)
		}
	}
}

// What needs a deploy says so of an app that is listed. To who may not see the
// app it is an unknown one.
func TestUndeployedAppSaysSo(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	undeployed(t, f, "shop")
	undeployed(t, f, "blog")
	ask := map[string]func(a Actor, app string) error{
		"Env":          func(a Actor, app string) error { _, err := svc.Env(ctx, a, app); return err },
		"PlanRedeploy": func(a Actor, app string) error { _, err := svc.PlanRedeploy(ctx, a, app, ""); return err },
		"Redeploy":     func(a Actor, app string) error { _, err := svc.Redeploy(ctx, a, app, RedeployRequest{}); return err },
		"RunJob":       func(a Actor, app string) error { _, err := svc.RunJob(ctx, a, app, "nightly"); return err },
		"StartRun": func(a Actor, app string) error {
			_, err := svc.StartRun(ctx, a, app, RunRequest{Service: "web", Command: []string{"true"}})
			return err
		},
		"Import": func(a Actor, app string) error {
			_, err := svc.Import(ctx, a, app, "db", ImportRequest{Kind: "postgres", FromBackup: "b2"})
			return err
		},
		"CopyOut": func(a Actor, app string) error {
			return svc.CopyOut(ctx, a, app, "media", "x", 1, io.Discard, func(string) {})
		},
	}
	owner := OwnerActor(org, SourceCLI)
	one := boundActor(t, f, "ann", store.RoleBinding{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, org, "shop")})
	for name, call := range ask {
		for _, a := range []Actor{owner, one} {
			err := call(a, "shop")
			var se *ServiceError
			if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, `app "shop" was never deployed`) {
				t.Errorf("%s of shop by %s: %v", name, a.Name, err)
			}
		}
		other, unknown := call(one, "blog"), call(one, "nosuch")
		var o, u *ServiceError
		if !errors.As(other, &o) || !errors.As(unknown, &u) || o.Kind != KindNotFound || u.Kind != KindNotFound ||
			strings.ReplaceAll(o.Message, "blog", "nosuch") != u.Message {
			t.Errorf("%s of another's app: %v, of an unknown one: %v", name, other, unknown)
		}
		if err := call(owner, "nosuch"); !errors.As(err, &u) || u.Kind != KindNotFound {
			t.Errorf("%s of an unknown app by the owner: %v", name, err)
		}
	}
	_, err := svc.PlanDomainChange(ctx, OwnerActor(org, "test"), "shop", "web", "shop.example.net")
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "never deployed") {
		t.Errorf("a domain's change: %v", err)
	}
}
