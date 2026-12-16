package api

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// undeployed sets a first secret for the app called name, which has never
// been deployed.
func undeployed(t *testing.T, f *fixture, name string) {
	t.Helper()
	if err := f.srv.Service().SetSecret(context.Background(), OwnerActor(org, SourceCLI), name, "API_KEY", "v4lue-of-"+name); err != nil {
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
	if err := r.svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "shop", "API_KEY", "v4lue-to-move"); err != nil {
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
	_, unknown := f.srv.Service().App(ctx, a, "nosuch")
	_, other := f.srv.Service().App(ctx, a, "blog")
	var u, o *ServiceError
	if !errors.As(unknown, &u) || !errors.As(other, &o) || u.Kind != KindNotFound || o.Kind != KindNotFound {
		t.Errorf("blog answers %v, an unknown app %v", other, unknown)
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
	_, err := svc.PlanDomainChange(ctx, org, "shop", "web", "shop.example.net")
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "never deployed") {
		t.Errorf("a domain's change: %v", err)
	}
}
