package api

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func healthyGalerie(t *testing.T, f *fixture, gen int64) Report {
	p := appPrefix(t, f.st, org, "galerie")
	return Report{Generation: gen, Containers: []ContainerState{
		{Name: p + "api", State: "running", Health: "healthy"},
		{Name: p + "web", State: "running"},
		{Name: p + "caddy", State: "running"},
		{Name: p + "db", State: "running", Health: "healthy"},
	}}
}

func TestAppsAndApp(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	// The fixture stores galerie's secret before its first deploy, without
	// the app's row, which setting one over the API makes.
	if err := f.owner.SetSecret(ctx, "galerie", "SESSION_SECRET", sessionSecret); err != nil {
		t.Fatal(err)
	}
	if apps, err := f.owner.Apps(ctx); err != nil || len(apps) != 1 || apps[0].Status != StatusNone {
		t.Fatalf("before the first deploy: %+v, %v", apps, err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	apps, err := f.owner.Apps(ctx)
	if err != nil || len(apps) != 1 {
		t.Fatalf("apps = %+v, %v", apps, err)
	}
	if a := apps[0]; a.Name != "galerie" || a.Status != "deploying" || a.Node != "box" ||
		a.LatestDeployment == nil || len(a.Domains) != 1 || a.Domains[0] != "galerie.example.net" {
		t.Errorf("deploying app = %+v", a)
	}

	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, healthyGalerie(t, f, a.Generation)); err != nil {
		t.Fatal(err)
	}
	apps, err = f.owner.Apps(ctx)
	if err != nil || apps[0].Status != "running" {
		t.Fatalf("apps after a healthy report = %+v, %v", apps, err)
	}

	d, err := f.owner.App(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != "running" || d.SpecVersion != 1 || len(d.Containers) != 4 || len(d.Deployments) != 1 {
		t.Fatalf("detail = %+v", d)
	}
	for _, c := range d.Containers {
		if c.Node != "box" || c.State != "running" {
			t.Errorf("container = %+v", c)
		}
	}
	if len(d.Resources) != 2 || d.Resources[0] != "db" || d.Resources[1] != "media" {
		t.Errorf("resources = %v", d.Resources)
	}
	if len(d.LogResources) != 1 || d.LogResources[0] != "db" { // media is a volume: no container
		t.Errorf("log resources = %v", d.LogResources)
	}
	fields := map[string]SpecField{}
	for _, sf := range d.Spec {
		fields[sf.Path] = sf
		if sf.Explain == "" {
			t.Errorf("%s has no explanation", sf.Path)
		}
	}
	if sf := fields["services.api.size"]; sf.Value != "small" || !strings.Contains(sf.Explain, "size") {
		t.Errorf("services.api.size = %+v", sf)
	}
	if sf := fields["resources.db.backup.schedule"]; sf.Value != "0 3 * * *" {
		t.Errorf("schedule = %+v", sf)
	}

	// A container that stops makes the app degraded; an unlisted node
	// makes it unknown.
	rep := healthyGalerie(t, f, a.Generation)
	rep.Containers[1].State = "exited"
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	if apps, _ = f.owner.Apps(ctx); apps[0].Status != "degraded" {
		t.Errorf("status with an exited container = %q", apps[0].Status)
	}
	noSecretsIn(t, f, d, apps)
}

func TestDeploymentsLimit(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		spec := strings.Replace(blogSpec, "1.27", "1.2"+string(rune('7'+i)), 1)
		if _, err := f.owner.Deploy(ctx, "blog", spec, nil); err != nil {
			t.Fatal(err)
		}
	}
	all, err := f.owner.Deployments(ctx, "blog", 0)
	if err != nil || len(all) != 3 {
		t.Fatalf("default = %d, %v", len(all), err)
	}
	if all[0].SpecVersion != 3 {
		t.Errorf("newest first: %+v", all[0])
	}
	two, err := f.owner.Deployments(ctx, "blog", 2)
	if err != nil || len(two) != 2 {
		t.Fatalf("limit 2 = %d, %v", len(two), err)
	}
	svc := f.srv.Service()
	if _, err := svc.Deployments(ctx, OwnerActor(org, SourceCLI), "blog", -1); kindOf(err) != KindInvalid {
		t.Errorf("negative limit = %v", err)
	}
	if ds, err := svc.Deployments(ctx, OwnerActor(org, SourceCLI), "blog", 1000); err != nil || len(ds) != 3 {
		t.Errorf("over the cap = %d, %v", len(ds), err)
	}
	var e *Error
	if _, err := f.owner.Deployments(ctx, "blog", -3); !errors.As(err, &e) || e.Status != 400 {
		t.Errorf("limit -3 over HTTP = %v", err)
	}
}

func TestSecretsListNamesOnly(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	ss, err := f.owner.Secrets(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range ss {
		if s.Name == "SESSION_SECRET" {
			found = true
			if s.UpdatedAt.IsZero() {
				t.Errorf("no time: %+v", s)
			}
		}
	}
	if !found {
		t.Fatalf("secrets = %+v", ss)
	}
	noSecretsIn(t, f, ss)

	if err := f.owner.SetSecret(ctx, "_platform", "TUNNEL_TOKEN", "tunnel-value-xyz"); err != nil {
		t.Fatal(err)
	}
	ps, err := f.owner.Secrets(ctx, "_platform")
	if err != nil {
		t.Fatal(err)
	}
	if b := toJSON(t, ps); !strings.Contains(b, "TUNNEL_TOKEN") || strings.Contains(b, "tunnel-value-xyz") {
		t.Errorf("platform secrets = %s", b)
	}
}

func TestUnknownApp404(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	_, err1 := f.owner.App(ctx, "nope")
	_, err2 := f.owner.Deployments(ctx, "nope", 0)
	_, err3 := f.owner.Secrets(ctx, "nope")
	for _, err := range []error{err1, err2, err3} {
		var e *Error
		if !errors.As(err, &e) || e.Status != 404 || !strings.Contains(e.Message, "nope") {
			t.Errorf("err = %v", err)
		}
	}
	if _, err := f.srv.Service().App(ctx, OwnerActor("other", SourceCLI), "nope"); kindOf(err) != KindNotFound {
		t.Errorf("service err = %v", err)
	}
}

func TestAppsAreOrgScoped(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	if apps, err := svc.Apps(ctx, OwnerActor("other", SourceCLI)); err != nil || len(apps) != 0 {
		t.Errorf("other org apps = %v, %v", apps, err)
	}
	if _, err := svc.App(ctx, OwnerActor("other", SourceCLI), "galerie"); kindOf(err) != KindNotFound {
		t.Errorf("other org app = %v", err)
	}
	if ss, err := svc.ListSecrets(ctx, OwnerActor("other", SourceCLI), "galerie"); err == nil || len(ss) != 0 {
		t.Errorf("other org secrets = %v, %v", ss, err)
	}
}

func TestDeriveAppStatus(t *testing.T) {
	done := &Deployment{State: DeployDone}
	for _, c := range []struct {
		name string
		d    *Deployment
		st   AppContainers
		want string
	}{
		{"never deployed", nil, AppContainers{}, StatusNone},
		{"rolling out", &Deployment{State: DeployRunning}, AppContainers{}, StatusDeploying},
		{"failed", &Deployment{State: DeployFailed}, AppContainers{}, StatusFailed},
		{"node offline", done, AppContainers{Unknown: true, ContainerCounts: ContainerCounts{Running: 2}}, StatusUnknown},
		{"one failed", done, AppContainers{ContainerCounts: ContainerCounts{Running: 2, Failed: 1}}, StatusDegraded},
		{"restarting", done, AppContainers{ContainerCounts: ContainerCounts{Running: 2, Restarting: 1}}, StatusDegraded},
		{"no containers reported yet", done, AppContainers{}, StatusUnknown},
		{"one failed and none running", done, AppContainers{ContainerCounts: ContainerCounts{Failed: 1}}, StatusDegraded},
		{"all run", done, AppContainers{ContainerCounts: ContainerCounts{Running: 3}}, StatusRunning},
	} {
		if got := DeriveAppStatus(c.d, c.st); got != c.want {
			t.Errorf("%s = %q, want %q", c.name, got, c.want)
		}
	}
}
