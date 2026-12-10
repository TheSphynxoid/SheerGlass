package ui

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// Review Focus 2: the Overview asks for, and renders, the metrics series of
// the caller's apps alone. With galerie and blog deployed and telemetry on,
// a member bound on blog alone gets blog's row and series only; the owner
// gets both.
func TestOverviewMetricsOnlyForScopedApps(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	overviewNode(t, f)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	if _, err := f.svc.Deploy(ctx, owner, "blog", api.DeployRequest{
		Spec: "name: blog\nservices:\n  site:\n    image: nginx:1.27\n"}); err != nil {
		t.Fatal(err)
	}
	vals, _ := fakeMetrics(t)
	saveSettings(t, f, vals)

	var mu sync.Mutex
	var asked []string
	f.ui.series = func(_ context.Context, _ api.Actor, app string, _ time.Duration) (api.Series, error) {
		mu.Lock()
		asked = append(asked, app)
		mu.Unlock()
		return api.Series{App: app, Times: []int64{1, 2}, CPU: map[string]telemetry.Values{"site": {1, 2}},
			Memory: map[string]telemetry.Values{"site": {1e9, 2e9}}}, nil
	}

	apps, err := allApps(f.st, fixtureOrg).Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blogID := ""
	for _, a := range apps {
		if a.Name == "blog" {
			blogID = a.ID
		}
	}
	if blogID == "" {
		t.Fatal("no blog app row")
	}
	dee := api.Actor{Org: fixtureOrg, Name: "dee", Account: "acct-dee", Source: api.SourceUI,
		Access: authz.Principal{Org: fixtureOrg, Account: "acct-dee", Bindings: []authz.Binding{
			{Role: api.RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: blogID}}}}}

	rows := func(a api.Actor) (names []string, withSeries []string) {
		t.Helper()
		b, err := f.ui.overviewBody(ctx, a, "csrf")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range b.Apps {
			names = append(names, r.Name)
			if r.CPU != nil || r.Memory != "—" {
				withSeries = append(withSeries, r.Name)
			}
		}
		return names, withSeries
	}
	names, rendered := rows(dee)
	if !slices.Equal(names, []string{"blog"}) || !slices.Equal(rendered, []string{"blog"}) {
		t.Errorf("dee's overview rows %v, with series %v; want blog alone", names, rendered)
	}
	mu.Lock()
	if !slices.Equal(asked, []string{"blog"}) {
		t.Errorf("dee's overview asked for series of %v, want [blog]", asked)
	}
	mu.Unlock()

	names, rendered = rows(owner)
	if !slices.Equal(names, []string{"blog", "galerie"}) || !slices.Equal(rendered, []string{"blog", "galerie"}) {
		t.Errorf("the owner's overview rows %v, with series %v", names, rendered)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(asked, "galerie") {
		t.Errorf("the owner's overview asked only for %v", asked)
	}
}
