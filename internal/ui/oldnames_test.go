package ui

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// renamedFixture has storefront deployed and renamed to shop.
func renamedFixture(t *testing.T) (*secretsFixture, api.Actor) {
	t.Helper()
	f := newSecretsFixture(t)
	ctx, owner := context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI)
	if _, err := f.svc.Deploy(ctx, owner, "storefront", api.DeployRequest{Spec: oldNameSpec("storefront")}); err != nil {
		t.Fatal(err)
	}
	markDeployed(t, f, "storefront")
	if _, err := f.svc.RenameApp(ctx, owner, "storefront", api.RenameRequest{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	return f, owner
}

func oldNameSpec(name string) string {
	return "name: " + name + "\nservices:\n  site:\n    image: nginx:1.27\n"
}

// Every page and action of an app answers its former name with its name now,
// those on the organisation (rename, move) too, and changes nothing.
func TestOldNamePages(t *testing.T) {
	f, owner := renamedFixture(t)
	n := 0
	for _, rt := range routes {
		if !strings.Contains(rt.Pattern, "{app}") {
			continue
		}
		n++
		path := strings.NewReplacer("{app}", "storefront", "{id}", "r-1", "{resource}", "db", "{volume}", "media", "{job}", "nightly").Replace(rt.Pattern)
		var code int
		var b string
		if rt.Method == http.MethodGet {
			res := f.get(t, f.client, path, nil)
			code, b = res.StatusCode, body(t, res)
		} else {
			res := f.post(t, path, url.Values{"name": {"x"}, "spec": {oldNameSpec("storefront")}})
			code, b = res.StatusCode, body(t, res)
		}
		if code != http.StatusNotFound || !strings.Contains(b, `"storefront" was renamed to "shop" on `) {
			t.Errorf("%s %s = %d %.200s", rt.Method, path, code, b)
		}
	}
	if n < 20 {
		t.Errorf("only %d routes with {app}", n)
	}
	if as, err := f.svc.Apps(context.Background(), owner); err != nil || strings.Contains(strings.Join(appNames(as), " "), "storefront") {
		t.Errorf("apps %v, %v", appNames(as), err)
	}
}

// The Apps page's Deploy under a former name offers no confirmation until a
// second app is asked for; the preview says that it makes one.
func TestDeployDialogUnderAnOldName(t *testing.T) {
	f, owner := renamedFixture(t)
	form := url.Values{"spec": {oldNameSpec("storefront")}}
	b := body(t, f.post(t, "/deploy", form))
	if !strings.Contains(b, "&#34;storefront&#34; was renamed to &#34;shop&#34; on ") || !strings.Contains(b, `name="new_app"`) || previewConfirm(b) != "" {
		t.Fatal("the preview under a former name does not say so, or offers to deploy it")
	}
	form.Set("new_app", "yes")
	b = body(t, f.post(t, "/deploy", form))
	digest := previewConfirm(b)
	if digest == "" || !strings.Contains(b, "This makes a new app, storefront.") {
		t.Fatal("the preview of a second app does not say what it makes, or offers no confirmation")
	}
	// The box unticked after the preview: previewed again, nothing made.
	body(t, f.post(t, "/deploy", url.Values{"spec": form["spec"], "confirm": {digest}}))
	if _, err := f.svc.App(context.Background(), owner, "storefront"); err == nil {
		t.Fatal("a second app was made without the box ticked")
	}
	form.Set("confirm", digest)
	if res := f.post(t, "/deploy", form); !strings.Contains(body(t, res), "Deploying as ") {
		t.Errorf("deploy: %d", res.StatusCode)
	}
	// A name nobody had: no question, but the preview says it too.
	b = body(t, f.post(t, "/deploy", url.Values{"spec": {oldNameSpec("fresh")}}))
	if !strings.Contains(b, "This makes a new app, fresh.") || strings.Contains(b, `name="new_app"`) || previewConfirm(b) == "" {
		t.Error("the preview of a new app")
	}
}

// Removing an app by its former name removes nothing, confirmed or not, and
// the page names the app now. What a refused first deploy left under that
// name is asked about and removed, and the app stays.
func TestRemoveUnderAnOldName(t *testing.T) {
	f, owner := renamedFixture(t)
	const path = "/apps/storefront/remove"
	for what, res := range map[string]*http.Response{
		"the question": f.get(t, f.client, path, nil),
		"unconfirmed":  f.post(t, path, url.Values{"plan": {"sha256:0"}}),
		"confirmed":    f.post(t, path, url.Values{"plan": {"sha256:0"}, "confirm": {"yes"}}),
	} {
		if b := body(t, res); res.StatusCode != http.StatusNotFound || !strings.Contains(b, `"storefront" was renamed to "shop" on `) {
			t.Errorf("%s = %d %.200s", what, res.StatusCode, b)
		}
	}
	if _, err := f.svc.App(context.Background(), owner, "shop"); err != nil {
		t.Fatalf("shop: %v", err)
	}
	if _, err := allApps(f.st, fixtureOrg).EnsureApp(context.Background(), "storefront"); err != nil {
		t.Fatal(err)
	}
	if res := f.get(t, f.client, path, nil); res.StatusCode != http.StatusOK || !strings.Contains(body(t, res), `action="/apps/storefront/remove"`) {
		t.Errorf("the question about what is left = %d", res.StatusCode)
	}
	plan, err := f.svc.PlanRemoveApp(context.Background(), owner, "storefront")
	if err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, path, url.Values{"plan": {plan.Digest}, "confirm": {"yes"}}); res.StatusCode >= 400 {
		t.Errorf("removing what is left = %d %.200s", res.StatusCode, body(t, res))
	}
	apps, err := f.svc.Apps(context.Background(), owner)
	if got := appNames(apps); err != nil || !slices.Contains(got, "shop") || slices.Contains(got, "storefront") {
		t.Errorf("apps %v, %v", got, err)
	}
}

// The app's page says that its project may still have the old name, until a
// spec is deployed under the new one.
func TestAppPageSaysTheOldName(t *testing.T) {
	f, owner := renamedFixture(t)
	const says = "This app was called storefront until "
	if !strings.Contains(getPage(t, f, "/apps/shop"), says) {
		t.Error("the page of a renamed app does not say so")
	}
	if _, err := f.svc.Deploy(context.Background(), owner, "shop", api.DeployRequest{Spec: oldNameSpec("shop")}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(getPage(t, f, "/apps/shop"), says) {
		t.Error("the page still says so after a deploy under the new name")
	}
	// An app that takes the former name is warned of the other's project.
	ctx := context.Background()
	if _, err := f.svc.Deploy(ctx, owner, "blog", api.DeployRequest{Spec: oldNameSpec("blog")}); err != nil {
		t.Fatal(err)
	}
	markDeployed(t, f, "blog")
	if _, err := f.svc.RenameApp(ctx, owner, "blog", api.RenameRequest{Name: "storefront"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(getPage(t, f, "/apps/storefront"), "storefront&#34; was another app&#39;s name before: &#34;shop&#34;") {
		t.Error("the page does not warn that the name was another app's")
	}
}
