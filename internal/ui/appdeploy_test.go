package ui

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// galerieImages are the images the fixture deploys galerie with.
const galerieImages = "api=ghcr.io/x/galerie-api@sha256:aaa\nweb=ghcr.io/x/galerie-web@sha256:bbb\ncaddy=ghcr.io/x/galerie-caddy@sha256:ccc"

// The app page deploys a pasted spec in two steps: the preview shows each
// service's image now and after and changes nothing; its confirmation
// deploys what it showed; a spec edited after the preview is previewed
// again, not deployed. A viewer is offered nothing and refused.
func TestDeployNewSpecFromAppPage(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	spec, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if b := getPage(t, f, "/apps/galerie"); !strings.Contains(b, `id="deploy-spec"`) || !strings.Contains(b, `action="/apps/galerie/deploy"`) {
		t.Fatal("the owner is not offered Deploy a new spec")
	}
	markDeployed(t, f, "galerie")
	before, err := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", 10)
	if err != nil {
		t.Fatal(err)
	}
	images := strings.Replace(galerieImages, "sha256:bbb", "sha256:ddd", 1)
	res := f.post(t, "/apps/galerie/deploy", url.Values{"spec": {string(spec)}, "images": {images}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "data-deploy-changes") ||
		!strings.Contains(b, "ghcr.io/x/galerie-web@sha256:bbb") || !strings.Contains(b, "ghcr.io/x/galerie-web@sha256:ddd") {
		t.Fatalf("preview: %d", res.StatusCode)
	}
	digest := previewConfirm(b)
	if digest == "" {
		t.Fatal("the preview offers no confirmation")
	}
	if ds, _ := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", 10); len(ds) != len(before) {
		t.Fatal("the preview deployed")
	}
	// Edited after the preview: previewed again, nothing deployed.
	res = f.post(t, "/apps/galerie/deploy", url.Values{"spec": {string(spec)}, "images": {galerieImages}, "confirm": {digest}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "changed since the preview") {
		t.Errorf("an edited spec: %d", res.StatusCode)
	}
	if ds, _ := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", 10); len(ds) != len(before) {
		t.Fatal("an edited spec was deployed")
	}
	res = f.post(t, "/apps/galerie/deploy", url.Values{"spec": {string(spec)}, "images": {images}, "confirm": {digest}})
	b = body(t, res)
	ds, err := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", 10)
	if err != nil || len(ds) != len(before)+1 {
		t.Fatalf("deployments after the confirmation: %d, %v", len(ds), err)
	}
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "Deploying as "+ds[0].ID+".") {
		t.Errorf("deploy: %d", res.StatusCode)
	}
	if ds[0].Images["web"] != "ghcr.io/x/galerie-web@sha256:ddd" {
		t.Errorf("deployed images = %v", ds[0].Images)
	}
	// Another app's spec on this app's page: the preview says so and
	// offers no confirmation.
	res = f.post(t, "/apps/galerie/deploy", url.Values{"spec": {"name: shop\nservices:\n  site:\n    image: nginx:1.27\n"}})
	if b := body(t, res); !strings.Contains(b, html.EscapeString(`the spec's name is "shop", not "galerie"`)) || strings.Contains(b, `id="deploy-spec-confirm"`) {
		t.Error("a spec of another app is offered for deploying")
	}

	vera := f.account(t, "vera", api.RoleViewer)
	f.signInAs(t, vera)
	if b := getPage(t, f, "/apps/galerie"); strings.Contains(b, `id="deploy-spec"`) || strings.Contains(b, `id="app-run"`) {
		t.Error("a viewer is offered Deploy or Run")
	}
	if res := f.post(t, "/apps/galerie/deploy", url.Values{"spec": {string(spec)}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer deploy: %d, want 403", res.StatusCode)
	}
}

// markDeployed marks app's latest deployment finished, as a node's report
// does: what it deployed is what runs.
func markDeployed(t *testing.T, f *secretsFixture, app string) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(f.st, fixtureOrg).Deployments(ctx, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments of %s: %v %v", app, deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = api.DeployDone, time.Now()
	if err := allApps(f.st, fixtureOrg).PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
}

// previewConfirm is the confirmation a preview page offers ("" for none).
func previewConfirm(page string) string {
	if m := deployConfirmRe.FindStringSubmatch(page); m != nil {
		return m[1]
	}
	return ""
}

// The preview's "Now" is what runs: a service's image line as deployed,
// not only built images. A major Postgres bump shows both versions, a
// dropped service shows as removed with the domain it stops serving, and
// a deploy since the preview (what runs changed) voids its confirmation.
func TestDeployPreviewShowsLiveImagesAndRemovals(t *testing.T) {
	f, _ := domainsCFFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	const before = "name: shop\nservices:\n  db:\n    image: postgres:16\n  site:\n    image: nginx:1.27\n    expose:\n      port: 80\n      domain: shop.example.net\n"
	if _, err := f.svc.Deploy(ctx, owner, "shop", api.DeployRequest{Spec: before}); err != nil {
		t.Fatal(err)
	}
	markDeployed(t, f, "shop")
	const after = "name: shop\nservices:\n  db:\n    image: postgres:17\n"
	res := f.post(t, "/apps/shop/deploy", url.Values{"spec": {after}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d", res.StatusCode)
	}
	db := regexp.MustCompile(`(?s)<tr data-change="changed"><td><b>db</b></td><td><code>postgres:16</code></td><td><code>postgres:17</code>`)
	if !db.MatchString(b) {
		t.Error("the preview does not show db going from postgres:16 to postgres:17")
	}
	site := regexp.MustCompile(`(?s)<tr data-change="removed"><td><b>site</b></td><td><code>nginx:1.27</code></td><td>.*?shop.example.net`)
	if !site.MatchString(b) {
		t.Error("the preview does not show site removed with its domain")
	}
	digest := previewConfirm(b)
	if digest == "" {
		t.Fatal("no confirmation")
	}
	// What runs changes after the preview: its confirmation deploys nothing.
	if _, err := f.svc.Deploy(ctx, owner, "shop", api.DeployRequest{Spec: strings.Replace(before, "postgres:16", "postgres:16.4", 1)}); err != nil {
		t.Fatal(err)
	}
	markDeployed(t, f, "shop")
	n, _ := f.svc.Deployments(ctx, owner, "shop", 10)
	res = f.post(t, "/apps/shop/deploy", url.Values{"spec": {after}, "confirm": {digest}})
	if b := body(t, res); !strings.Contains(b, "changed since the preview") || !strings.Contains(b, "postgres:16.4") {
		t.Error("a preview made before another deploy was confirmed")
	}
	if ds, _ := f.svc.Deployments(ctx, owner, "shop", 10); len(ds) != len(n) {
		t.Error("a stale confirmation deployed")
	}
}

// What isn't an image reference is said before the deploy is confirmed, and
// what runs already is no problem.
func TestDeployPreviewRefusesNoImage(t *testing.T) {
	const said = "good/y:2. Nothing else changes."
	f := deployForm{spec: "name: shop\nservices:\n  site:\n    image: \"" + said + "\"\n"}
	if got := deployPreview("shop", f, liveApp{}).Problems; len(got) != 1 || !strings.Contains(got[0], "the image of site is not an image reference") {
		t.Errorf("problems = %q", got)
	}
	if got := deployPreview("shop", f, liveApp{images: map[string]string{"site": said}}).Problems; len(got) != 0 {
		t.Errorf("what runs now is a problem: %q", got)
	}
}

// The Apps page deploys a new app from its spec: previewed, then created
// and deployed, landing on its Deployments section.
func TestDeployNewAppFromAppsPage(t *testing.T) {
	f := newSecretsFixture(t)
	if b := getPage(t, f, "/apps"); !strings.Contains(b, `action="/deploy"`) {
		t.Fatal("the Apps page offers no Deploy a spec")
	}
	const spec = "name: shop\nservices:\n  site:\n    image: nginx:1.27\n"
	res := f.post(t, "/deploy", url.Values{"spec": {spec}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "nginx:1.27") || !strings.Contains(b, "Deploy shop") {
		t.Fatalf("preview: %d", res.StatusCode)
	}
	// No name: nothing to deploy, and said why.
	res = f.post(t, "/deploy", url.Values{"spec": {"services:\n  site:\n    image: nginx:1.27\n"}})
	if b := body(t, res); !strings.Contains(b, "the spec has no name") || strings.Contains(b, `id="deploy-spec-confirm"`) {
		t.Error("a spec without a name is offered for deploying")
	}
	res = f.post(t, "/deploy", url.Values{"spec": {spec}, "confirm": {previewConfirm(b)}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "Deploying as ") {
		t.Fatalf("deploy: %d", res.StatusCode)
	}
	if _, err := f.svc.App(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "shop"); err != nil {
		t.Errorf("shop after the deploy: %v", err)
	}
}

// Run a command starts a one-off run and lands on its page (its id and its
// output); a refusal is shown under the title without the env's values.
func TestStartRunFromAppPage(t *testing.T) {
	f := newSecretsFixture(t)
	if b := getPage(t, f, "/apps/galerie"); !strings.Contains(b, `action="/apps/galerie/runs"`) {
		t.Fatal("the owner is not offered Run a command")
	}
	// No deployment has finished: the run names its image.
	res := f.post(t, "/apps/galerie/runs", url.Values{"service": {"web"}, "command": {"echo\nhello world"}, "env": {"GREETING=hi"},
		"image": {"ghcr.io/x/galerie-web@sha256:bbb"}})
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/apps/galerie/runs/rn-") {
		t.Fatalf("run: %d to %q: %s", res.StatusCode, loc, body(t, res))
	}
	id := strings.TrimPrefix(loc, "/apps/galerie/runs/")
	info, err := f.svc.RunInfo(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), id)
	if err != nil || info.Service != "web" || strings.Join(info.Command, "|") != "echo|hello world" || strings.Join(info.EnvNames, ",") != "GREETING" {
		t.Fatalf("the run = %+v, %v", info, err)
	}
	if b := getPage(t, f, loc); !strings.Contains(b, id) {
		t.Error("the run's page does not name it")
	}
	const value = "env-v4lue-n0t-echoed"
	res = f.post(t, "/apps/galerie/runs", url.Values{"service": {"nosuch"}, "command": {"true"}, "env": {"TOKEN=" + value}})
	if b := body(t, res); res.StatusCode != http.StatusNotFound || !strings.Contains(b, `id="app-notice"`) || strings.Contains(b, value) {
		t.Errorf("unknown service: %d", res.StatusCode)
	}
	res = f.post(t, "/apps/galerie/runs", url.Values{"service": {"web"}, "command": {"true"}, "env": {"not an env line"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad env line: %d, want 400", res.StatusCode)
	}
}

// Each resource's Import queues an import (here a restore from a target
// it is not backed up to is refused, and a pending one is answered with
// its id); the box's owner is offered a node's container for a database.
func TestImportFromResourcesSection(t *testing.T) {
	f := newSecretsFixture(t)
	b := getPage(t, f, "/apps/galerie/resources")
	if !strings.Contains(b, `action="/apps/galerie/resources/db/import"`) || !strings.Contains(b, `action="/apps/galerie/resources/media/import"`) {
		t.Fatal("the resources offer no Import")
	}
	if !strings.Contains(b, `<option value="container">`) || !strings.Contains(b, `<option value="path">`) {
		t.Error("the box's owner is not offered a node's container or path")
	}
	if !strings.Contains(b, `action="/apps/galerie/volumes/media/copy"`) || strings.Contains(b, `action="/apps/galerie/volumes/db/copy"`) {
		t.Error("Copy files out is not offered for the volume alone")
	}
	res := f.post(t, "/apps/galerie/resources/db/import", url.Values{"source": {"backup"}, "from_backup": {"nosuch"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unconfirmed: %d, want 400", res.StatusCode)
	}
	res = f.post(t, "/apps/galerie/resources/db/import", url.Values{"source": {"backup"}, "from_backup": {"nosuch"}, "confirm": {"yes"}})
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "not backed up to") {
		t.Errorf("a target db is not backed up to: %d", res.StatusCode)
	}
	res = f.post(t, "/apps/galerie/resources/db/import", url.Values{"source": {"container"}, "from_container": {"old-pg"},
		"database": {"galerie"}, "user": {"galerie"}, "confirm": {"yes"}})
	b = body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "Import im-") || !strings.Contains(b, "queued") {
		t.Fatalf("import from a container: %d", res.StatusCode)
	}
	if es := f.auditOf(t, "import.request"); len(es) != 1 {
		t.Errorf("import.request entries: %d", len(es))
	}
}

// Copy files out downloads what the node sends, named for the file, and
// audits volume.read; a refusal before the first byte is the section
// with it.
func TestCopyOutDownloads(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	nodes, err := f.svc.Nodes(ctx, fixtureOrg)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes: %v, %v", nodes, err)
	}
	node := api.NewClient(f.hs.URL, f.secretValues["node token"])
	type got struct {
		res  *http.Response
		body string
	}
	ch := make(chan got, 1)
	go func() {
		res := f.postForm(t, f.client, "/apps/galerie/volumes/media/copy", f.origin(), url.Values{"csrf": {f.csrf()}, "path": {"photos/a.jpg"}}, nil)
		b, _ := io.ReadAll(res.Body)
		ch <- got{res, string(b)}
	}()
	var c api.NodeCopy
	testwait.For(t, "the copy handed to the node", func() bool {
		nr, err := node.NodeRuns(ctx, nodes[0].ID, 0)
		if err != nil || len(nr.Copies) == 0 {
			return false
		}
		c = nr.Copies[0]
		return true
	})
	if err := node.AnswerCopy(ctx, nodes[0].ID, c.ID, api.CopyFile, strings.NewReader("jpeg bytes")); err != nil {
		t.Fatal(err)
	}
	g := <-ch
	if g.res.StatusCode != http.StatusOK || g.body != "jpeg bytes" ||
		g.res.Header.Get("Content-Disposition") != `attachment; filename="a.jpg"` {
		t.Fatalf("download: %d %q %q", g.res.StatusCode, g.res.Header.Get("Content-Disposition"), g.body)
	}
	if es := f.auditOf(t, "volume.read"); len(es) != 1 || es[0].Data["path"] != "photos/a.jpg" {
		t.Errorf("volume.read entries: %+v", es)
	}
	res := f.post(t, "/apps/galerie/volumes/media/copy", url.Values{"path": {"../etc"}})
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, `id="resources-notice"`) {
		t.Errorf("a path out of the volume: %d", res.StatusCode)
	}
}

func TestCopyName(t *testing.T) {
	for _, c := range []struct{ volume, path, kind, want string }{
		{"media", "photos/a.jpg", api.CopyFile, "a.jpg"},
		{"media", "", api.CopyTar, "media.tar"},
		{"media", "photos/2026", api.CopyTar, "media-photos-2026.tar"},
		{"media", `we"ird name.txt`, api.CopyFile, "we_ird_name.txt"},
		{"media", "..", api.CopyFile, "volume"},
	} {
		if got := copyName(c.volume, c.path, c.kind); got != c.want {
			t.Errorf("copyName(%q, %q, %q) = %q, want %q", c.volume, c.path, c.kind, got, c.want)
		}
	}
}
