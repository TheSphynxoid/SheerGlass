package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// deployTwice deploys galerie with old images, then with new ones.
func deployTwice(t *testing.T, f *fixture) (oldID, newID string, newImages map[string]string) {
	t.Helper()
	ctx := context.Background()
	oldID, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	newImages = map[string]string{
		"api":   "ghcr.io/x/galerie-api@sha256:a2",
		"web":   "ghcr.io/x/galerie-web@sha256:b2",
		"caddy": "ghcr.io/x/galerie-caddy@sha256:c2",
	}
	newID, err = f.owner.Deploy(ctx, "galerie", galerieSpec(t), newImages)
	if err != nil {
		t.Fatal(err)
	}
	return oldID, newID, newImages
}

func auditActions(t *testing.T, f *fixture, action string) []AuditEntry {
	t.Helper()
	r, err := f.owner.Audit(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var out []AuditEntry
	for _, e := range r.Entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func TestRedeployUsesOldImagesCurrentSpec(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, newID, _ := deployTwice(t, f)
	if err := f.owner.SetEnv(ctx, "galerie", "api.WARN_DAYS", "45"); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.DeploymentID == "" || res.DeploymentID == newID || res.DeploymentID == oldID {
		t.Errorf("deployment id = %q", res.DeploymentID)
	}
	if res.Plan.From != oldID || len(res.Plan.Changes) != 3 {
		t.Fatalf("plan = %+v", res.Plan)
	}
	for _, c := range res.Plan.Changes {
		if c.To != galerieImages[c.Service] || !strings.Contains(c.From, "@sha256:") || c.From == c.To {
			t.Errorf("change = %+v", c)
		}
	}
	ds, err := f.owner.Deployments(ctx, "galerie", 0)
	if err != nil {
		t.Fatal(err)
	}
	if ds[0].ID != res.DeploymentID || ds[0].SpecVersion != 3 {
		t.Errorf("newest = %+v", ds[0])
	}
	d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	for svc, img := range galerieImages {
		if d.Images[svc] != img {
			t.Errorf("image %s = %q, want %q", svc, d.Images[svc], img)
		}
	}
	env, err := f.owner.Env(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range env["api"] {
		if v.Name == "WARN_DAYS" && v.Value == "45" {
			found = true
		}
	}
	if !found {
		t.Errorf("override lost: %+v", env["api"])
	}
	starts := auditActions(t, f, "deploy.start")
	last := starts[len(starts)-1]
	if last.Data["redeploy_of"] != oldID {
		t.Errorf("deploy.start data = %v", last.Data)
	}
}

func TestRedeployIgnoresRemovedService(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	imgs := map[string]string{"site": "ghcr.io/x/site@sha256:111", "gone": "ghcr.io/x/gone@sha256:222"}
	oldSpec := blogSpec + "  gone:\n    image: nginx:1.27\n"
	oldID, err := f.owner.Deploy(ctx, "blog", oldSpec, imgs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, map[string]string{"site": "ghcr.io/x/site@sha256:333"}); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.Redeploy(ctx, "blog", RedeployRequest{DeploymentID: oldID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plan.Ignored) != 1 || res.Plan.Ignored[0] != "gone" {
		t.Errorf("ignored = %v", res.Plan.Ignored)
	}
	d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Images["gone"]; ok || d.Images["site"] != "ghcr.io/x/site@sha256:111" {
		t.Errorf("images = %v", d.Images)
	}
}

func TestRedeployKeepsImageForNewService(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, err := f.owner.Deploy(ctx, "blog", blogSpec, map[string]string{"site": "ghcr.io/x/site@sha256:111"})
	if err != nil {
		t.Fatal(err)
	}
	spec2 := blogSpec + "  extra:\n    image: nginx:1.27\n"
	if _, err := f.owner.Deploy(ctx, "blog", spec2, map[string]string{
		"site": "ghcr.io/x/site@sha256:222", "extra": "ghcr.io/x/extra@sha256:999"}); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.Redeploy(ctx, "blog", RedeployRequest{DeploymentID: oldID}, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Images["extra"] != "ghcr.io/x/extra@sha256:999" || d.Images["site"] != "ghcr.io/x/site@sha256:111" {
		t.Errorf("images = %v", d.Images)
	}
	for _, c := range res.Plan.Changes {
		if c.Service == "extra" {
			t.Errorf("extra changed: %+v", c)
		}
	}
}

func TestRedeployRefusesNeverDeployedService(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	// The latest spec gains a built service no deployment has an image for.
	spec2 := galerieSpec(t) + ""
	spec2 = strings.Replace(spec2, "\nresources:", "  worker:\n    build:\n      context: ./worker\n\nresources:", 1)
	if _, err := allApps(f.st, org).PutSpec(ctx, "galerie", []byte(spec2), "sha256:x"); err != nil {
		t.Fatal(err)
	}
	_, err = f.srv.Service().Redeploy(ctx, OwnerActor(org, ""), "galerie", RedeployRequest{DeploymentID: oldID})
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "worker") {
		t.Errorf("err = %v", err)
	}
}

func TestRedeployLatestReRuns(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	_, newID, newImages := deployTwice(t, f)
	res, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plan.Changes) != 0 || res.Plan.From != newID || res.DeploymentID == "" || res.DeploymentID == newID {
		t.Errorf("res = %+v", res)
	}
	d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	for svc, img := range newImages {
		if d.Images[svc] != img {
			t.Errorf("image %s = %q", svc, d.Images[svc])
		}
	}
}

func TestRedeployDryRunChangesNothing(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, _, _ := deployTwice(t, f)
	before, _ := f.owner.Deployments(ctx, "galerie", 0)
	starts := len(auditActions(t, f, "deploy.start"))
	res, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldID}, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.DeploymentID != "" || len(res.Plan.Changes) != 3 {
		t.Errorf("res = %+v", res)
	}
	after, _ := f.owner.Deployments(ctx, "galerie", 0)
	if len(after) != len(before) || len(auditActions(t, f, "deploy.start")) != starts {
		t.Errorf("dry run wrote: %d -> %d deployments", len(before), len(after))
	}
}

func TestRedeployUnknownDeployment404(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	deployTwice(t, f)
	_, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: "d-nope"}, false)
	wantStatus(t, err, http.StatusNotFound)
	_, err = f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: "d-nope"}, true)
	wantStatus(t, err, http.StatusNotFound)
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	ds, _ := f.owner.Deployments(ctx, "blog", 0)
	_, err = f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: ds[0].ID}, false)
	wantStatus(t, err, http.StatusNotFound)
}

func TestResetEnvAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.SetEnv(ctx, "galerie", "api.WARN_DAYS", "45"); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.ResetEnv(ctx, "galerie", "api.WARN_DAYS"); err != nil {
		t.Fatal(err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
	es := auditActions(t, f, "env.reset")
	if len(es) != 1 || es[0].Target != "galerie/api.WARN_DAYS" || es[0].Data["name"] != "WARN_DAYS" {
		t.Errorf("audit = %+v", es)
	}
}

func TestResetEnvMissing404(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f.owner.ResetEnv(ctx, "galerie", "api.WARN_DAYS"), http.StatusNotFound)
	wantStatus(t, f.owner.ResetEnv(ctx, "galerie", "nodot"), http.StatusBadRequest)
	if n := len(auditActions(t, f, "env.reset")); n != 0 {
		t.Errorf("%d env.reset entries", n)
	}
}

func TestRedeployDryRunParam(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, _, _ := deployTwice(t, f)
	count := func() int { ds, _ := f.owner.Deployments(ctx, "galerie", 0); return len(ds) }
	before, starts := count(), len(auditActions(t, f, "deploy.start"))
	post := func(q string) int {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, f.http.URL+"/v1/apps/galerie/redeploy"+q,
			strings.NewReader(`{"deployment_id":"`+oldID+`"}`))
		req.Header.Set("Authorization", "Bearer "+f.owner.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for q, want := range map[string]int{"?dry_run=1": 200, "?dry_run=True": 200, "?dry_run=maybe": 400} {
		if got := post(q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	if count() != before || len(auditActions(t, f, "deploy.start")) != starts {
		t.Error("a dry run or a bad value wrote a deployment")
	}
}

func TestRedeployRefusalAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	spec2 := strings.Replace(galerieSpec(t), "\nresources:", "  worker:\n    build:\n      context: ./worker\n\nresources:", 1)
	if _, err := allApps(f.st, org).PutSpec(ctx, "galerie", []byte(spec2), "sha256:x"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldID}, true); err == nil {
		t.Fatal("dry run accepted")
	}
	if n := len(auditActions(t, f, "deploy.failed")); n != 0 {
		t.Fatalf("dry run audited %d", n)
	}
	wantStatus(t, func() error {
		_, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldID}, false)
		return err
	}(), http.StatusBadRequest)
	if es := auditActions(t, f, "deploy.failed"); len(es) != 1 || !strings.Contains(es[0].Data["error"].(string), "worker") {
		t.Errorf("audit = %+v", es)
	}
}

func TestRedeployRefusedWhenSpecMoved(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	oldID, _, _ := deployTwice(t, f)
	hook := func() {
		if _, err := allApps(f.st, org).PutSpec(ctx, "galerie", []byte(galerieSpec(t)), "sha256:y"); err != nil {
			t.Error(err)
		}
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	_, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldID}, false)
	wantStatus(t, err, http.StatusConflict)
	if err == nil || !strings.Contains(err.Error(), "changed since the redeploy was planned") || CodeOf(err) != CodePlanChanged {
		t.Errorf("err = %v (code %q)", err, CodeOf(err))
	}
}
