package api

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// holdOf stores a pending hold of the person's agent for a request, with
// the masked document the choke point keeps, and returns its id.
func holdOf(t *testing.T, f *fixture, account, id, method string, req HeldRequest) {
	t.Helper()
	masked, hash, err := canonicalRequest(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	err = allApps(f.st, org).PutHold(context.Background(), store.ApprovalHold{ID: id, OrgID: org, GrantID: "g1", AccountID: account, Method: method,
		Pattern: req.Pattern, Summary: "test", RequestHash: hash, MaskedRequest: masked, State: "pending",
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
}

func imagesOf(t *testing.T, vs []HoldView, id string) map[string]HoldImage {
	t.Helper()
	for _, v := range vs {
		if v.ID == id {
			out := map[string]HoldImage{}
			for _, im := range v.Images {
				out[im.Service] = im
			}
			return out
		}
	}
	t.Fatalf("no hold %s in %v", id, vs)
	return nil
}

// A held deploy lists each service's image now and as requested, marking
// the changed, the added and the removed; a held redeploy likewise.
func TestApprovalsDeployImages(t *testing.T) {
	f := deployedGalerie(t)
	markDone(t, f, "galerie")
	ctx := context.Background()
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	person := Actor{Org: org, Name: "vera", Account: acc.ID, Source: "ui", Access: testAccess(org, acc.ID, RoleAdmin)}
	path := map[string]string{"app": "galerie"}

	g := galerieSpec(t)
	i, j := strings.Index(g, "  web:\n"), strings.Index(g, "  caddy:\n")
	k := strings.Index(g, "\nresources:")
	if i < 0 || j < i || k < j {
		t.Fatal("galerie spec has an unexpected layout")
	}
	next := g[:i] + g[j:k] + "\n  extra:\n    image: nginx:1.27\n" + g[k:]
	images := maps.Clone(galerieImages)
	images["api"] = "ghcr.io/x/galerie-api@sha256:new"
	delete(images, "web")
	holdOf(t, f, acc.ID, "h-deploy", "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: next, Images: images}))

	old := store.Deployment{ID: "dp-old", OrgID: org, App: "galerie", SpecVersion: 1, State: DeployDone,
		Images:    map[string]string{"api": "ghcr.io/x/galerie-api@sha256:older", "web": galerieImages["web"], "caddy": galerieImages["caddy"]},
		StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour)}
	if deps, err := allApps(f.st, org).Deployments(ctx, "galerie"); err == nil && len(deps) > 0 {
		old.SpecVersion = deps[0].SpecVersion
	}
	if err := allApps(f.st, "default").PutDeployment(ctx, old); err != nil {
		t.Fatal(err)
	}
	holdOf(t, f, acc.ID, "h-redeploy", "Redeploy", held(t, "POST", "POST /v1/apps/{app}/redeploy", path, nil, RedeployRequest{DeploymentID: "dp-old"}))
	holdOf(t, f, acc.ID, "h-other", "RevealSecret", held(t, "POST", "POST /v1/apps/{app}/secrets/{name}/reveal", map[string]string{"app": "galerie", "name": "SESSION_SECRET"}, nil, nil))

	vs, err := f.srv.Service().Approvals(ctx, person)
	if err != nil {
		t.Fatal(err)
	}
	d := imagesOf(t, vs, "h-deploy")
	want := map[string]HoldImage{
		"api":   {"api", galerieImages["api"], "ghcr.io/x/galerie-api@sha256:new", "changed"},
		"web":   {"web", galerieImages["web"], "", "removed"},
		"extra": {"extra", "", "nginx:1.27", "added"},
		"caddy": {"caddy", galerieImages["caddy"], galerieImages["caddy"], "same"},
	}
	for sn, w := range want {
		if d[sn] != w {
			t.Errorf("deploy %s = %+v, want %+v", sn, d[sn], w)
		}
	}
	if len(d) != len(want) {
		t.Errorf("deploy lists %v", d)
	}
	r := imagesOf(t, vs, "h-redeploy")
	if r["api"].Change != "changed" || r["api"].Old != galerieImages["api"] || r["api"].New != "ghcr.io/x/galerie-api@sha256:older" {
		t.Errorf("redeploy api = %+v", r["api"])
	}
	if r["web"].Change != "same" {
		t.Errorf("redeploy web = %+v", r["web"])
	}
	for _, v := range vs {
		if v.ID == "h-other" && v.Images != nil {
			t.Errorf("a reveal hold lists images: %v", v.Images)
		}
	}
	raw, _ := json.Marshal(vs)
	for _, s := range []string{sessionSecret, dbPassword} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the holds carry a secret value %q", s)
		}
	}
}
