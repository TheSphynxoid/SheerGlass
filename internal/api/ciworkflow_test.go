package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// getText sends GET path under tok to f's server, answering the status, the
// content type and the body.
func (c *ciFixture) getText(t *testing.T, tok, path string) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, c.f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.f.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
}

func TestCIWorkflowRoute(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	rule := c.rule(t, "deploy-shop", nil)
	viewer := putMember(t, c.f.st, org, "vic", RoleViewer, false)
	viewerTok := putToken(t, c.f.st, org, viewer.ID, kindPersonal, "vic", []string{"read"}, time.Time{})

	code, ctype, body := c.getText(t, viewerTok, "/v1/ci/rules/"+rule.ID+"/workflow")
	if code != http.StatusOK {
		t.Fatalf("GET workflow by a viewer = %d %s", code, body)
	}
	if !strings.HasPrefix(ctype, "text/yaml") {
		t.Errorf("content type = %q, want text/yaml", ctype)
	}
	for _, want := range []string{
		"branches:\n      - main\n", "id-token: write", "group: sheerglass-shop", "environment: production",
		"id: build-web", "tags: ghcr.io/example/shop-web:${{ github.sha }}",
		"server: https://" + ciBoxHost, "org: " + org, "app: shop",
		"web=ghcr.io/example/shop-web@${{ steps.build-web.outputs.digest }}",
		"TheSphynxoid/SheerGlass/action@", ".github/workflows/deploy.yml",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the workflow does not hold %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "pull_request") {
		t.Errorf("the workflow names pull_request:\n%s", body)
	}

	// An admin on one app reads no organisation rule.
	all := allApps(c.f.st, org)
	appAdmin := putMember(t, c.f.st, org, "ada", RoleAdmin, false)
	if err := all.SetBindings(ctx, appAdmin.ID, []store.RoleBinding{{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp,
		ScopeID: c.shopID}}); err != nil {
		t.Fatal(err)
	}
	appAdminTok := putToken(t, c.f.st, org, appAdmin.ID, kindPersonal, "ada", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	if code, _, body := c.getText(t, appAdminTok, "/v1/ci/rules/"+rule.ID+"/workflow"); code != http.StatusForbidden || strings.Contains(body, "sheerglass-shop") {
		t.Errorf("GET workflow by an admin on one app = %d %s, want 403", code, body)
	}

	if code, _, body := c.getText(t, viewerTok, "/v1/ci/rules/cr-nope/workflow"); code != http.StatusNotFound || !strings.Contains(body, `no CI rule \"cr-nope\"`) {
		t.Errorf("GET an unknown rule's workflow = %d %s, want 404", code, body)
	}
}

// A rule the template cannot be written for is refused, saying why: one
// that allows tags alone (the template deploys on a push to a branch),
// one whose app has no build service.
func TestCIWorkflowRefusals(t *testing.T) {
	c := newCIFixture(t, nil)
	tags := c.rule(t, "tags-only", func(r *store.CIRule) { r.Refs = []string{"refs/tags/v*"} })
	blog := c.ruleIn(t, c.sc, "deploy-blog", []string{c.blogID}, nil)
	viewer := putMember(t, c.f.st, org, "vic", RoleViewer, false)
	viewerTok := putToken(t, c.f.st, org, viewer.ID, kindPersonal, "vic", []string{"read"}, time.Time{})
	for _, tc := range []struct{ id, want string }{
		{tags.ID, "rule tags-only allows no branch"},
		{blog.ID, "app blog has no build service"},
	} {
		code, _, body := c.getText(t, viewerTok, "/v1/ci/rules/"+tc.id+"/workflow")
		if code != http.StatusBadRequest || !strings.Contains(body, tc.want) {
			t.Errorf("GET %s's workflow = %d %s, want 400 saying %q", tc.id, code, body, tc.want)
		}
	}
	off := newCIFixture(t, map[string]any{"public.mode": "off"})
	rule := off.rule(t, "deploy-shop", nil)
	if _, err := off.svc.CIWorkflow(context.Background(), off.actorOf(t, "vic", putMember(t, off.f.st, org, "vic", RoleViewer, false).ID), rule.ID); err == nil ||
		!strings.Contains(err.Error(), "CI deploys need the public entry") {
		t.Errorf("CIWorkflow with the public entry off = %v, want the public entry named", err)
	}
}

// The stored spec is what people or a repo wrote: a build context or a
// Dockerfile that is not a clean path in the repo gets no template (the
// service named), and neither does a rule whose environment holds
// expression text, which GitHub would expand in the committed workflow.
func TestCIWorkflowRefusesExpressionText(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	viewer := putMember(t, c.f.st, org, "vic", RoleViewer, false)
	viewerTok := putToken(t, c.f.st, org, viewer.ID, kindPersonal, "vic", []string{"read"}, time.Time{})
	for _, tc := range []struct{ app, build string }{
		{"evil", "context: https://x.example/${{ secrets.GITHUB_TOKEN }}"},
		{"above", "context: ../other"},
		{"rooted", "context: /srv/app"},
		{"evilfile", "context: .\n      dockerfile: ${{ env.F }}"},
		{"abovefile", "context: api\n      dockerfile: ../../Dockerfile"},
	} {
		t.Run(tc.app, func(t *testing.T) {
			sp := "name: " + tc.app + "\nservices:\n  web:\n    build:\n      " + tc.build + "\n"
			if _, err := c.f.owner.Deploy(ctx, tc.app, sp, map[string]string{"web": "ghcr.io/example/" + tc.app + "-web@" + ciDigest(tc.app)}); err != nil {
				t.Fatal(err)
			}
			id, err := c.sc.AppIDByName(ctx, tc.app)
			if err != nil {
				t.Fatal(err)
			}
			rule := c.ruleIn(t, c.sc, "deploy-"+tc.app, []string{id}, nil)
			code, _, body := c.getText(t, viewerTok, "/v1/ci/rules/"+rule.ID+"/workflow")
			if code != http.StatusBadRequest || !strings.Contains(body, "service web of app "+tc.app) {
				t.Errorf("GET the workflow = %d %s, want 400 naming service web", code, body)
			}
			if strings.Contains(body, "secrets.GITHUB_TOKEN") || strings.Contains(body, "uses:") {
				t.Errorf("the refusal carries the spec's text or a template: %s", body)
			}
		})
	}

	env := c.rule(t, "env-expr", func(r *store.CIRule) { r.Environment = "prod-${{ secrets.GITHUB_TOKEN }}" })
	code, _, body := c.getText(t, viewerTok, "/v1/ci/rules/"+env.ID+"/workflow")
	if code != http.StatusBadRequest || !strings.Contains(body, "rule env-expr") || !strings.Contains(body, "refuses the environment") {
		t.Errorf("GET the workflow of a rule whose environment holds ${{ = %d %s, want 400", code, body)
	}
	if strings.Contains(body, "secrets.GITHUB_TOKEN") || strings.Contains(body, "uses:") {
		t.Errorf("the refusal carries the environment or a template: %s", body)
	}
}

// A binary built from a modified tree (ActionRef's dev) writes the
// development build's comment, even at a release's commit and version.
func TestCIWorkflowDevBuild(t *testing.T) {
	c := newCIFixture(t, nil)
	rule := c.rule(t, "deploy-shop", nil)
	viewer := putMember(t, c.f.st, org, "vic", RoleViewer, false)
	act := c.actorOf(t, "vic", viewer.ID)
	const rev = "0123456789abcdef0123456789abcdef01234567"
	saved, savedVersion := actionRef, c.svc.version
	t.Cleanup(func() { actionRef, c.svc.version = saved, savedVersion })
	c.svc.version = "v0.19.0"
	for _, dev := range []bool{false, true} {
		actionRef = func() (string, bool) { return "TheSphynxoid/SheerGlass/action@" + rev, dev }
		text, err := c.svc.CIWorkflow(context.Background(), act, rule.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(text, "development build"); got != dev {
			t.Errorf("dev %v: the template says development build = %v\n%s", dev, got, text)
		}
		if got := strings.Contains(text, "@"+rev+" # v0.19.0"); got == dev {
			t.Errorf("dev %v: the Action's line names v0.19.0 = %v\n%s", dev, got, text)
		}
	}
}
