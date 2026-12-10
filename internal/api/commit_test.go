package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDeployRecordsAndRefusesCommits(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	good := strings.Repeat("0123456789abcdef", 2) + "01234567"
	for _, c := range []string{"", good, good + "-dirty", good + good[:24]} {
		res, err := f.owner.DeployCommit(ctx, "galerie", galerieSpec(t), galerieImages, c)
		if err != nil {
			t.Fatalf("commit %q: %v", c, err)
		}
		d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
		if err != nil || d.Commit != c {
			t.Errorf("commit %q stored as %q (%v)", c, d.Commit, err)
		}
	}
	for _, c := range []string{"abc1234", strings.ToUpper(good), good + "-clean", good + "-dirty-dirty", "-dirty",
		good[:39] + "g", good + "a", good + good[:23], "$(reboot)" + good[9:], "../" + good[3:]} {
		_, err := f.owner.DeployCommit(ctx, "galerie", galerieSpec(t), galerieImages, c)
		wantStatus(t, err, 400)
	}
}

func TestRedeployKeepsTheCommit(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	c1, c2 := strings.Repeat("a", 40), strings.Repeat("b", 40)
	oldRes, err := f.owner.DeployCommit(ctx, "galerie", galerieSpec(t), galerieImages, c1)
	if err != nil {
		t.Fatal(err)
	}
	newImages := map[string]string{"api": "ghcr.io/x/galerie-api@sha256:a2", "web": "ghcr.io/x/galerie-web@sha256:b2", "caddy": "ghcr.io/x/galerie-caddy@sha256:c2"}
	if _, err := f.owner.DeployCommit(ctx, "galerie", galerieSpec(t), newImages, c2); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldRes.DeploymentID}, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
	if err != nil || d.Commit != c1 {
		t.Errorf("rollback commit = %q (%v), want %q", d.Commit, err, c1)
	}
	res, err = f.owner.Redeploy(ctx, "galerie", RedeployRequest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := allApps(f.st, org).Deployment(ctx, res.DeploymentID); d.Commit != c1 {
		t.Errorf("latest redeploy commit = %q, want %q", d.Commit, c1)
	}
	starts := auditActions(t, f, "deploy.start")
	if got := starts[len(starts)-1].Data["commit"]; got != c1 {
		t.Errorf("redeploy audit commit = %v, want %q", got, c1)
	}
	detail, err := f.owner.App(ctx, "galerie")
	if err != nil || len(detail.Deployments) == 0 || detail.Deployments[0].Commit != c1 {
		t.Errorf("app detail = %+v (%v)", detail.Deployments, err)
	}
}
