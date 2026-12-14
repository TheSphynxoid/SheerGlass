package api

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestInfoReturnsRegistryDomainVersion(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Settings["registry"], o.Settings["domain"], o.Version = "ghcr.io/example", "example.test", "1.2.3"
	})
	ctx := context.Background()
	info, err := f.owner.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Registry != "ghcr.io/example" || info.Domain != "example.test" || info.Version != "1.2.3" {
		t.Errorf("info = %+v", info)
	}
	_, err = f.node.Info(ctx)
	wantStatus(t, err, http.StatusForbidden)
}

func TestDeploymentByID(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	res, err := f.owner.DeployResult(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected a deploy warning (cloudflare unconfigured)")
	}
	d, err := f.owner.Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != res.DeploymentID || d.App != "galerie" || d.State != DeployRunning || d.Error != "" ||
		!slices.Equal(d.Warnings, res.Warnings) {
		t.Errorf("deployment = %+v, warnings want %q", d, res.Warnings)
	}

	// A redeploy fails the first one; its state and error are served.
	second, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	d, err = f.owner.Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != DeployFailed || d.Error != "superseded by "+second || !slices.Equal(d.Warnings, res.Warnings) {
		t.Errorf("superseded deployment = %+v", d)
	}

	_, err = f.owner.Deployment(ctx, "d-nope")
	wantStatus(t, err, http.StatusNotFound)
	_, err = f.node.Deployment(ctx, res.DeploymentID)
	wantStatus(t, err, http.StatusForbidden)
}
