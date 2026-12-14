package api

import (
	"context"
	"testing"
)

// TestImportFromNodeSourcesOnlyForTheBoxOwner: a container or a host path is
// a source of the whole node, so another organisation's admin cannot import
// from one (on a shared node it may hold another organisation's data); the
// default organisation's admin and an operator still can.
func TestImportFromNodeSourcesOnlyForTheBoxOwner(t *testing.T) {
	ctx := context.Background()
	f, acme := twoOrgs(t, true)
	svc := f.srv.Service()
	admin := memberActor(t, f.st, acme.ID, "eve", RoleAdmin)
	pg := "name: db\nservices:\n  web:\n    image: nginx:1.27\nresources:\n  main:\n    postgres: small\n"
	if _, err := svc.Deploy(ctx, admin, "db", DeployRequest{Spec: pg}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, admin, "shop", DeployRequest{Spec: shopDataSpec}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Import(ctx, admin, "db", "main", ImportRequest{Kind: "postgres", FromContainer: "owners-legacy-postgres", User: "postgres", Database: "postgres"})
	wantKind(t, "a tenant's import from a container", err, KindForbidden)
	_, err = svc.Import(ctx, admin, "shop", "data", ImportRequest{Kind: "volume", FromPath: "/data/galerie"})
	wantKind(t, "a tenant's import from a host path", err, KindForbidden)

	// An operator acting in acme may.
	op := admin
	op.Operator = true
	if _, err := svc.Import(ctx, op, "shop", "data", ImportRequest{Kind: "volume", FromPath: "/data/staged"}); err != nil {
		t.Errorf("an operator's import: %v", err)
	}
	// The default organisation's admin may, as before.
	own := memberActor(t, f.st, org, "olga", RoleAdmin)
	if _, err := svc.Deploy(ctx, own, "shop", DeployRequest{Spec: shopDataSpec}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Import(ctx, own, "shop", "data", ImportRequest{Kind: "volume", FromPath: "/data/galerie"}); err != nil {
		t.Errorf("the box owner's import: %v", err)
	}
}
