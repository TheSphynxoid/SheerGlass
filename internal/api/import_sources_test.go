package api

import (
	"context"
	"testing"
)

// TestImportFromNodeSourcesOnlyForOperators: a container or a host path is a
// source of the whole node, outside SheerGlass: it may hold another
// organisation's data, or a project of the box's that SheerGlass does not
// run. Only an operator imports from one, in any organisation; an admin,
// of the organisation or of one app, the default organisation's included,
// does not. A restore from the app's own backup stays the admin's.
func TestImportFromNodeSourcesOnlyForOperators(t *testing.T) {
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
	// The default organisation's admin, of the organisation or of one app,
	// may not either: what the node holds is no more theirs.
	own := memberActor(t, f.st, org, "olga", RoleAdmin)
	if _, err := svc.Deploy(ctx, own, "shop", DeployRequest{Spec: shopDataSpec}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, own, "db", DeployRequest{Spec: pg}); err != nil {
		t.Fatal(err)
	}
	one := boundActor(t, f, "ann", appBinding(RoleAdmin, appIDOf(t, f.st, org, "db")))
	for _, who := range []struct {
		name string
		a    Actor
	}{{"the default organisation's admin", own}, {"an admin of one app of the default organisation", one}} {
		_, err = svc.Import(ctx, who.a, "db", "main", ImportRequest{Kind: "postgres", FromContainer: "another-projects-postgres", User: "postgres", Database: "postgres"})
		wantKind(t, who.name+"'s import from a container", err, KindForbidden)
	}
	_, err = svc.Import(ctx, own, "shop", "data", ImportRequest{Kind: "volume", FromPath: "/data/galerie"})
	wantKind(t, "the default organisation's admin's import from a host path", err, KindForbidden)
	// An operator of the default organisation may.
	ownOp := own
	ownOp.Operator = true
	if _, err := svc.Import(ctx, ownOp, "shop", "data", ImportRequest{Kind: "volume", FromPath: "/data/galerie"}); err != nil {
		t.Errorf("an operator's import in the default organisation: %v", err)
	}
}
