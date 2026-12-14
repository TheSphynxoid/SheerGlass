package api

import (
	"context"
	"net/http"
	"testing"
)

// TestRegistryLoginBoundToTheAskingOrg: on a node two organisations share,
// a pull for one organisation's container is served that organisation's
// login only. When another organisation runs the same private image, its
// login is never handed for the first's pull, and only the default
// organisation's pulls may use the node's own login and images.
func TestRegistryLoginBoundToTheAskingOrg(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	const (
		defaultToken = "default-pull-token-canary"
		privImg      = "ghcr.io/example/private-backend:1"
	)
	if err := saveAs(t, f, operatorOf(org), map[string]any{"registry.pull_token": defaultToken}, false); err != nil {
		t.Fatal(err)
	}
	spec := func(app, image string) string {
		return "name: " + app + "\nservices:\n  web:\n    image: " + image + "\n"
	}
	deployAs(t, f, org, "site", spec("site", privImg), nil)
	deployAs(t, f, acme.ID, "copycat", spec("copycat", privImg), nil)

	if l, own, err := f.node.RegistryLogin(ctx, f.nodeID, privImg, acme.ID); err != nil || l != nil || own {
		t.Errorf("acme's pull of the default organisation's image: login %+v own %v %v, want none and not own", l, own, err)
	}
	// With no organisation named (the box's own containers), the default
	// organisation's login is not handed while another uses the image.
	if l, _, err := f.node.RegistryLogin(ctx, f.nodeID, privImg, ""); err != nil || l != nil {
		t.Errorf("a pull naming no organisation: login %+v %v, want none", l, err)
	}
	l, own, err := f.node.RegistryLogin(ctx, f.nodeID, privImg, org)
	if err != nil || l == nil || l.Password != defaultToken || !own {
		t.Errorf("the default organisation's own pull: login %+v own %v %v", l, own, err)
	}
	// An organisation the node is not granted to gets nothing.
	if l, own, err := f.node.RegistryLogin(ctx, f.nodeID, privImg, "not-an-org"); err != nil || l != nil || own {
		t.Errorf("an organisation not on the node: login %+v own %v %v", l, own, err)
	}
	code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/registry-login?image="+privImg+"&org="+acme.ID, true)
	if code != http.StatusNoContent {
		t.Errorf("acme's pull over HTTP: %d %s, want 204", code, body)
	}
}
