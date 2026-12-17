package api

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// TestDeployToAnotherNodeIsHeld: an agent's deploy that would put the app on
// another node than the one it runs on waits for the person, also when the
// spec says nothing new and only a node changed: its labels, its name, or
// that it is no longer the organisation's. One that stays, whatever other
// nodes come to fit it, does not wait for that.
func TestDeployToAnotherNodeIsHeld(t *testing.T) {
	const leaves = "the app moves from node `box` to "
	set := func(node, column, value string) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			t.Helper()
			res, err := store.Unscoped(f.st, "test: a node registered again").ExecContext(context.Background(),
				`UPDATE nodes SET `+column+`=? WHERE name=?`, value, node)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				t.Fatalf("%d nodes named %s", n, node)
			}
		}
	}
	both := func(fs ...func(t *testing.T, f *fixture)) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			t.Helper()
			for _, g := range fs {
				g(t, f)
			}
		}
	}
	for _, c := range []struct {
		name, placement string
		// change is what becomes of the nodes after the app is deployed.
		change func(t *testing.T, f *fixture)
		want   string // "": not held
	}{
		{"nothing changed", "{location: home}", nil, ""},
		{"another node fits it too", "{location: home}", set("abox", "location", "home"), ""},
		{"no placement, and another node", "{}", set("box", "location", "attic"), ""},
		{"its node lost the location", "{location: home}", both(set("box", "location", "attic"), set("abox", "location", "home")), leaves + "`abox`"},
		{"its node lost the arch", "{arch: amd64}", set("box", "arch", "arm64"), leaves + "`abox`"},
		{"its node lost the name", "{node: box}", both(set("box", "name", "old"), set("abox", "name", "box")), "the app moves from node `old` to `box`"},
		{"its node is no longer granted", "{}", func(t *testing.T, f *fixture) {
			t.Helper()
			if _, err := store.Unscoped(f.st, "test: a revoked grant").ExecContext(context.Background(),
				`DELETE FROM node_grants WHERE node_id=?`, f.nodeID); err != nil {
				t.Fatal(err)
			}
		}, "the app moves from a node that is no longer the organisation's to `abox`"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 0)
			set("box", "location", "home")(t, f)
			spec := "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    placement: " + c.placement + "\n"
			deployAs(t, f, org, "shop", spec, nil)
			markDone(t, f, "shop")
			registerNode(t, f, "abox") // before box by name
			if c.change != nil {
				c.change(t, f)
			}
			path := map[string]string{"app": "shop"}
			for verb, r := range map[string]Risk{
				"deploy":   assess(t, f, agentOf("acct"), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: spec})),
				"redeploy": assess(t, f, agentOf("acct"), "Redeploy", held(t, "POST", "POST /v1/apps/{app}/redeploy", path, nil, RedeployRequest{})),
			} {
				if r.Risky != (c.want != "") || !strings.Contains(holdSummary(r), c.want) {
					t.Errorf("%s: %+v, want risky %v, saying %q", verb, r, c.want != "", c.want)
				}
			}
			// What was judged is what the deploy then does.
			deployAs(t, f, org, "shop", spec, nil)
			on, err := f.srv.Service().appNodeIDs(context.Background(), allApps(f.st, org), "shop")
			if err != nil || len(on) != 1 || (on[0] == f.nodeID) != (c.want == "") {
				t.Errorf("deployed on %v (%v), held %v", on, err, c.want != "")
			}
		})
	}
	// An app that runs nowhere yet moves nowhere.
	f := newFixture(t, 0)
	r := assess(t, f, agentOf("acct"), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", map[string]string{"app": "new"}, nil,
		DeployRequest{Spec: "name: new\nservices:\n  web:\n    image: nginx:1.27\n"}))
	if strings.Contains(holdSummary(r), "moves from") {
		t.Errorf("a new app: %s", r.Summary)
	}
}
