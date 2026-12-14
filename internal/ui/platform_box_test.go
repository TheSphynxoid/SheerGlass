package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The operator's Nodes page grants a node to another organisation and
// revokes it; a revoke needs its box ticked and is refused while the
// organisation uses the node. Each answer is the page with its note or
// refusal, and the platform log records the grant.
func TestPlatformNodesGrantAndRevoke(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	ctx := context.Background()
	olga := f.account(t, "olga", api.RoleOwner)
	f.otherOrg(t, olga, "acme", "Acme Studio")
	// box's agent says it renames, as a current agent does on its poll: a
	// second organisation may use it.
	nodes, err := f.svc.Nodes(ctx, fixtureOrg)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes: %v, %v", nodes, err)
	}
	if _, err := f.st.SetNodeRenames(ctx, nodes[0].ID, true); err != nil {
		t.Fatal(err)
	}
	page := body(t, f.get(t, f.client, "/platform/nodes", nil))
	if !strings.Contains(page, `action="/platform/nodes/box/grant"`) || !strings.Contains(page, `<option value="acme">`) {
		t.Fatal("the Nodes page offers no grant of box to acme")
	}
	granted := func() []string {
		ns, err := f.svc.PlatformNodes(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range ns {
			if n.Name == "box" {
				return n.Orgs
			}
		}
		t.Fatal("no node box")
		return nil
	}
	res := f.post(t, "/platform/nodes/box/grant", url.Values{"org": {"acme"}})
	if b := body(t, res); res.StatusCode != http.StatusOK {
		t.Fatalf("grant: %d", res.StatusCode)
	} else if !strings.Contains(b, "Granted box to acme.") || !slices.Contains(granted(), "acme") {
		t.Fatalf("grant: the note or the grant is missing (orgs %v)", granted())
	}
	if len(f.platformEntries(t, "node.grant")) == 0 {
		t.Error("the grant is not in the platform log")
	}
	if res := f.post(t, "/platform/nodes/box/revoke", url.Values{"org": {"acme"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("revoke without the box ticked: %d, want 400", res.StatusCode)
	}
	res = f.post(t, "/platform/nodes/box/revoke", url.Values{"org": {"acme"}, "confirm": {"yes"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "Revoked box from acme.") || slices.Contains(granted(), "acme") {
		t.Errorf("revoke: %d, orgs %v", res.StatusCode, granted())
	}
	// The default organisation uses box: its revoke is refused.
	res = f.post(t, "/platform/nodes/box/revoke", url.Values{"org": {fixtureOrg}, "confirm": {"yes"}})
	if b := body(t, res); res.StatusCode != http.StatusConflict || !strings.Contains(b, "Refused") || !slices.Contains(granted(), fixtureOrg) {
		t.Errorf("revoking the default organisation's node: %d", res.StatusCode)
	}
}

// The Hosts page offers the assignment and shows the service's refusal
// (here: Cloudflare is off); an unknown host's unassign is refused.
func TestPlatformHostsAssignRefused(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	olga := f.account(t, "olga", api.RoleOwner)
	f.otherOrg(t, olga, "acme", "Acme Studio")
	page := body(t, f.get(t, f.client, "/platform/hosts", nil))
	if !strings.Contains(page, `action="/platform/hosts"`) || !strings.Contains(page, `<option value="acme">`) {
		t.Fatal("the Hosts page offers no assignment to acme")
	}
	res := f.post(t, "/platform/hosts", url.Values{"host": {"shop.example.com"}, "org": {"acme"}})
	if b := body(t, res); res.StatusCode < 400 || !strings.Contains(b, "Refused") {
		t.Errorf("assign without Cloudflare: %d", res.StatusCode)
	}
	res = f.post(t, "/platform/hosts/nope.example.com/unassign", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unassign an unknown host: %d, want 404", res.StatusCode)
	}
}

// Setting a box secret stores it: the answer, the page after it and the
// audit entry never carry the value, and a name that is no box secret is
// refused.
func TestPlatformSetBoxSecret(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	const value = "tunnel-t0ken-v4lue-0001"
	if page := body(t, f.get(t, f.client, "/platform", nil)); !strings.Contains(page, `action="/platform/secrets"`) ||
		!strings.Contains(page, `<option value="TUNNEL_TOKEN">`) || strings.Contains(page, `<option value="B2_RESTIC_PASSWORD">`) {
		t.Fatal("the Platform page offers no box secret, or a target's password no backup.self_target names")
	}
	// The target backup.self_target names: its password is a box secret,
	// suggested by the name SetPlatformSecret takes.
	saveSettings(t, f, map[string]any{"backup.self_target": "b2"})
	if page := body(t, f.get(t, f.client, "/platform", nil)); !strings.Contains(page, `<option value="B2_RESTIC_PASSWORD">`) {
		t.Error("the self target's password is not suggested")
	}
	if res := f.post(t, "/platform/secrets", url.Values{"name": {"B2_RESTIC_PASSWORD"}, "value": {value}}); res.StatusCode != http.StatusOK {
		t.Errorf("set the self target's password: %d", res.StatusCode)
	}
	res := f.post(t, "/platform/secrets", url.Values{"name": {"TUNNEL_TOKEN"}, "value": {value}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "Set the box secret TUNNEL_TOKEN.") {
		t.Fatalf("set: %d", res.StatusCode)
	}
	if strings.Contains(b, value) {
		t.Error("the answer carries the value")
	}
	for _, e := range f.platformEntries(t, "") {
		if strings.Contains(e.Target+e.Action, value) || strings.Contains(stringify(e.Data), value) {
			t.Errorf("platform log entry %s carries the value", e.Action)
		}
	}
	res = f.post(t, "/platform/secrets", url.Values{"name": {"NOT_A_BOX_SECRET"}, "value": {value}})
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || strings.Contains(b, value) {
		t.Errorf("not a box secret: %d (value echoed: %v)", res.StatusCode, strings.Contains(b, value))
	}
}

// stringify is v as fmt prints it, for a search.
func stringify(v any) string { return fmt.Sprint(v) }

// With Cloudflare on, the Hosts page assigns a host of a managed zone to
// another organisation and unassigns it after the box was ticked; the
// platform log records both.
func TestPlatformHostsAssignAndUnassign(t *testing.T) {
	f, _ := domainsCFFixture(t)
	olga := f.account(t, "olga", api.RoleOwner)
	f.otherOrg(t, olga, "acme", "Acme Studio")
	res := f.post(t, "/platform/hosts", url.Values{"host": {"shop.example.com"}, "subtree": {"yes"}, "org": {"acme"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "Assigned shop.example.com to acme.") {
		t.Fatalf("assign: %d %s", res.StatusCode, b)
	}
	page := body(t, f.get(t, f.client, "/platform/hosts", nil))
	if !strings.Contains(page, `action="/platform/hosts/shop.example.com/unassign"`) || !strings.Contains(page, "and every name under it") {
		t.Error("the Hosts page does not list the subtree assignment")
	}
	if len(f.platformEntries(t, "host.assign")) != 1 {
		t.Error("the assignment is not in the platform log")
	}
	if res := f.post(t, "/platform/hosts/shop.example.com/unassign", url.Values{}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unassign without the box ticked: %d, want 400", res.StatusCode)
	}
	res = f.post(t, "/platform/hosts/shop.example.com/unassign", url.Values{"confirm": {"yes"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "Unassigned shop.example.com.") {
		t.Fatalf("unassign: %d", res.StatusCode)
	}
	if len(f.platformEntries(t, "host.unassign")) != 1 {
		t.Error("the unassignment is not in the platform log")
	}
}
