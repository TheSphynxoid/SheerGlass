package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An app's domain is one plain host. A wildcard or a placeholder would
// match the public entry's hostname, or another organisation's host, in
// Caddy and Cloudflare, so a deploy naming one is refused before anything
// is stored or routed, whoever deploys it.
func TestDeployRefusesANonHostDomain(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dep := memberActor(t, f.st, org, "dep", RoleDeployer)
	before := slices.Clone(cf.ingress["tun-sheerglass-box"])
	for _, d := range []string{"*.example.net", "*", "a.*.example.net", "{http.request.host}", "{http.request.host}.example.net", "x.{y}.example.net"} {
		spec := strings.Replace(strings.Replace(shopSpec, "name: shop", "name: grab", 1), "shop.example.test", `"`+d+`"`, 1)
		_, err := f.srv.Service().Deploy(ctx, dep, "grab", DeployRequest{Spec: spec})
		wantKind(t, "deployer exposes "+d, err, KindInvalid)
		if err != nil && !strings.Contains(err.Error(), "not a host name") {
			t.Errorf("deploy of %q: err = %v", d, err)
		}
		_, err = f.owner.Deploy(ctx, "grab", spec, nil)
		wantStatus(t, err, 400)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, before) {
		t.Errorf("tunnel hosts = %v, want %v", got, before)
	}
	for h := range cf.cnames {
		if strings.ContainsAny(h, "*{}") {
			t.Errorf("record made for %q", h)
		}
	}
}

// The public entry's route is the first host route in sg-caddy's config,
// before every app's, whatever the app's domain sorts as.
func TestPublicRouteIsFirstInCaddy(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	spec := strings.Replace(strings.Replace(shopSpec, "name: shop", "name: early", 1), "shop.example.test", "a.example.net", 1)
	if _, err := f.owner.Deploy(ctx, "early", spec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	_, conf := caddyJSON(t, a)
	hosts := caddyRouteHosts(t, conf)
	if len(hosts) < 2 || hosts[0] != publicHost || !slices.Contains(hosts, "a.example.net") {
		t.Errorf("route hosts in order = %v, want %s first", hosts, publicHost)
	}
}

// A host assigned to another organisation stays out of reach of the
// default organisation's deployers' wildcards.
func TestWildcardCannotShadowAnAssignedHost(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "shop.example.test", Org: acme.ID, CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, acme.ID, "shop", exposedSpec("shop", "shop.example.test"), nil)
	dep := memberActor(t, f.st, org, "dep", RoleDeployer)
	for _, h := range []string{"*.acme.test", "*.example.test"} {
		spec := strings.Replace(exposedSpec("grab", "X"), "X", `"`+h+`"`, 1)
		_, err := f.srv.Service().Deploy(ctx, dep, "grab", DeployRequest{Spec: spec})
		wantKind(t, "deployer exposes "+h, err, KindInvalid)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	_, conf := caddyJSON(t, a)
	for _, h := range caddyRouteHosts(t, conf) {
		if strings.ContainsAny(h, "*{}") {
			t.Errorf("caddy routes %q", h)
		}
	}
}

// caddyRouteHosts is the hosts sg-caddy's routes match, in route order.
func caddyRouteHosts(t *testing.T, conf string) []string {
	t.Helper()
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match []map[string]any `json:"match"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(conf), &c); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range c.Apps.HTTP.Servers["sheerglass"].Routes {
		for _, m := range r.Match {
			hs, _ := m["host"].([]any)
			for _, h := range hs {
				if s, _ := h.(string); !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
