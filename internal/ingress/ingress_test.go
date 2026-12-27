package ingress

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

var conf = config.IngressConf{Node: "box", EdgeSubnet: edge, LocalPort: 18080,
	CaddyImage: "caddy:2", CloudflaredImage: "cloudflare/cloudflared:latest"}

func byName(t *testing.T, cs []model.Container, name string) model.Container {
	t.Helper()
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no container %s in %v", name, cs)
	return model.Container{}
}

func TestPlatform(t *testing.T) {
	routes := galerieRoutes(t)
	cs, nets, err := Platform(conf, "default", "d-1", routes, []string{"sg-galerie-default", "sg-blog-default", "sg-galerie-default"}, tunToken, nil, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].Name != CaddyName || cs[1].Name != CloudflaredName {
		t.Fatalf("containers = %v", cs)
	}
	caddy, cfd := cs[0], cs[1]
	if caddy.Image != "caddy:2" || !slices.Equal(caddy.Cmd, []string{"caddy", "run", "--config", "/etc/sheerglass/caddy.json", "--watch"}) {
		t.Errorf("caddy image/cmd = %s %v", caddy.Image, caddy.Cmd)
	}
	if !slices.Equal(caddy.Networks, []string{EdgeNetwork, "sg-blog-default", "sg-galerie-default"}) {
		t.Errorf("caddy networks = %v", caddy.Networks)
	}
	if !slices.Equal(caddy.Ports, []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 18080, ContainerPort: 80}}) {
		t.Errorf("caddy ports = %v", caddy.Ports)
	}
	want, _ := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge})
	if len(caddy.Files) != 1 || caddy.Files[0].Path != "/etc/sheerglass/caddy.json" || !caddy.Files[0].Reload ||
		string(caddy.Files[0].Content) != string(want) {
		t.Errorf("caddy files = %+v", caddy.Files)
	}
	if len(caddy.Env) != 0 {
		t.Errorf("caddy env = %v", caddy.Env)
	}
	if !maps.Equal(cfd.IPv4, map[string]string{EdgeNetwork: "10.254.254.2"}) {
		t.Errorf("cloudflared IPv4 = %v, want pinned 10.254.254.2 on sg-edge", cfd.IPv4)
	}
	if len(caddy.IPv4) != 0 {
		t.Errorf("caddy IPv4 = %v", caddy.IPv4)
	}
	if cfd.Image != "cloudflare/cloudflared:latest" || !slices.Equal(cfd.Cmd, []string{"tunnel", "--no-autoupdate", "run"}) ||
		cfd.Env["TUNNEL_TOKEN"] != tunToken || !slices.Equal(cfd.Networks, []string{EdgeNetwork}) ||
		!slices.Equal(cfd.DependsOn, []string{CaddyName}) || len(cfd.Ports) != 0 {
		t.Errorf("cloudflared = %+v", cfd)
	}
	for _, c := range cs {
		svc := strings.TrimPrefix(c.Name, "sg-")
		for k, v := range map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default",
			resolve.LabelApp: PlatformApp, resolve.LabelService: svc, resolve.LabelDeployment: "d-1"} {
			if c.Labels[k] != v {
				t.Errorf("%s label %s = %q, want %q", c.Name, k, c.Labels[k], v)
			}
		}
		if c.ConfigHash == "" || c.Labels[resolve.LabelConfigHash] != c.ConfigHash {
			t.Errorf("%s config hash %q / label %q", c.Name, c.ConfigHash, c.Labels[resolve.LabelConfigHash])
		}
	}
	if len(nets) != 1 || nets[0].Name != EdgeNetwork || nets[0].IPv4Subnet != edge || nets[0].IPv4Range != "10.254.254.128/25" ||
		nets[0].Labels[resolve.LabelManaged] != "true" || nets[0].Labels[resolve.LabelApp] != PlatformApp {
		t.Errorf("networks = %+v", nets)
	}

	// A route change rewrites caddy.json without changing Caddy's hash; the
	// deployment id never changes it either.
	more := append(slices.Clone(routes), Route{Domain: "b.example.test", Upstream: "sg-blog-site:80"})
	cs2, _, err := Platform(conf, "default", "d-2", more, []string{"sg-galerie-default", "sg-blog-default"}, tunToken, nil, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cs2[0].ConfigHash != caddy.ConfigHash || cs2[1].ConfigHash != cfd.ConfigHash {
		t.Error("route change or new deployment changed a config hash")
	}
	if string(cs2[0].Files[0].Content) == string(caddy.Files[0].Content) {
		t.Error("route change did not change caddy.json")
	}

	// No token: no cloudflared (Caddy still serves local checks).
	cs3, _, err := Platform(conf, "default", "d-3", routes, nil, "", nil, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs3) != 1 || cs3[0].Name != CaddyName {
		t.Errorf("without a token: %v", cs3)
	}
	// The token reaches only cloudflared's env.
	b, _ := json.Marshal(cs3)
	if strings.Contains(string(b), tunToken) {
		t.Error("token outside cloudflared's env")
	}
}

func TestEdgeAddresses(t *testing.T) {
	for _, tc := range []struct{ subnet, cfd, dyn string }{
		{"10.254.254.0/24", "10.254.254.2", "10.254.254.128/25"},
		{"10.9.0.0/16", "10.9.0.2", "10.9.128.0/17"},
		{"10.1.1.8/29", "10.1.1.10", "10.1.1.12/30"},
	} {
		cfd, dyn, err := EdgeAddresses(tc.subnet)
		if err != nil || cfd.String() != tc.cfd || dyn.String() != tc.dyn {
			t.Errorf("EdgeAddresses(%s) = %v %v %v, want %s %s", tc.subnet, cfd, dyn, err, tc.cfd, tc.dyn)
		}
	}
	for _, bad := range []string{"10.0.0.0/30", "fd00::/64", "x"} {
		if _, _, err := EdgeAddresses(bad); err == nil {
			t.Errorf("EdgeAddresses(%s) succeeded", bad)
		}
	}
}

func TestExposures(t *testing.T) {
	gate := []spec.AllowEntry{{IPs: []string{"192.0.2.0/24"}}, {Token: "GATE"}}
	a := &spec.App{Name: "shop", Services: map[string]spec.Service{
		"web":    {Expose: &spec.Expose{Port: 8080, Domain: "shop.example.test", LogPaths: true}},
		"admin":  {Expose: &spec.Expose{Port: 9000, Domain: "Admin.Example.Test", Allow: gate}},
		"worker": {},
		"hidden": {Expose: &spec.Expose{Port: 1}}, // no domain: not routed
	}}
	got, err := Exposures(a, func(sn string) string { return "sg-k3f9q2-shop-" + sn })
	if err != nil {
		t.Fatal(err)
	}
	allow, err := NewAllow("admin.example.test", gate)
	if err != nil {
		t.Fatal(err)
	}
	want := []Exposed{
		{Service: "admin", Route: Route{Domain: "admin.example.test", Upstream: "sg-k3f9q2-shop-admin:9000", Allow: allow}},
		{Service: "web", Route: Route{Domain: "shop.example.test", Upstream: "sg-k3f9q2-shop-web:8080", LogPaths: true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Exposures = %+v, want %+v", got, want)
	}
	// The domains alone: no upstream, no list.
	if got := ExposedDomains(a); len(got) != 2 || got[0].Route.Upstream != "" || got[0].Route.Allow != nil ||
		got[0].Route.Domain != "admin.example.test" || got[1].Route.Domain != "shop.example.test" {
		t.Errorf("ExposedDomains = %+v", got)
	}
	// A list Validate would refuse is an error, never a route without it.
	a.Services["admin"].Expose.Allow = []spec.AllowEntry{{}}
	if got, err := Exposures(a, func(sn string) string { return "sg-k3f9q2-shop-" + sn }); err == nil {
		t.Errorf("Exposures with an empty entry = %+v", got)
	}
}

func TestProxyAddresses(t *testing.T) {
	for _, tc := range []struct{ subnet, caddy, public string }{
		{"10.254.254.0/24", "10.254.254.3", "10.254.254.4"},
		{"10.9.0.0/16", "10.9.0.3", "10.9.0.4"},
		{"10.1.1.16/28", "10.1.1.19", "10.1.1.20"},
	} {
		c, p, err := ProxyAddresses(tc.subnet)
		if err != nil || c.String() != tc.caddy || p.String() != tc.public {
			t.Errorf("ProxyAddresses(%s) = %v %v %v, want %s %s", tc.subnet, c, p, err, tc.caddy, tc.public)
		}
		_, dyn, _ := EdgeAddresses(tc.subnet)
		if dyn.Contains(c) || dyn.Contains(p) {
			t.Errorf("%s: a proxy address is in Docker's allocation half %s", tc.subnet, dyn)
		}
	}
	for _, bad := range []string{"10.1.1.8/29", "fd00::/64", "x"} {
		if _, _, err := ProxyAddresses(bad); err == nil {
			t.Errorf("ProxyAddresses(%s) succeeded", bad)
		}
	}
}

// With the public entry off the platform containers are exactly what boxes
// ran before it existed: these hashes were taken from the release before
// public.mode, so an unchanged hash means no recreate on upgrade.
func TestPublicOffLeavesTodaysContainersUnchanged(t *testing.T) {
	cs, _, err := Platform(conf, "default", "d-1", galerieRoutes(t), []string{"sg-galerie-default"}, tunToken, nil, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		CaddyName:       "a88e060040baf3be28601ab11173b73fe87b7ad7c158cbc1c7d23f8fec7f81d3",
		CloudflaredName: "db6611ab650b401361e0406a8a57d8c02d6d24e5b53e5bd33e4c91e8b0d55d48",
	}
	for _, c := range cs {
		if c.ConfigHash != want[c.Name] {
			t.Errorf("%s hash = %s, want %s", c.Name, c.ConfigHash, want[c.Name])
		}
	}
}

func TestPublicRoute(t *testing.T) {
	r := PublicRoute("sheerglass.example.net", "10.254.254.1:7701")
	if r != (Route{Domain: "sheerglass.example.net", Upstream: "10.254.254.1:7701", HTTPSOnly: true}) || r.LogPaths {
		t.Errorf("PublicRoute = %+v", r)
	}
}

// Tunnel mode adds the hostname's route to sg-caddy and pins sg-caddy at
// the address the public listener trusts.
func TestPlatformTunnelModeAddsTheRouteAndPinsCaddy(t *testing.T) {
	routes := galerieRoutes(t)
	pub := &PublicEntry{Hostname: "sheerglass.example.net", Listen: "10.254.254.1:7701"}
	cs, _, err := Platform(conf, "default", "d-1", routes, []string{"sg-galerie-default"}, tunToken, pub, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	caddy := byName(t, cs, CaddyName)
	want, _ := CaddyConfig(append([]Route{PublicRoute(pub.Hostname, pub.Listen)}, routes...), CaddyOptions{EdgeSubnet: edge})
	if string(caddy.Files[0].Content) != string(want) {
		t.Errorf("caddy.json lacks the public route:\n%s", caddy.Files[0].Content)
	}
	if !strings.Contains(string(caddy.Files[0].Content), `"10.254.254.1:7701"`) {
		t.Error("no upstream at the gateway")
	}
	proxy, _, _ := ProxyAddresses(edge)
	if !maps.Equal(caddy.IPv4, map[string]string{EdgeNetwork: proxy.String()}) {
		t.Errorf("caddy IPv4 = %v, want %s pinned on sg-edge", caddy.IPv4, proxy)
	}
	if caddy.ConfigHash == "a88e060040baf3be28601ab11173b73fe87b7ad7c158cbc1c7d23f8fec7f81d3" {
		t.Error("pinning did not change sg-caddy's hash")
	}
	// A public hostname that is also an app route is refused.
	if _, _, err := Platform(conf, "default", "d-1", routes, nil, "", &PublicEntry{Hostname: "galerie.example.net", Listen: "10.254.254.1:7701"}, false, PlatformOptions{}); err == nil {
		t.Error("a public hostname equal to an app domain was accepted")
	}
}

func TestCloudflaredMarksItsTokenSecret(t *testing.T) {
	cs, _, err := Platform(conf, "default", "d-1", galerieRoutes(t), []string{"sg-galerie-default"}, tunToken, nil, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfd := cs[1]
	if cfd.Name != CloudflaredName || !slices.Equal(cfd.SecretEnv, []string{"TUNNEL_TOKEN"}) {
		t.Errorf("%s SecretEnv = %v", cfd.Name, cfd.SecretEnv)
	}
}

// A node that cannot roll gets exactly today's platform: the sha256 of its
// JSON was taken before the connector had a second slot, and again when
// the public route moved first in caddy.json, when its quiet log began to
// delete the Location header, when Cloudflare's headers began to be
// deleted from other peers, when they were deleted by the pattern Cf-*,
// with the names written with _, and when the logs stopped keeping request
// headers (each a Reload file: no container's ConfigHash changed).
func TestPlatformLegacyUnchanged(t *testing.T) {
	pub := &PublicEntry{Hostname: "sheerglass.example.net", Listen: "10.254.254.1:7701"}
	cs, nets, err := Platform(conf, "default", "d-1", galerieRoutes(t), []string{"sg-galerie-default"}, tunToken, pub, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(struct {
		Containers []model.Container
		Networks   []model.NetworkSpec
	}{cs, nets})
	if err != nil {
		t.Fatal(err)
	}
	const want = "23b40d16c8d8d05d59b1c281057300f35d0a9e2733c6994af09e29be68021eec"
	if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != want {
		t.Errorf("legacy platform sha256 = %s, want %s", got, want)
	}
}

func TestConnectorAddresses(t *testing.T) {
	for _, tc := range []struct {
		subnet, a, b string
		two          bool
	}{
		{"10.254.254.0/24", "10.254.254.2", "10.254.254.5", true},
		{"10.9.0.0/16", "10.9.0.2", "10.9.0.5", true},
		{"10.1.1.0/28", "10.1.1.2", "10.1.1.5", true},
		{"10.1.1.16/28", "10.1.1.18", "10.1.1.21", true},
		{"10.1.1.8/29", "10.1.1.10", "", false},
	} {
		a, b, two, err := ConnectorAddresses(tc.subnet)
		if err != nil || a.String() != tc.a || two != tc.two || (two && b.String() != tc.b) {
			t.Errorf("ConnectorAddresses(%s) = %v %v %v %v, want %s %s %v", tc.subnet, a, b, two, err, tc.a, tc.b, tc.two)
		}
		if !two {
			continue
		}
		cfd, dyn, _ := EdgeAddresses(tc.subnet)
		caddy, caddyPublic, _ := ProxyAddresses(tc.subnet)
		if a != cfd || b == caddy || b == caddyPublic || b == a || dyn.Contains(b) {
			t.Errorf("%s: b %s clashes (cloudflared %s, caddy %s, caddypublic %s, dynamic %s)", tc.subnet, b, cfd, caddy, caddyPublic, dyn)
		}
	}
	for _, bad := range []string{"10.0.0.0/30", "fd00::/64", "x"} {
		if _, _, _, err := ConnectorAddresses(bad); err == nil {
			t.Errorf("ConnectorAddresses(%s) succeeded", bad)
		}
	}
}

// A rolling node's connector has a second slot to roll into, its
// readiness as its health check, and a stop grace beyond its own; Caddy
// trusts both slots. The token stays in its env alone.
func TestPlatformRollingConnector(t *testing.T) {
	routes := galerieRoutes(t)
	cs, _, err := Platform(conf, "default", "d-1", routes, []string{"sg-galerie-default"}, tunToken, nil, true, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfd := byName(t, cs, CloudflaredName)
	if !slices.Equal(cfd.Cmd, []string{"tunnel", "--no-autoupdate", "--metrics", "0.0.0.0:20241", "run"}) {
		t.Errorf("cmd = %v", cfd.Cmd)
	}
	if h := cfd.Health; h == nil || h.HTTPPath != "/ready" || h.Port != 20241 || h.Cmd != nil || h.Interval != 0 || h.Timeout != 0 || h.Retries != 0 {
		t.Errorf("health = %+v", cfd.Health)
	}
	if !maps.Equal(cfd.IPv4, map[string]string{EdgeNetwork: "10.254.254.2"}) || !maps.Equal(cfd.IPv4Alt, map[string]string{EdgeNetwork: "10.254.254.5"}) {
		t.Errorf("IPv4 = %v, IPv4Alt = %v", cfd.IPv4, cfd.IPv4Alt)
	}
	if cfd.StopGrace != 35*time.Second || !cfd.Unaddressed {
		t.Errorf("stop grace = %v, unaddressed = %v", cfd.StopGrace, cfd.Unaddressed)
	}
	if byName(t, cs, CaddyName).Unaddressed {
		t.Error("caddy is Unaddressed")
	}
	if len(cfd.Ports) != 0 || !slices.Equal(cfd.Networks, []string{EdgeNetwork}) {
		t.Errorf("metrics must stay on sg-edge: ports %v, networks %v", cfd.Ports, cfd.Networks)
	}
	caddy := byName(t, cs, CaddyName)
	want, _ := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge, TwoSlots: true})
	if string(caddy.Files[0].Content) != string(want) {
		t.Errorf("caddy does not trust both slots:\n%s", caddy.Files[0].Content)
	}
	for _, c := range cs {
		b, _ := json.Marshal(struct {
			Cmd    []string
			Labels map[string]string
			Health *model.Health
			Files  []model.File
		}{c.Cmd, c.Labels, c.Health, c.Files})
		if strings.Contains(string(b), tunToken) {
			t.Errorf("%s carries the token outside its env", c.Name)
		}
	}
	// A /29 edge keeps one slot: the connector is as on a legacy node.
	small := conf
	small.EdgeSubnet = "10.1.1.8/29"
	cs, _, err = Platform(small, "default", "d-1", routes, nil, tunToken, nil, true, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cfd := byName(t, cs, CloudflaredName); cfd.IPv4Alt != nil || cfd.Health != nil || cfd.Unaddressed || !slices.Equal(cfd.Cmd, []string{"tunnel", "--no-autoupdate", "run"}) {
		t.Errorf("/29 connector = %+v %+v %v", cfd.IPv4Alt, cfd.Health, cfd.Cmd)
	}
}

// The public entry's route is the first route matching a host, before
// every app route, even one whose domain sorts first.
func TestPlatformPublicRouteFirst(t *testing.T) {
	routes := []Route{{Domain: "a.example.net", Upstream: "sg-a-web:80"}, {Domain: "zz.example.net", Upstream: "sg-z-web:80"}}
	pub := &PublicEntry{Hostname: "sheerglass.example.net", Listen: "10.254.254.1:7701"}
	cs, _, err := Platform(conf, "default", "d-1", routes, nil, tunToken, pub, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(byName(t, cs, CaddyName).Files[0].Content)
	p, a := strings.Index(conf, `"sheerglass.example.net"`), strings.Index(conf, `"a.example.net"`)
	if p < 0 || a < 0 || p > a {
		t.Errorf("public route at %d, app route at %d: the public route must come first", p, a)
	}
}

// A route whose domain is not one plain host is refused: in Caddy a
// wildcard or a placeholder matches other hosts.
func TestCaddyConfigRefusesANonHostDomain(t *testing.T) {
	for _, d := range []string{"*.example.net", "*", "{http.request.host}", "a.{x}.example.net", "Upper.example.net", "localhost"} {
		if _, err := CaddyConfig([]Route{{Domain: d, Upstream: "sg-a-web:80"}}, CaddyOptions{EdgeSubnet: edge}); err == nil {
			t.Errorf("CaddyConfig accepted a route for %q", d)
		}
	}
	if _, err := CaddyConfig([]Route{{Domain: "a.example.net", Upstream: "sg-a-web:80"}}, CaddyOptions{EdgeSubnet: edge}); err != nil {
		t.Errorf("CaddyConfig refused a plain host: %v", err)
	}
}
