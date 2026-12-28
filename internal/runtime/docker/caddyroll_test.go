package docker

import (
	"net/netip"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// No Caddy of the ingress is ever replaced start-first: two sg-caddy (or two
// sg-caddypublic) never run at once, so no request is checked by a Caddy
// whose lists, or whose address as the verifier's peer, are not the
// node's. Should one ever roll, the new container must hold the same lists
// and be a peer of the verifier before it serves (v0.21.0, carried from
// Tasks 5 and 13); this test then fails until it does.
func TestIngressCaddysNeverRollStartFirst(t *testing.T) {
	gate, err := ingress.NewAllow("gate.example.test", []spec.AllowEntry{{IPs: []string{"203.0.113.0/24"}}, {Token: "GATE"}})
	if err != nil {
		t.Fatal(err)
	}
	routes := []ingress.Route{
		{Domain: "open.example.test", Upstream: "sg-x-web:80"},
		{Domain: "gate.example.test", Upstream: "sg-x-gate:80", Allow: gate},
	}
	for _, c := range []struct {
		name   string
		conf   config.IngressConf
		public *ingress.PublicEntry
		o      ingress.PlatformOptions
	}{
		{"a local port", config.IngressConf{EdgeSubnet: config.DefaultEdgeSubnet, LocalPort: 7780, CaddyImage: "caddy:2"}, nil,
			ingress.PlatformOptions{Verifier: "10.254.254.1:702"}},
		{"no local port", config.IngressConf{EdgeSubnet: config.DefaultEdgeSubnet, CaddyImage: "caddy:2"}, nil,
			ingress.PlatformOptions{Verifier: "10.254.254.1:702"}},
		{"the public entry", config.IngressConf{EdgeSubnet: config.DefaultEdgeSubnet, CaddyImage: "caddy:2"},
			&ingress.PublicEntry{Hostname: "sheerglass.example.net", Listen: "10.254.254.1:7701"},
			ingress.PlatformOptions{Verifier: "10.254.254.1:702"}},
		{"direct mode", config.IngressConf{EdgeSubnet: config.DefaultEdgeSubnet, CaddyImage: "caddy:2"}, nil,
			ingress.PlatformOptions{Verifier: "10.254.254.1:702", Direct: true, BoxRanges: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}}},
	} {
		cs, _, err := ingress.Platform(c.conf, "default", "d-1", routes, []string{"sg-x-default"}, "tunnel-token", c.public, true, c.o)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		seen := false
		for _, x := range cs {
			if x.Name != ingress.CaddyName {
				continue
			}
			seen = true
			if start, why := rollMode(x); start {
				t.Errorf("%s: sg-caddy rolls start-first (%s)", c.name, why)
			}
		}
		if !seen {
			t.Errorf("%s: no sg-caddy in the platform", c.name)
		}
	}
	pub, _, err := ingress.DirectPlatform(config.IngressConf{EdgeSubnet: config.DefaultEdgeSubnet, CaddyImage: "caddy:2"}, "default", "d-1",
		ingress.DirectEntry{Hostname: "sheerglass.example.net", Listen: "10.254.254.1:7701", Apps: []string{"gate.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if start, why := rollMode(pub); start {
		t.Errorf("sg-caddypublic rolls start-first (%s)", why)
	}
}
