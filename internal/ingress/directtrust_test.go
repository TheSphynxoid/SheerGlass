package ingress

import (
	"bytes"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

// directOptions are allowOptions with sg-caddypublic handing app domains
// to sg-caddy (direct mode).
func directOptions(two bool) CaddyOptions {
	o := allowOptions()
	o.TwoSlots = two
	_, o.DirectProxy, _ = ProxyAddresses(o.EdgeSubnet)
	return o
}

// In direct mode sg-caddy trusts sg-caddypublic's pinned address besides
// cloudflared's slots, and nothing else: as a proxy (so CF-Connecting-IP,
// which sg-caddypublic sets from the TCP peer, is the client address), in
// the strip of Cloudflare's headers, as an entry for an ips entry, and as
// an entry proxy whose own address is never a client's. An HTTPSOnly
// route still believes cloudflared alone.
func TestCaddyTrustsTheDirectProxy(t *testing.T) {
	routes := append(allowRoutes(t), Route{Domain: "sign-in.example.net", Upstream: "10.254.254.1:7701", HTTPSOnly: true})
	for _, two := range []bool{false, true} {
		b, err := CaddyConfig(routes, directOptions(two))
		if err != nil {
			t.Fatal(err)
		}
		cfg := decode(t, b)
		srv := servers(t, cfg)[serverName]
		a, alt, _, _ := ConnectorAddresses(edge)
		_, pub, _ := ProxyAddresses(edge)
		tunnel := []any{netip.PrefixFrom(a, 32).String()}
		if two {
			tunnel = append(tunnel, netip.PrefixFrom(alt, 32).String())
		}
		want := append(append([]any{}, tunnel...), netip.PrefixFrom(pub, 32).String())
		if got := srv["trusted_proxies"].(map[string]any)["ranges"]; !jsonEq(got, want) {
			t.Errorf("two=%v: trusted_proxies %v, want %v", two, got, want)
		}
		strip := srv["routes"].([]any)[0].(map[string]any)["match"].([]any)[0].(map[string]any)["not"].([]any)[0].(map[string]any)["remote_ip"].(map[string]any)["ranges"]
		if !jsonEq(strip, want) {
			t.Errorf("two=%v: Cloudflare's headers kept from %v, want %v", two, strip, want)
		}
		ips := 0
		matchersOf(cfg, func(m map[string]any) {
			if m["client_ip"] == nil {
				return
			}
			ips++
			if from, _ := m["remote_ip"].(map[string]any); from == nil || !jsonEq(from["ranges"], want) {
				t.Errorf("two=%v: ips matcher %v does not admit through both entries", two, m)
			}
			if !jsonEq(m["not"], []any{map[string]any{"client_ip": map[string]any{"ranges": want}}}) {
				t.Errorf("two=%v: ips matcher %v takes an entry proxy's own address for a client's", two, m)
			}
		})
		if ips != 2 {
			t.Errorf("two=%v: %d ips matchers, want 2", two, ips)
		}
		redirects, entries := 0, 0
		walk(srv, "", func(_, key string, val any) {
			if key != "remote_ip" {
				return
			}
			r := val.(map[string]any)["ranges"]
			switch {
			case jsonEq(r, tunnel):
				redirects++
			case jsonEq(r, want):
				entries++
			default:
				t.Errorf("two=%v: a remote_ip matcher has ranges %v", two, r)
			}
		})
		if redirects != 2 {
			t.Errorf("two=%v: %d matchers believe cloudflared alone, want the HTTPSOnly redirect's two", two, redirects)
		}
		if entries == 0 {
			t.Errorf("two=%v: no matcher names the entries", two)
		}
		// Sg-Via says entry for either entry.
		if raw := string(b); !strings.Contains(raw, `"sg_via": "entry"`) {
			t.Errorf("two=%v: no Sg-Via entry", two)
		}
	}
}

// Without DirectProxy nothing changes; an address that is not
// sg-caddypublic's pinned one is refused, never trusted.
func TestDirectProxyIsSgCaddypublicsAlone(t *testing.T) {
	o := allowOptions()
	plain, err := CaddyConfig(allowRoutes(t), o)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(sourcePath(t, "testdata/caddy-allow.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, golden) {
		t.Errorf("a config without DirectProxy changed")
	}
	caddy, _, _ := ProxyAddresses(edge)
	cfd, _, _ := EdgeAddresses(edge)
	for _, a := range []netip.Addr{caddy, cfd, netip.MustParseAddr("10.254.254.200"), netip.MustParseAddr("192.0.2.4"), netip.MustParseAddr("::ffff:10.254.254.4")} {
		o.DirectProxy = a
		if _, err := CaddyConfig(allowRoutes(t), o); err == nil {
			t.Errorf("DirectProxy %s accepted", a)
		}
	}
}

// StoredRoutes and a held app read a direct mode config back whole: its
// lists name both entries.
func TestStoredRoutesReadsDirectModeBack(t *testing.T) {
	want := allowRoutes(t)
	for i := range want {
		want[i].Allow = unnamed(want[i].Allow) // no token's name is in Caddy's config
	}
	b, err := CaddyConfig(allowRoutes(t), directOptions(true))
	if err != nil {
		t.Fatal(err)
	}
	got, err := StoredRoutes(stored(b))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("StoredRoutes = %+v, %v; want %+v", got, err, want)
	}
}
