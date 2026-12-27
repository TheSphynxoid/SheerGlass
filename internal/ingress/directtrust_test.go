package ingress

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// directOptions are allowOptions with sg-caddypublic handing app domains
// to sg-caddy (direct mode).
func directOptions(two bool) CaddyOptions {
	o := allowOptions()
	o.TwoSlots = two
	_, o.DirectProxy, _ = ProxyAddresses(o.EdgeSubnet)
	o.BoxRanges = []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24"), netip.MustParsePrefix("fd00:50::/64")}
	return o
}

// insideRanges are the client ranges on the box itself that directOptions
// name: sg-edge, Docker's default address pools and the app networks'
// pinned ranges.
var insideRanges = []any{edge, "172.16.0.0/12", "192.168.0.0/16", "10.50.0.0/24", "fd00:50::/64"}

// In direct mode a client address on the box itself (sg-edge's gateway, a
// container of Docker's pools or of an app network's pinned range, reaching
// sg-caddypublic through the box's published ports) passes no ips entry and
// is no entry's client for the verifier (Sg-Via other), whatever range the
// entry names: one route marks it (sg_inside), and every ips matcher and
// the Sg-Via entry matcher refuse the mark. A token entry still holds.
func TestDirectInsideNeverPassesIPs(t *testing.T) {
	b, err := CaddyConfig(allowRoutes(t), directOptions(true))
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, b)
	rs := servers(t, cfg)[serverName]["routes"].([]any)
	mark := rs[1].(map[string]any)
	want := map[string]any{
		"match":  []any{map[string]any{"client_ip": map[string]any{"ranges": insideRanges}}},
		"handle": []any{map[string]any{"handler": "vars", "sg_inside": "1"}},
	}
	if !jsonEq(mark, want) {
		t.Errorf("second route = %v, want the mark %v", mark, want)
	}
	refused := map[string]any{"vars": map[string]any{"sg_inside": []any{"1"}}}
	ips := 0
	matchersOf(cfg, func(m map[string]any) {
		if m["client_ip"] == nil || m["host"] == nil {
			return
		}
		ips++
		not, _ := m["not"].([]any)
		if len(not) != 2 || !jsonEq(not[1], refused) {
			t.Errorf("ips matcher %v admits a client on the box", m)
		}
	})
	if ips != 2 {
		t.Errorf("%d ips matchers, want 2", ips)
	}
	via := 0
	for _, r := range rs {
		raw, _ := json.Marshal(r)
		if !strings.Contains(string(raw), `"sg_via":"entry"`) {
			continue
		}
		for _, sr := range r.(map[string]any)["handle"].([]any)[0].(map[string]any)["routes"].([]any) {
			sm := sr.(map[string]any)
			if h := sm["handle"].([]any)[0].(map[string]any); h["sg_via"] != "entry" {
				continue
			}
			via++
			m := sm["match"].([]any)[0].(map[string]any)
			if !jsonEq(m["not"], []any{refused}) {
				t.Errorf("Sg-Via entry matcher %v takes a client on the box for the entry's", m)
			}
		}
	}
	if via != 4 { // bearer, header, and, mixed
		t.Errorf("%d Sg-Via entry matchers, want 4", via)
	}
	// Without DirectProxy there is no mark, whatever BoxRanges say.
	o := allowOptions()
	o.BoxRanges = directOptions(true).BoxRanges
	plain, err := CaddyConfig(allowRoutes(t), o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "sg_inside") {
		t.Error("a config without DirectProxy marks clients on the box")
	}
}

// A held app's list is kept around live's proxy in direct mode too, the
// mark of a client on the box with it.
func TestHeldAppKeepsItsAllowInDirectMode(t *testing.T) {
	held := func(h string) bool { return h == "sg-erin-shop-web" }
	list := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}}, spec.AllowEntry{Token: "GATE"})
	live, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80"}}, directOptions(true))
	if err != nil {
		t.Fatal(err)
	}
	conf, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:8080", Allow: list}}, directOptions(true))
	if err != nil {
		t.Fatal(err)
	}
	got, err := KeepRoutes(conf, live, held)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := StoredRoutes(stored(got))
	if err != nil {
		t.Fatalf("the kept config does not read back: %v", err)
	}
	want := Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: unnamed(list)}
	if len(rs) != 1 || !reflect.DeepEqual(rs[0], want) {
		t.Errorf("kept %s, want %s", show(rs), show([]Route{want}))
	}
	if !strings.Contains(string(got), `"sg_inside"`) {
		t.Error("the kept config lost the mark of a client on the box")
	}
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
			if m["client_ip"] == nil || m["host"] == nil { // the mark of a client on the box has no host
				return
			}
			ips++
			if from, _ := m["remote_ip"].(map[string]any); from == nil || !jsonEq(from["ranges"], want) {
				t.Errorf("two=%v: ips matcher %v does not admit through both entries", two, m)
			}
			if not, _ := m["not"].([]any); len(not) == 0 || !jsonEq(not[0], map[string]any{"client_ip": map[string]any{"ranges": want}}) {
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
