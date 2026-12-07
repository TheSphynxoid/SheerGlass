package api

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestPublicListenNotLocal(t *testing.T) {
	const edge = "10.254.254.0/24"
	if p := PublicListenNotLocal("10.254.254.128:7701", edge, addrs("127.0.0.1", "10.254.254.128")); p != "" {
		t.Errorf("a local address: %q", p)
	}
	// A new box: sg-edge's gateway is .1, and .128 is a container's.
	p := PublicListenNotLocal("10.254.254.128:7701", edge, addrs("127.0.0.1", "10.254.254.1"))
	if !strings.Contains(p, "not an address of this host") || !strings.Contains(p, "10.254.254.1:7701") {
		t.Errorf("new box: %q, want it to name 10.254.254.1:7701", p)
	}
	// No sg-edge yet: the command that prints its gateway.
	p = PublicListenNotLocal("10.254.254.1:7701", edge, addrs("127.0.0.1"))
	if !strings.Contains(p, "docker network inspect sg-edge") {
		t.Errorf("no sg-edge: %q", p)
	}
	if gw, ok := EdgeGatewayHere(edge, addrs("192.168.1.5", "10.254.254.128")); !ok || gw.String() != "10.254.254.128" {
		t.Errorf("EdgeGatewayHere = %v %v", gw, ok)
	}
}

// localFixture is publicEntryFixture whose host holds the addresses *held.
func localFixture(t *testing.T, listen string, held *[]netip.Addr) *fixture {
	t.Helper()
	cf := newFakeCloudflare()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Cloudflare = cf
		o.PublicListen = listen
		o.Now = clock.Now
		o.LocalAddrs = func() ([]netip.Addr, error) { return *held, nil }
	})
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value"}, false)
	mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	return f
}

// On a new box (gateway .1) a public_listen of .128 is a container's
// address: turning the public entry on is refused, naming the gateway.
func TestPublicModeRefusedWhenPublicListenIsNotThisHosts(t *testing.T) {
	held := addrs("127.0.0.1", "10.254.254.1")
	f := localFixture(t, "10.254.254.128:7701", &held)
	for _, mode := range []string{"tunnel", "direct"} {
		_, err := enablePublic(t, f, mode)
		if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "10.254.254.1:7701") {
			t.Errorf("%s: err = %v, want a refusal naming 10.254.254.1:7701", mode, err)
		}
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
}

// An address that stops being this host's is no longer routed to, in
// either mode, and Status says so; once it is back, the next compose
// routes again.
func TestPublicRouteNeedsPublicListenOnThisHost(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			held := addrs("127.0.0.1", "10.254.254.1")
			f := localFixture(t, publicListen, &held)
			ctx := context.Background()
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			routed := func() bool {
				a, _ := storedAssignment(t, f)
				if mode == "direct" {
					c, ok := container(a, ingress.CaddyPublicName)
					return ok && strings.Contains(string(c.Files[0].Content), publicListen)
				}
				_, conf := caddyJSON(t, a)
				return strings.Contains(conf, `"dial": "`+publicListen+`"`)
			}
			if !routed() {
				t.Fatal("fixture: not routed while local")
			}
			held = addrs("127.0.0.1")
			if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
				t.Fatal(err)
			}
			if routed() {
				t.Error("routed to an address that is not this host's")
			}
			var msg string
			for _, w := range statusWarnings(t, f) {
				if w.Kind == WarnPublicListenNotLocal {
					msg = w.Message
				}
			}
			if !strings.Contains(msg, "docker network inspect sg-edge") || !strings.Contains(msg, "not routed") {
				t.Errorf("warning = %q", msg)
			}
			held = addrs("127.0.0.1", "10.254.254.1")
			if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
				t.Fatal(err)
			}
			if !routed() {
				t.Error("not routed again once the address is back")
			}
			for _, w := range statusWarnings(t, f) {
				if w.Kind == WarnPublicListenNotLocal {
					t.Errorf("warning while local: %s", w.Message)
				}
			}
		})
	}
}
