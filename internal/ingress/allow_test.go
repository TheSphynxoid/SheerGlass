package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// testVerifier is where the configs of these tests send the verifier's
// subrequest: the edge gateway and the verifier's port.
const testVerifier = "10.254.254.1:7702"

func allowOf(t *testing.T, domain string, l ...spec.AllowEntry) *Allow {
	t.Helper()
	a, err := NewAllow(domain, l)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// allowRoutes are one route for each shape an entry has, and one without
// a list.
func allowRoutes(t *testing.T) []Route {
	t.Helper()
	r := func(domain string, l ...spec.AllowEntry) Route {
		return Route{Domain: domain, Upstream: "sg-shop-web:8080", Allow: allowOf(t, domain, l...)}
	}
	mixed := r("mixed.example.net",
		spec.AllowEntry{Token: "A_GATE"},
		spec.AllowEntry{IPs: []string{"192.0.2.0/24"}},
		spec.AllowEntry{Token: "B_GATE", Header: "x-gate"},
		spec.AllowEntry{IPs: []string{"198.51.100.0/24"}, Token: "C_GATE"})
	mixed.Fallback = "sg-shop-web-old:8080"
	mixed.LogPaths = true
	return []Route{
		{Domain: "open.example.net", Upstream: "sg-shop-web:8080"},
		r("ips.example.net", spec.AllowEntry{IPs: []string{"203.0.113.0/24", "2001:db8::/48"}}),
		r("bearer.example.net", spec.AllowEntry{Token: "GATE"}),
		r("header.example.net", spec.AllowEntry{Token: "GATE", Header: "X-Gate"}),
		r("and.example.net", spec.AllowEntry{IPs: []string{"198.51.100.0/24"}, Token: "GATE"}),
		mixed,
	}
}

func allowOptions() CaddyOptions {
	return CaddyOptions{EdgeSubnet: edge, TwoSlots: true, Verifier: testVerifier}
}

func TestAllowConfigGolden(t *testing.T) {
	got, err := CaddyConfig(allowRoutes(t), allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	golden := sourcePath(t, "testdata/caddy-allow.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("caddy config differs from %s (run with -update after checking):\n%s", golden, got)
	}
}

// A config without a list is today's, byte for byte, whatever the options
// say of a verifier.
func TestNoAllowNoChange(t *testing.T) {
	golden, err := os.ReadFile(sourcePath(t, "testdata/caddy_galerie.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []CaddyOptions{{EdgeSubnet: edge}, {EdgeSubnet: edge, Verifier: testVerifier}} {
		got, err := CaddyConfig(galerieRoutes(t), o)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, golden) {
			t.Errorf("with %+v the config without a list changed:\n%s", o, got)
		}
		if strings.Contains(string(got), verifyVar) || strings.Contains(string(got), `"errors"`) {
			t.Errorf("with %+v a config without a list has the verifier's parts", o)
		}
	}
	// A list of addresses alone needs no verifier and adds no errors routes.
	ips := []Route{{Domain: "ips.example.net", Upstream: "sg-a-web:80",
		Allow: allowOf(t, "ips.example.net", spec.AllowEntry{IPs: []string{"203.0.113.0/24"}})}}
	b, err := CaddyConfig(ips, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"errors"`) || strings.Contains(string(b), VerifierPath) {
		t.Errorf("an address list has the verifier's parts:\n%s", b)
	}
}

// eachObject calls fn with every object in v, at any depth.
func eachObject(v any, fn func(m map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x)
		for _, e := range x {
			eachObject(e, fn)
		}
	case []any:
		for _, e := range x {
			eachObject(e, fn)
		}
	}
}

// matchersOf calls fn with every matcher set in cfg, at any depth.
func matchersOf(cfg map[string]any, fn func(m map[string]any)) {
	eachObject(cfg, func(o map[string]any) {
		if sets, ok := o["match"].([]any); ok {
			for _, s := range sets {
				if m, ok := s.(map[string]any); ok {
					fn(m)
				}
			}
		}
	})
}

// An ips entry holds only for a request that came through the entry: every
// matcher on client_ip stands beside remote_ip in the trusted proxies, and
// the trusted proxies are cloudflared's slots alone.
func TestIPsOnlyThroughTheEntry(t *testing.T) {
	for _, two := range []bool{false, true} {
		o := allowOptions()
		o.TwoSlots = two
		b, err := CaddyConfig(allowRoutes(t), o)
		if err != nil {
			t.Fatal(err)
		}
		cfg := decode(t, b)
		srv := servers(t, cfg)[serverName]
		trusted := srv["trusted_proxies"].(map[string]any)["ranges"]
		a, alt, _, _ := ConnectorAddresses(edge)
		want := []any{netip.PrefixFrom(a, 32).String()}
		if two {
			want = append(want, netip.PrefixFrom(alt, 32).String())
		}
		if !jsonEq(trusted, want) {
			t.Fatalf("trusted proxies %v, want cloudflared's slots %v", trusted, want)
		}
		n := 0
		matchersOf(cfg, func(m map[string]any) {
			if m["client_ip"] == nil {
				return
			}
			n++
			from, _ := m["remote_ip"].(map[string]any)
			if from == nil || !jsonEq(from["ranges"], want) {
				t.Errorf("client_ip matcher %v without remote_ip in the trusted proxies", m)
			}
			// A client address that is still an entry proxy's own (it sent
			// no CF-Connecting-IP, or one that does not parse) passes no
			// entry, whatever range covers the edge.
			if !jsonEq(m["not"], []any{map[string]any{"client_ip": map[string]any{"ranges": want}}}) {
				t.Errorf("client_ip matcher %v does not refuse an entry proxy's own address", m)
			}
			if m["host"] == nil {
				t.Errorf("client_ip matcher %v names no host", m)
			}
		})
		if n != 2 { // ips.example.net and mixed's second entry
			t.Errorf("%d client_ip matchers, want 2", n)
		}
	}
}

// A route with a list ends with a 403 for its host, and its token headers,
// their _ spellings and Sg-* never reach the app.
func TestAllowRouteShape(t *testing.T) {
	b, err := CaddyConfig(allowRoutes(t), allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, b)
	srv := servers(t, cfg)[serverName]
	rs := srv["routes"].([]any)
	last := map[string]any{}
	for _, r := range rs {
		if d, ok := routeDomain(r); ok {
			last[d] = r
		}
	}
	for _, d := range []string{"ips.example.net", "bearer.example.net", "header.example.net", "and.example.net", "mixed.example.net"} {
		r, _ := last[d].(map[string]any)
		h, _ := r["handle"].([]any)
		if len(h) != 1 || !jsonEq(h[0], map[string]any{"handler": "static_response", "status_code": 403, "body": ForbiddenBody,
			"headers": map[string]any{"Content-Type": []any{"text/plain; charset=utf-8"}}}) {
			t.Errorf("%s: last route %v, want the fixed 403", d, r)
		}
	}
	// Every proxy to the app of mixed deletes its token headers.
	n := 0
	eachObject(cfg, func(m map[string]any) {
		if m["handler"] != "reverse_proxy" || m["handle_response"] != nil {
			return
		}
		ups, _ := json.Marshal(m["upstreams"])
		if !strings.Contains(string(ups), "sg-shop-web-old") {
			return
		}
		n++
		hdrs, _ := m["headers"].(map[string]any)
		req, _ := hdrs["request"].(map[string]any)
		del, _ := req["delete"].([]any)
		for _, h := range []string{"Authorization", "X-Gate", "X_gate", "Sg-*", "Sg_*"} {
			if !slices.Contains(del, any(h)) {
				t.Errorf("mixed's proxy to the app keeps %s: deletes %v", h, del)
			}
		}
	})
	if n != 2 { // its ips entry and the verifier's 200
		t.Errorf("%d proxies to mixed's app, want 2", n)
	}
	// Only the verifier's subrequest has timeouts: a proxy to an app behind
	// a list buffers nothing and cuts nothing, as one without.
	eachObject(cfg, func(m map[string]any) {
		if m["handler"] != "reverse_proxy" || m["handle_response"] != nil {
			return
		}
		if m["flush_interval"] != float64(-1) || m["transport"] != nil {
			t.Errorf("a proxy to an app has flush_interval %v and transport %v", m["flush_interval"], m["transport"])
		}
	})
	// The errors routes: the verifier's outcome is the 403, any other error
	// its own status.
	errs, _ := srv["errors"].(map[string]any)
	if !jsonEq(errs["routes"], errorRoutes()) {
		t.Errorf("errors routes %v", errs)
	}
}

// A request that carries none of the list's token headers is the fixed 403
// before the subrequest: the verifier is never asked for it.
func TestNoTokenHeaderIsRefusedBeforeTheVerifier(t *testing.T) {
	b, err := CaddyConfig(allowRoutes(t)[5:], allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	var sub []any
	eachObject(decode(t, b), func(m map[string]any) {
		if m["handler"] == "subroute" {
			sub, _ = m["routes"].([]any)
		}
	})
	if len(sub) != 4 {
		t.Fatalf("the verifier's subroute has %d routes, want 4", len(sub))
	}
	want := map[string]any{
		"match": []any{map[string]any{"not": []any{
			map[string]any{"header": map[string]any{"Authorization": []any{}}},
			map[string]any{"header": map[string]any{"X-Gate": []any{}}},
		}}},
		"handle":   []any{forbidden()},
		"terminal": true,
	}
	if !jsonEq(sub[2], want) {
		t.Errorf("the route before the subrequest is %v, want %v", sub[2], want)
	}
	h, _ := sub[3].(map[string]any)["handle"].([]any)
	if len(h) != 1 || h[0].(map[string]any)["handler"] != "reverse_proxy" {
		t.Errorf("the subrequest is not after it: %v", sub[3])
	}
}

// The subrequest to the verifier: GET VerifierPath, the headers cleared but
// the route, the way in, the client and the token slots.
func TestVerifierSubrequest(t *testing.T) {
	b, err := CaddyConfig(allowRoutes(t)[5:], allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	eachObject(decode(t, b), func(m map[string]any) {
		if m["handler"] == "reverse_proxy" && m["handle_response"] != nil {
			v = m
		}
	})
	if v == nil {
		t.Fatal("no subrequest to the verifier")
	}
	if !jsonEq(v["upstreams"], []any{map[string]any{"dial": testVerifier}}) {
		t.Errorf("upstreams %v", v["upstreams"])
	}
	if !jsonEq(v["rewrite"], map[string]any{"method": "GET", "uri": VerifierPath + "?"}) {
		t.Errorf("rewrite %v", v["rewrite"])
	}
	want := map[string]any{
		"delete": []any{"*"},
		"set": map[string]any{
			"Sg-Route":               []any{"mixed.example.net"},
			"Sg-Via":                 []any{"{http.vars." + viaVar + "}"},
			"Sg-Client":              []any{"{http.vars.client_ip}"},
			"Sg-Token-Authorization": []any{"{http.request.header.Authorization}"},
			"Sg-Token-X-Gate":        []any{"{http.request.header.X-Gate}"},
			"User-Agent":             []any{""},
		},
	}
	if got := v["headers"].(map[string]any)["request"]; !jsonEq(got, want) {
		t.Errorf("request headers %v, want %v", got, want)
	}
	if !jsonEq(v["transport"], map[string]any{"protocol": "http", "dial_timeout": "1s", "response_header_timeout": "2s", "compression": false}) {
		t.Errorf("transport %v", v["transport"])
	}
	if !jsonEq(v["load_balancing"], map[string]any{"try_duration": "5s", "try_interval": "250ms"}) {
		t.Errorf("load_balancing %v", v["load_balancing"])
	}
}

func TestNewAllow(t *testing.T) {
	if a, err := NewAllow("a.example.net", nil); a != nil || err != nil {
		t.Errorf("no list = %+v, %v; want nil", a, err)
	}
	a := allowOf(t, "a.example.net",
		spec.AllowEntry{Token: "B", Header: "x-gate"},
		spec.AllowEntry{IPs: []string{"192.0.2.0/24"}},
		spec.AllowEntry{Token: "A"},
		spec.AllowEntry{Token: "C", Header: "X-Gate"},
		spec.AllowEntry{Token: "D", Header: "X-Other"})
	want := &Allow{RouteID: "a.example.net", TokenHeaders: []string{"Authorization", "X-Gate", "X-Other"}, Entries: []AllowRule{
		{Slot: 1, Token: "B"}, {Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Slot: -1}, {Slot: 0, Token: "A"}, {Slot: 1, Token: "C"}, {Slot: 2, Token: "D"},
	}}
	if !reflect.DeepEqual(a, want) || !a.NeedsVerifier() {
		t.Errorf("NewAllow = %+v, want %+v", a, want)
	}
	if allowOf(t, "a.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}}).NeedsVerifier() {
		t.Error("an address list needs the verifier")
	}
	for name, l := range map[string][]spec.AllowEntry{
		"empty":          {},
		"empty entry":    {{}},
		"bad range":      {{IPs: []string{"192.0.2.1/24"}}},
		"every address":  {{IPs: []string{"0.0.0.0/0"}}},
		"mapped":         {{IPs: []string{"::ffff:192.0.2.0/120"}}},
		"authorization":  {{Token: "A", Header: "Authorization"}},
		"reserved":       {{Token: "A", Header: "Sg-Route"}},
		"value as token": {{Token: "s3cr3t value"}},
		"header alone":   {{Header: "X-Gate"}},
	} {
		if a, err := NewAllow("a.example.net", l); err == nil {
			t.Errorf("%s: NewAllow = %+v", name, a)
		} else if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: the error repeats the token: %v", name, err)
		}
	}
	nine := make([]spec.AllowEntry, 9)
	for i := range nine {
		nine[i] = spec.AllowEntry{Token: fmt.Sprintf("T%d", i), Header: fmt.Sprintf("X-T%d", i)}
	}
	if _, err := NewAllow("a.example.net", nine); err == nil {
		t.Error("nine token conditions accepted")
	}
}

// A list that can't be built closes its own route, and only it: every
// request to its host gets the fixed 403, and the other routes of the config
// stand, so that one app's list never stops the ingress of the others.
func TestUnbuildableListIsClosed(t *testing.T) {
	ok := allowOf(t, "a.example.net", spec.AllowEntry{Token: "A"})
	open := Route{Domain: "open.example.net", Upstream: "sg-b:80"}
	for name, tc := range map[string]struct {
		r Route
		o CaddyOptions
	}{
		"no verifier":    {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: ok}, CaddyOptions{EdgeSubnet: edge}},
		"another route":  {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: allowOf(t, "b.example.net", spec.AllowEntry{Token: "A"})}, allowOptions()},
		"no entry":       {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net"}}, allowOptions()},
		"empty rule":     {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Slot: -1}}}}, allowOptions()},
		"slot past end":  {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Slot: 0}}}}, allowOptions()},
		"placeholder":    {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Slot: 0}}, TokenHeaders: []string{"X-{a}"}}}, allowOptions()},
		"every address":  {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Slot: -1}}}}, allowOptions()},
		"unused header":  {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Slot: 0}}, TokenHeaders: []string{"Authorization", "X-Gate"}}}, allowOptions()},
		"auth not first": {Route{Domain: "a.example.net", Upstream: "sg-a:80", Allow: &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Slot: 0}, {Slot: 1}}, TokenHeaders: []string{"X-Gate", "Authorization"}}}, allowOptions()},
		"closed":         {Route{Domain: "a.example.net", Closed: true}, CaddyOptions{EdgeSubnet: edge}},
	} {
		b, err := CaddyConfig([]Route{tc.r, open}, tc.o)
		if err != nil {
			t.Errorf("%s: CaddyConfig: %v", name, err)
			continue
		}
		var group []any
		rs, _ := serverRoutes(decode(t, b))
		for _, r := range rs {
			if d, ok := routeDomain(r); ok && d == "a.example.net" {
				group = append(group, r)
			}
		}
		want := []any{map[string]any{"match": []any{map[string]any{"host": []any{"a.example.net"}}}, "handle": []any{forbidden()}, "terminal": true}}
		if !jsonEq(group, want) {
			t.Errorf("%s: a.example.net is %v, want the fixed 403 alone", name, group)
		}
		got, err := StoredRoutes(stored(b))
		if err != nil || len(got) != 2 || !reflect.DeepEqual(got[0], Route{Domain: "a.example.net", Closed: true}) || !reflect.DeepEqual(got[1], open) {
			t.Errorf("%s: StoredRoutes = %s, %v; want a.example.net closed and the other route as it is", name, show(got), err)
		}
	}
	// What is wrong with the options is an error.
	if _, err := CaddyConfig([]Route{{Domain: "a.example.net", Upstream: "sg-a:80", Allow: ok}}, CaddyOptions{EdgeSubnet: edge, Verifier: "10.0.0.1"}); err == nil {
		t.Error("a verifier that is not address:port accepted")
	}
}

// Every spelling of a token header (each - written - or _, in any case,
// as Go's server keeps it) is deleted before the app: CGI-style app
// servers read X-Api_key, X_api-Key and X_api_key all as X-Api-Key.
func TestEverySpellingOfATokenHeaderDeleted(t *testing.T) {
	r := Route{Domain: "a.example.net", Upstream: "sg-a:80",
		Allow: allowOf(t, "a.example.net", spec.AllowEntry{Token: "A", Header: "x-api-key"}, spec.AllowEntry{Token: "B", Header: "X-One-Two-Three-Four"},
			spec.AllowEntry{Token: "C", Header: "X-Telegram-Bot-Api-Secret-Token"})}
	del := tokenHeaderDeletes(r.Allow)
	for _, h := range []string{"X-Api-Key", "X_api-Key", "X-Api_key", "X_api_key", "x_API-kEY",
		"X-One-Two-Three-Four", "X_one_two_three_four", "X-One_two-Three_four", "x_one-two_three-four",
		"X-Telegram-Bot-Api-Secret-Token", "X_telegram_bot_api_secret_token", "x-telegram_BOT-api_secret-TOKEN"} {
		if !slices.Contains(del, http.CanonicalHeaderKey(h)) {
			t.Errorf("%s (kept as %s) is not deleted: %v", h, http.CanonicalHeaderKey(h), del)
		}
	}
	if n := len(del); n != 4+16+32+2 {
		t.Errorf("%d deletes, want every spelling once and Sg-*, Sg_*: %v", n, del)
	}
}

// randomAllow is a list as Validate accepts one.
func randomAllow(rng *rand.Rand) []spec.AllowEntry {
	headers := []string{"", "", "X-Gate", "x-api-key", "X-Second-Gate"}
	l := make([]spec.AllowEntry, 1+rng.IntN(5))
	tokens := 0
	for i := range l {
		var e spec.AllowEntry
		switch rng.IntN(3) {
		case 0:
			e.IPs = randomPrefixes(rng)
		case 1:
			e.Token = fmt.Sprintf("GATE_%d", rng.IntN(3))
			e.Header = headers[rng.IntN(len(headers))]
		default:
			e.IPs = randomPrefixes(rng)
			e.Token = fmt.Sprintf("GATE_%d", rng.IntN(3))
			e.Header = headers[rng.IntN(len(headers))]
		}
		if e.Token != "" {
			tokens++
		}
		l[i] = e
	}
	return l
}

func randomPrefixes(rng *rand.Rand) []string {
	var out []string
	seen := map[string]bool{}
	for range 1 + rng.IntN(3) {
		var p netip.Prefix
		if rng.IntN(2) == 0 {
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(1 + rng.IntN(220)), byte(rng.IntN(256)), byte(rng.IntN(256)), 0}), 8+rng.IntN(25)).Masked()
		} else {
			p = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(rng.IntN(256)), byte(rng.IntN(256))}), 32+rng.IntN(97)).Masked()
		}
		if !seen[p.String()] {
			seen[p.String()] = true
			out = append(out, p.String())
		}
	}
	return out
}

func stored(b []byte) model.Container {
	return model.Container{Files: []model.File{{Path: CaddyConfigPath, Content: b}}}
}

// Random lists, with and without a fallback, logged paths and the public
// route, come back from the stored config as they were written.
func TestStoredRoutesReadsAllowBack(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 12))
	for i := range 300 {
		var want []Route
		for j := range 1 + rng.IntN(4) {
			d := fmt.Sprintf("r%d-%d.example.net", i, j)
			r := Route{Domain: d, Upstream: fmt.Sprintf("sg-a-web%d:80", j), LogPaths: rng.IntN(2) == 0}
			if rng.IntN(3) == 0 {
				r.Fallback = fmt.Sprintf("sg-a-old%d:80", j)
			}
			if rng.IntN(4) != 0 {
				r.Allow = allowOf(t, d, randomAllow(rng)...)
			}
			want = append(want, r)
		}
		o := CaddyOptions{EdgeSubnet: "172.31.0.0/24", TwoSlots: rng.IntN(2) == 0, Verifier: "172.31.0.1:7702"}
		b, err := CaddyConfig(append([]Route{PublicRoute("sign-in.example.net", "172.31.0.1:7701")}, want...), o)
		if err != nil {
			t.Fatal(err)
		}
		got, err := StoredRoutes(stored(b))
		if err != nil {
			t.Fatalf("StoredRoutes: %v\n%s", err, b)
		}
		read := slices.Clone(want)
		for i := range read {
			read[i].Allow = unnamed(read[i].Allow)
		}
		if len(got) != len(want)+1 || !reflect.DeepEqual(got[1:], read) {
			t.Fatalf("StoredRoutes = %s\nwant %s", show(got), show(want))
		}
	}
}

func show(rs []Route) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "%+v", r)
		if r.Allow != nil {
			fmt.Fprintf(&b, " allow %+v", *r.Allow)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// A stored list that is not what SheerGlass writes is an error, never a
// route without its list (or with less of it).
func TestStoredRoutesRefusesAnAllowItCannotRead(t *testing.T) {
	b, err := CaddyConfig(allowRoutes(t), allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	want, err := StoredRoutes(stored(b))
	if err != nil {
		t.Fatal(err)
	}
	type damage struct {
		name string
		do   func(cfg map[string]any)
	}
	routesOf := func(cfg map[string]any) []any { rs, _ := serverRoutes(cfg); return rs }
	at := func(cfg map[string]any, domain string, k int) map[string]any {
		n := 0
		for _, r := range routesOf(cfg) {
			if d, ok := routeDomain(r); ok && d == domain {
				if n == k {
					return r.(map[string]any)
				}
				n++
			}
		}
		t.Fatalf("no route %d of %s", k, domain)
		return nil
	}
	drop := func(cfg map[string]any, domain string, k int) {
		r := at(cfg, domain, k)
		rs := routesOf(cfg)
		setServerRoutes(cfg, slices.DeleteFunc(rs, func(x any) bool {
			m, _ := x.(map[string]any)
			return reflect.ValueOf(m).Pointer() == reflect.ValueOf(r).Pointer()
		}))
	}
	verifyRoute := func(cfg map[string]any, domain string) map[string]any {
		var v map[string]any
		eachObject(at(cfg, domain, 0), func(m map[string]any) {
			if m["handler"] == "reverse_proxy" && m["handle_response"] != nil {
				v = m
			}
		})
		if v == nil {
			t.Fatalf("%s has no subrequest", domain)
		}
		return v
	}
	for _, d := range []damage{
		{"the 403 dropped", func(cfg map[string]any) { drop(cfg, "ips.example.net", 1) }},
		{"the ips route dropped", func(cfg map[string]any) { drop(cfg, "ips.example.net", 0) }},
		{"the verifier route dropped", func(cfg map[string]any) { drop(cfg, "bearer.example.net", 0) }},
		{"a range widened", func(cfg map[string]any) {
			m := at(cfg, "ips.example.net", 0)["match"].([]any)[0].(map[string]any)
			m["client_ip"] = map[string]any{"ranges": []any{"0.0.0.0/0"}}
		}},
		{"remote_ip dropped", func(cfg map[string]any) {
			delete(at(cfg, "ips.example.net", 0)["match"].([]any)[0].(map[string]any), "remote_ip")
		}},
		{"the declaration dropped", func(cfg map[string]any) {
			eachObject(at(cfg, "mixed.example.net", 1), func(m map[string]any) { delete(m, allowVar) })
		}},
		{"a declared header changed", func(cfg map[string]any) {
			eachObject(at(cfg, "mixed.example.net", 1), func(m map[string]any) {
				if decl, ok := m[allowVar].(map[string]any); ok {
					decl["headers"] = []any{"Authorization", "X-Other"}
				}
			})
		}},
		{"a declared address entry dropped", func(cfg map[string]any) {
			eachObject(at(cfg, "mixed.example.net", 1), func(m map[string]any) {
				if decl, ok := m[allowVar].(map[string]any); ok {
					decl["entries"] = slices.Delete(decl["entries"].([]any), 1, 2)
				}
			})
		}},
		{"the tokenless 403 dropped", func(cfg map[string]any) {
			eachObject(at(cfg, "mixed.example.net", 1), func(m map[string]any) {
				if m["handler"] == "subroute" {
					m["routes"] = slices.Delete(m["routes"].([]any), 2, 3)
				}
			})
		}},
		{"a token header dropped from the tokenless 403", func(cfg map[string]any) {
			eachObject(at(cfg, "mixed.example.net", 1), func(m map[string]any) {
				if n, ok := m["not"].([]any); ok {
					m["not"] = n[:1]
				}
			})
		}},
		{"the 200 opened to every status", func(cfg map[string]any) {
			hr := verifyRoute(cfg, "bearer.example.net")["handle_response"].([]any)
			delete(hr[0].(map[string]any), "match")
		}},
		{"the token header not deleted", func(cfg map[string]any) {
			eachObject(at(cfg, "header.example.net", 0), func(m map[string]any) {
				if m["handler"] == "reverse_proxy" && m["handle_response"] == nil {
					req := m["headers"].(map[string]any)["request"].(map[string]any)
					req["delete"] = slices.DeleteFunc(req["delete"].([]any), func(x any) bool { return x == "X-Gate" })
				}
			})
		}},
		{"the errors routes dropped", func(cfg map[string]any) { delete(server(cfg), "errors") }},
		{"a stray route between", func(cfg map[string]any) {
			rs := routesOf(cfg)
			i := slices.IndexFunc(rs, func(x any) bool { d, _ := routeDomain(x); return d == "ips.example.net" })
			stray := map[string]any{"match": []any{map[string]any{"host": []any{"ips.example.net"}}},
				"handle": []any{map[string]any{"handler": "reverse_proxy", "upstreams": []any{map[string]any{"dial": "sg-shop-web:8080"}}}}}
			setServerRoutes(cfg, slices.Insert(rs, i, any(stray)))
		}},
		{"a host split in two", func(cfg map[string]any) {
			rs := routesOf(cfg)
			i := slices.IndexFunc(rs, func(x any) bool { d, _ := routeDomain(x); return d == "ips.example.net" })
			r := rs[i]
			rs = slices.Delete(rs, i, i+1)
			setServerRoutes(cfg, slices.Insert(rs, len(rs)-1, r))
		}},
	} {
		var cfg map[string]any
		if err := decodeNumbers(b, &cfg); err != nil {
			t.Fatal(err)
		}
		d.do(cfg)
		damaged, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		// An error, or the damaged host closed: never a route to its app
		// with less of its list or none.
		got, err := StoredRoutes(stored(damaged))
		if err != nil {
			continue
		}
		for _, r := range got {
			if r.Allow == nil && !r.Closed && r.Domain != "open.example.net" {
				t.Errorf("%s: StoredRoutes = %s", d.name, show(got))
				break
			}
		}
		if reflect.DeepEqual(got, want) {
			t.Errorf("%s: read back as if undamaged", d.name)
		}
	}
}

// A held app keeps its live proxy and upstream, and takes the list the new
// config gives it: who may reach a service is the owner's choice and does
// not wait for its containers. A narrowing and a widening alike; a domain
// the held deploy dropped keeps all it has live, its list with its 403 and
// the errors routes the verifier's 403 needs.
func TestHeldAppKeepsItsAllow(t *testing.T) {
	held := func(h string) bool { return h == "sg-erin-shop-web" }
	listA := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}}, spec.AllowEntry{Token: "GATE"})
	listB := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"198.51.100.0/24"}})
	listC := allowOf(t, "shop.example.net", spec.AllowEntry{Token: "OTHER", Header: "X-Gate"})
	crm := func(port string) Route { return Route{Domain: "crm.example.net", Upstream: "sg-acme-crm-web:" + port} }
	shop := func(port string, a *Allow) Route {
		return Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:" + port, Allow: a}
	}
	config := func(rs ...Route) []byte {
		t.Helper()
		b, err := CaddyConfig(rs, allowOptions())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, tc := range map[string]struct {
		live, conf []Route
		want       *Route // shop's route in the kept config
	}{
		"narrowed: a first list":  {[]Route{shop("80", nil), crm("80")}, []Route{shop("8080", listA), crm("9000")}, &Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: listA}},
		"narrowed: fewer entries": {[]Route{shop("80", listA), crm("80")}, []Route{shop("8080", listB), crm("9000")}, &Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: listB}},
		"changed: another token":  {[]Route{shop("80", listA), crm("80")}, []Route{shop("8080", listC), crm("9000")}, &Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: listC}},
		"widened: more entries":   {[]Route{shop("80", listB), crm("80")}, []Route{shop("8080", listA), crm("9000")}, &Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: listA}},
		"widened: the list taken": {[]Route{shop("80", listA), crm("80")}, []Route{shop("8080", nil), crm("9000")}, &Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80"}},
		"domain dropped":          {[]Route{shop("80", listA), crm("80")}, []Route{crm("9000")}, &Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: listA}},
		"held, the list closed":   {[]Route{shop("80", nil), crm("80")}, []Route{{Domain: "shop.example.net", Closed: true}, crm("9000")}, &Route{Domain: "shop.example.net", Closed: true}},
	} {
		conf := config(tc.conf...)
		if !slices.ContainsFunc(tc.conf, func(r Route) bool { return r.Allow.NeedsVerifier() }) {
			// A config whose lists ask no verifier has no errors routes.
			var err error
			if conf, err = CaddyConfig(tc.conf, CaddyOptions{EdgeSubnet: edge, TwoSlots: true}); err != nil {
				t.Fatal(err)
			}
		}
		got, err := KeepRoutes(conf, config(tc.live...), held)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rs, err := StoredRoutes(stored(got))
		if err != nil {
			t.Fatalf("%s: the kept config does not read back: %v", name, err)
		}
		i := slices.IndexFunc(rs, func(r Route) bool { return r.Domain == "shop.example.net" })
		want := *tc.want
		want.Allow = unnamed(want.Allow)
		if i < 0 || !reflect.DeepEqual(rs[i], want) {
			t.Errorf("%s: shop is %s, want %s", name, show(rs), show([]Route{*tc.want}))
		}
		if j := slices.IndexFunc(rs, func(r Route) bool { return r.Domain == "crm.example.net" }); j < 0 || rs[j] != crm("9000") {
			t.Errorf("%s: crm is %s, want the new config's", name, show(rs))
		}
	}
}

// A held app's list never wraps another app's container: when live's route
// for a domain dials what the new config's route does not (its upstream
// and its fallback), the domain is closed while held, whatever the new
// config's list, none included. A rename (the new upstream with the old
// name as its fallback) is the same container, and is wrapped.
func TestHeldAppNeverWrapsAnotherApp(t *testing.T) {
	held := func(h string) bool {
		return h == "sg-erin-shop-web" || h == "sg-zed-site-web" || h == "sg-erin-shop-web2"
	}
	xList := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}})
	yList := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"0.0.0.0/1"}, Token: "Y"})
	live, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: xList}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		conf Route
		want Route
	}{
		"another app with a list": {Route{Domain: "shop.example.net", Upstream: "sg-zed-site-web:80", Allow: yList},
			Route{Domain: "shop.example.net", Closed: true}},
		"another app without a list": {Route{Domain: "shop.example.net", Upstream: "sg-zed-site-web:80"},
			Route{Domain: "shop.example.net", Closed: true}},
		"another app, the old container its fallback only by port": {Route{Domain: "shop.example.net", Upstream: "sg-zed-site-web:80", Fallback: "sg-zed-site-old:80"},
			Route{Domain: "shop.example.net", Closed: true}},
		"the same app renamed": {Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web2:80", Fallback: "sg-erin-shop-web:80", Allow: yList},
			Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: unnamed(yList)}},
	} {
		conf, err := CaddyConfig([]Route{tc.conf}, allowOptions())
		if err != nil {
			t.Fatal(err)
		}
		got, err := KeepRoutes(conf, live, held)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rs, err := StoredRoutes(stored(got))
		if err != nil || len(rs) != 1 || !reflect.DeepEqual(rs[0], tc.want) {
			t.Errorf("%s: %s, %v; want %s", name, show(rs), err, show([]Route{tc.want}))
		}
	}
}

// unnamed is a as StoredRoutes reads it back: Caddy's config holds no
// token's name.
func unnamed(a *Allow) *Allow {
	if a == nil {
		return nil
	}
	out := *a
	out.Entries = slices.Clone(a.Entries)
	for i := range out.Entries {
		out.Entries[i].Token = ""
	}
	return &out
}

// A held app whose rename was just confirmed: live still dials the new name
// with the old one as its fallback, the new config the new name alone. It
// keeps being served under its list, without the fallback the new config
// dropped; never a 403.
func TestHeldAppJustRenamedKeepsServing(t *testing.T) {
	held := func(h string) bool { return h == "sg-erin-shop-web" || h == "sg-erin-shop-web2" }
	list := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}})
	live, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web2:80", Fallback: "sg-erin-shop-web:80", Allow: list}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	conf, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web2:8080", Allow: list}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	got, err := KeepRoutes(conf, live, held)
	if err != nil {
		t.Fatal(err)
	}
	want := Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web2:80", Allow: list}
	if rs, err := StoredRoutes(stored(got)); err != nil || len(rs) != 1 || !reflect.DeepEqual(rs[0], want) {
		t.Errorf("%s, %v; want %s", show(rs), err, show([]Route{want}))
	}
}

// A held app whose rename was dropped before it was sent: live dials the new
// name, which nothing runs under yet, with the old one as its fallback; the
// new config dials the old name alone. The old container serves, and goes
// on serving under the list through live's fallback alone (which the new
// config dials too), never a 403.
func TestHeldAppDroppedRenameServesTheFallback(t *testing.T) {
	held := func(h string) bool { return h == "sg-erin-shop-web" || h == "sg-erin-shop-web2" }
	list := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}})
	live, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web2:80", Fallback: "sg-erin-shop-web:80", Allow: list}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	conf, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:8080", Allow: list}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	got, err := KeepRoutes(conf, live, held)
	if err != nil {
		t.Fatal(err)
	}
	want := Route{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Allow: list}
	if rs, err := StoredRoutes(stored(got)); err != nil || len(rs) != 1 || !reflect.DeepEqual(rs[0], want) {
		t.Errorf("%s, %v; want %s", show(rs), err, show([]Route{want}))
	}
	// Neither dialled by the new config: closed, as another app's route.
	other, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web3:8080", Allow: list}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	heldToo := func(h string) bool { return held(h) || h == "sg-erin-shop-web3" }
	if got, err = KeepRoutes(other, live, heldToo); err != nil {
		t.Fatal(err)
	}
	if rs, err := StoredRoutes(stored(got)); err != nil || len(rs) != 1 || !rs[0].Closed {
		t.Errorf("%s, %v; want the domain closed", show(rs), err)
	}
}

// A live dial whose container can't be told (not container:port) is never
// taken for the new config's: no fallback is not a match. The domain is
// closed while held.
func TestHeldAppUnparsableDialCloses(t *testing.T) {
	held := func(h string) bool { return h == "sg-erin-shop-web" }
	conf, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:8080",
		Allow: allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}})}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	for name, dials := range map[string][2]string{
		"upstream": {"unix//x", ""},
		"fallback": {"sg-erin-shop-web:80", "unix//x"},
	} {
		live, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80", Fallback: "sg-other:80"}}, allowOptions())
		if err != nil {
			t.Fatal(err)
		}
		// Written by hand: CaddyConfig refuses such a dial.
		var cfg map[string]any
		if err := decodeNumbers(live, &cfg); err != nil {
			t.Fatal(err)
		}
		eachObject(cfg, func(m map[string]any) {
			if _, ok := m["upstreams"]; ok && m["handler"] == "reverse_proxy" {
				var nu []any
				for _, d := range dials {
					if d != "" {
						nu = append(nu, map[string]any{"dial": d})
					}
				}
				m["upstreams"] = nu
				if len(nu) == 1 {
					delete(m, "load_balancing")
					delete(m, "health_checks")
				}
			}
		})
		live, err = json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := KeepRoutes(conf, live, held)
		if err != nil {
			t.Fatal(err)
		}
		if rs, err := StoredRoutes(stored(got)); err != nil || len(rs) != 1 || !rs[0].Closed {
			t.Errorf("%s: %s, %v; want shop closed", name, show(rs), err)
		}
	}
}

// A Closed route is the fixed 403 whatever else it holds: routeGroup never
// builds a proxy for it.
func TestRouteGroupOfAClosedRoute(t *testing.T) {
	for _, r := range []Route{
		{Domain: "a.example.net", Closed: true},
		{Domain: "a.example.net", Upstream: "sg-a:80", Closed: true},
		{Domain: "a.example.net", Upstream: "sg-a:80", HTTPSOnly: true, Closed: true, Allow: allowOf(t, "a.example.net", spec.AllowEntry{Token: "A"})},
	} {
		if got := routeGroup(r, edgeTrust{proxies: []string{"10.0.0.2/32"}}, testVerifier); !jsonEq(got, []any{closedRoute("a.example.net")}) {
			t.Errorf("%+v: %v, want the fixed 403 alone", r, got)
		}
	}
}

// When a held app's live routes, or the new config's, are not what
// SheerGlass writes, the new config's routes stand as composed: its list is
// in force.
func TestHeldGroupFallsBackToTheNewConfig(t *testing.T) {
	held := func(h string) bool { return h == "sg-erin-shop-web" }
	list := allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"192.0.2.0/24"}})
	// Live has a list, so its routes are read whole (a route without one is
	// read as older versions wrote it, leniently).
	liveB, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80",
		Allow: allowOf(t, "shop.example.net", spec.AllowEntry{IPs: []string{"198.51.100.0/24"}})}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	confB, err := CaddyConfig([]Route{{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:8080", Allow: list}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	damage := func(b []byte, fn func(rs []any)) []byte {
		var cfg map[string]any
		if err := decodeNumbers(b, &cfg); err != nil {
			t.Fatal(err)
		}
		rs, _ := serverRoutes(cfg)
		fn(rs)
		out, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	shopRoutes := func(b []byte) []any {
		var cfg map[string]any
		if err := decodeNumbers(b, &cfg); err != nil {
			t.Fatal(err)
		}
		rs, _ := serverRoutes(cfg)
		var out []any
		for _, r := range rs {
			if d, ok := routeDomain(r); ok && d == "shop.example.net" {
				out = append(out, r)
			}
		}
		return out
	}
	// A stray key on a route, which no reading takes as SheerGlass's.
	stray := func(rs []any) {
		for _, r := range rs {
			if d, ok := routeDomain(r); ok && d == "shop.example.net" {
				r.(map[string]any)["group"] = "stray"
			}
		}
	}
	for name, tc := range map[string]struct{ live, conf []byte }{
		"live unreadable": {damage(liveB, stray), confB},
		"conf unreadable": {liveB, damage(confB, stray)},
	} {
		got, err := KeepRoutes(tc.conf, tc.live, held)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g, w := shopRoutes(got), shopRoutes(tc.conf); !jsonEq(g, w) {
			t.Errorf("%s: shop is %v, want the new config's routes %v", name, g, w)
		}
	}
}

// A tailnet entry never holds for a request through the public edge
// (cloudflared, sg-caddypublic): sg-caddy drops it, with its ranges and its
// token, and a list of tailnet entries alone has no entry there, which
// closes its route with the fixed 403.
func TestPublicEdgeDropsTailnetEntries(t *testing.T) {
	a := allowOf(t, "a.example.net",
		spec.AllowEntry{Tailnet: true, IPs: []string{"192.0.2.0/24"}},
		spec.AllowEntry{Tailnet: true, Token: "A"},
		spec.AllowEntry{IPs: []string{"198.51.100.0/24"}})
	want := &Allow{RouteID: "a.example.net", Entries: []AllowRule{{Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Slot: -1}},
		StripHeaders: []string{"Authorization"}}
	if !reflect.DeepEqual(a, want) || a.NeedsVerifier() {
		t.Errorf("NewAllow = %+v, want %+v", a, want)
	}
	only, err := NewAllow("a.example.net", []spec.AllowEntry{{Tailnet: true}, {Tailnet: true, Token: "A", TailnetTags: []string{"tag:ci"}}})
	if err != nil || only == nil || len(only.Entries) != 0 {
		t.Fatalf("an all-tailnet list = %+v, %v; want a list of no entry", only, err)
	}
	b, err := CaddyConfig([]Route{{Domain: "a.example.net", Upstream: "sg-a:80", Allow: only}}, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), ForbiddenBody[:len(ForbiddenBody)-1]) || strings.Contains(string(b), "sg-a:80") {
		t.Errorf("an all-tailnet list is served:\n%s", b)
	}
	if _, err := NewAllow("a.example.net", []spec.AllowEntry{{Tailnet: true, TailnetTags: []string{"ci"}}}); err == nil {
		t.Error("a tailnet entry the spec refuses is taken")
	}
}

// A tailnet entry's token is never one the public edge checks, but its
// header is still removed before the app, whichever entry admitted the
// request (Decision 3): a device of the tailnet that is let in by a range
// sends its token to the public route too. The headers come back from the
// stored config, so that a route carried keeps removing them.
func TestPublicEdgeStripsTailnetTokenHeaders(t *testing.T) {
	a := allowOf(t, "a.example.net",
		spec.AllowEntry{Tailnet: true, Token: "T", Header: "X-Tail-Gate"},
		spec.AllowEntry{IPs: []string{"198.51.100.0/24"}},
		spec.AllowEntry{Tailnet: true, Token: "U"},
		spec.AllowEntry{Token: "P", Header: "X-Pub"},
		spec.AllowEntry{Tailnet: true, Token: "V", Header: "x-pub"})
	if !slices.Equal(a.StripHeaders, []string{"X-Tail-Gate", "Authorization"}) || !slices.Equal(a.TokenHeaders, []string{"X-Pub"}) {
		t.Errorf("token headers %v, headers removed alone %v", a.TokenHeaders, a.StripHeaders)
	}
	del := tokenHeaderDeletes(a)
	for _, h := range []string{"X-Tail-Gate", "X_tail_gate", "X-Tail_gate", "Authorization", "X-Pub", "X_pub", "Sg-*"} {
		if !slices.Contains(del, http.CanonicalHeaderKey(h)) && !slices.Contains(del, h) {
			t.Errorf("%s is not deleted: %v", h, del)
		}
	}
	// With no token the public edge checks.
	b := allowOf(t, "b.example.net", spec.AllowEntry{Tailnet: true, Token: "T", Header: "X-Tail-Gate"}, spec.AllowEntry{IPs: []string{"198.51.100.0/24"}})
	if b.NeedsVerifier() || !slices.Contains(tokenHeaderDeletes(b), "X_tail_gate") {
		t.Errorf("an ips list with a tailnet token removes %v", tokenHeaderDeletes(b))
	}
	routes := []Route{{Domain: "a.example.net", Upstream: "sg-a:80", Allow: a}, {Domain: "b.example.net", Upstream: "sg-b:80", Allow: b}}
	conf, err := CaddyConfig(routes, allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	got, err := StoredRoutes(stored(conf))
	if err != nil || len(got) != 2 {
		t.Fatalf("StoredRoutes = %s, %v", show(got), err)
	}
	for i, r := range got {
		if !slices.Equal(r.Allow.StripHeaders, routes[i].Allow.StripHeaders) {
			t.Errorf("%s read back removes %v, was written to remove %v", r.Domain, r.Allow.StripHeaders, routes[i].Allow.StripHeaders)
		}
	}
	// A header a tailnet entry names, if the stored config stops removing
	// it, is no route read back.
	cut := strings.Replace(string(conf), `"X_tail_gate",`, "", 1)
	if cut == string(conf) {
		t.Fatal("no X_tail_gate in the config")
	}
	if _, err := StoredRoutes(stored([]byte(cut))); err == nil {
		t.Error("a stored route that no longer removes a tailnet token's header is read back")
	}
}
