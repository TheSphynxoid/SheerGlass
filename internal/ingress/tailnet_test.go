package ingress

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

const (
	tailKey     = "tskey-auth-kTestOnly0123456789-abcdefghijklmnop"
	tailCFToken = "cf-tailnet-t0ken-value"
	tailZone    = "example.net"
)

func tailAllowOf(t *testing.T, domain string, l ...spec.AllowEntry) *Allow {
	t.Helper()
	a, err := NewTailnetAllow(domain, l)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// tailRoutes are a route for each shape a list on the tailnet has, and
// routes the tailnet edge must not serve: one without a list, one whose
// list has no tailnet entry, and one with its public edge's list.
func tailRoutes(t *testing.T) []Route {
	t.Helper()
	r := func(domain string, l ...spec.AllowEntry) Route {
		return Route{Domain: domain, Upstream: "sg-shop-web:8080", Allow: tailAllowOf(t, domain, l...)}
	}
	mixed := r("mixed.example.net",
		spec.AllowEntry{Tailnet: true, TailnetTags: []string{"tag:ci"}},
		spec.AllowEntry{IPs: []string{"100.64.0.0/24"}},
		spec.AllowEntry{Token: "OPS_GATE"},
		spec.AllowEntry{Tailnet: true, Token: "TAIL_GATE", Header: "x-tail"})
	mixed.Fallback = "sg-shop-web-old:8080"
	mixed.LogPaths = true
	return []Route{
		r("tail.example.net", spec.AllowEntry{Tailnet: true}),
		mixed,
		r("token.example.test", spec.AllowEntry{Tailnet: true, Token: "TAIL_GATE"}),
		r("ips.example.net", spec.AllowEntry{Tailnet: true, IPs: []string{"100.64.0.0/24"}}),
		{Domain: "open.example.net", Upstream: "sg-open-web:80"},
		{Domain: "pub.example.net", Upstream: "sg-pub-web:80", Allow: allowOf(t, "pub.example.net", spec.AllowEntry{IPs: []string{"198.51.100.0/24"}})},
		{Domain: "edge.example.net", Upstream: "sg-edge-web:80", Allow: allowOf(t, "edge.example.net", spec.AllowEntry{Tailnet: true}, spec.AllowEntry{Token: "OPS_GATE"})},
	}
}

func tailConfig(t *testing.T, routes []Route, dns01 ...string) []byte {
	t.Helper()
	b, err := CaddyTailnetConfig(routes, testVerifier, dns01)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tailEntry() TailnetEntry {
	return TailnetEntry{AuthKey: tailKey, Hostname: "sheerglass-box", Image: "tailscale/tailscale:v1.104.7", Verifier: testVerifier}
}

func tailPlatform(t *testing.T, e TailnetEntry, appNets ...string) ([]model.Container, []model.VolumeSpec) {
	t.Helper()
	cs, vs, err := TailnetPlatform("default", "d-1", e, tailRoutes(t), appNets, "caddy:2")
	if err != nil {
		t.Fatal(err)
	}
	return cs, vs
}

// Serve forwards raw TCP on 443 to sg-caddytailnet with PROXY v2, and
// nothing else: no Web handler, no Funnel, no other port.
func TestServeConfigNeverFunnel(t *testing.T) {
	b := ServeConfig(tailnetListen)
	golden := sourcePath(t, "testdata/serve.golden.json")
	if *update {
		if err := os.WriteFile(golden, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("serve config differs from %s:\n%s", golden, b)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 1 || m["TCP"] == nil {
		t.Errorf("the serve config holds %v, want TCP alone", m)
	}
	for _, k := range []string{"AllowFunnel", "Web", "Services", "Foreground", "ETag"} {
		if strings.Contains(string(b), k) {
			t.Errorf("the serve config names %s", k)
		}
	}
}

func TestServeConfigForwardsOnly443(t *testing.T) {
	var m struct {
		TCP map[string]map[string]any `json:"TCP"`
	}
	if err := json.Unmarshal(ServeConfig(tailnetListen), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.TCP) != 1 || m.TCP["443"] == nil {
		t.Fatalf("ports %v, want 443 alone", m.TCP)
	}
	h := m.TCP["443"]
	if len(h) != 2 || h["TCPForward"] != "127.0.0.2:8443" || h["ProxyProtocol"] != float64(2) {
		t.Errorf("443 = %v, want a TCP forward to 127.0.0.2:8443 with PROXY v2 alone", h)
	}
}

// The pair holds no port, capability, device or Docker socket, and
// sg-tailnet is on its own network alone, at its pinned address, with
// nothing in its environment that opens a listener (its netstack reaches
// 127.0.0.1) and no log shipped to Tailscale.
func TestTailnetContainersHaveNoCapsNoTunNoSocket(t *testing.T) {
	cs, vs := tailPlatform(t, tailEntry(), "sg-shop-net")
	if len(cs) != 2 || cs[0].Name != TailnetName || cs[1].Name != CaddyTailnetName {
		t.Fatalf("containers %v", names(cs))
	}
	for _, c := range cs {
		if len(c.Ports) != 0 {
			t.Errorf("%s publishes %v", c.Name, c.Ports)
		}
		if c.Health != nil {
			t.Errorf("%s has a health check: %+v", c.Name, c.Health)
		}
		for _, m := range c.Mounts {
			if m.HostPath != "" || m.Volume == "" || strings.Contains(m.ContainerPath, "docker.sock") || strings.HasPrefix(m.ContainerPath, "/dev") {
				t.Errorf("%s mounts %+v", c.Name, m)
			}
			if !slices.ContainsFunc(vs, func(v model.VolumeSpec) bool { return v.Name == m.Volume }) {
				t.Errorf("%s mounts %s, which is no volume of the pair", c.Name, m.Volume)
			}
		}
		// A capability, a device or privileged mode: model.Container has
		// no field for any, so the runtime adds none; and Docker's own
		// capabilities are dropped, every one.
		if !c.CapDropAll {
			t.Errorf("%s keeps Docker's default capabilities", c.Name)
		}
		if c.Labels["sheerglass.managed"] != "true" || c.Labels["sheerglass.app"] != PlatformApp {
			t.Errorf("%s labels %v", c.Name, c.Labels)
		}
	}
	// sg-tailnet holds the pair's namespace: on sg-edge (its way out and
	// to the verifier, with the default route) and the routes' app
	// networks, joined live, routing nothing between them; no address of
	// its own anywhere.
	ts := cs[0]
	if !slices.Equal(ts.Networks, []string{EdgeNetwork, "sg-shop-net"}) || len(ts.IPv4) != 0 || ts.GatewayNetwork != EdgeNetwork || ts.NetworkOf != "" {
		t.Errorf("sg-tailnet is on %v at %v, its gateway on %q", ts.Networks, ts.IPv4, ts.GatewayNetwork)
	}
	if !maps.Equal(ts.Sysctls, map[string]string{"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"}) {
		t.Errorf("sg-tailnet's sysctls %v", ts.Sysctls)
	}
	want := map[string]string{
		"TS_USERSPACE": "true", "TS_AUTH_ONCE": "true", "TS_NO_LOGS_NO_SUPPORT": "true",
		"TS_STATE_DIR": "/var/lib/tailscale", "TS_SOCKET": "/run/sg/" + TailnetSocket,
		"TS_SERVE_CONFIG": TailnetServePath, "TS_HOSTNAME": "sheerglass-box",
		// Each that would open a listener, off.
		// TS_LOCAL_ADDR_PORT is not set: empty is its default, [::]:9002,
		// which nothing opens while health and metrics are off.
		"TS_ENABLE_HEALTH_CHECK": "false", "TS_ENABLE_METRICS": "false",
		"TS_HEALTHCHECK_ADDR_PORT": "", "TS_SOCKS5_SERVER": "", "TS_OUTBOUND_HTTP_PROXY_LISTEN": "",
		"TS_AUTHKEY": tailKey,
	}
	for k, v := range want {
		if got, ok := ts.Env[k]; !ok || got != v {
			t.Errorf("sg-tailnet's %s = %q (set %v), want %q", k, got, ok, v)
		}
	}
	for k := range ts.Env {
		if _, ok := want[k]; !ok {
			t.Errorf("sg-tailnet's env has %s", k)
		}
	}
	if _, ok := ts.Env["TS_EXTRA_ARGS"]; ok {
		t.Error("TS_EXTRA_ARGS without a control server")
	}
	if !slices.ContainsFunc(ts.Mounts, func(m model.Mount) bool {
		return m.Volume == TailnetStateVolume("") && m.ContainerPath == "/var/lib/tailscale"
	}) || !slices.ContainsFunc(ts.Mounts, func(m model.Mount) bool { return m.Volume == TailnetRunVolume && m.ContainerPath == "/run/sg" }) {
		t.Errorf("sg-tailnet mounts %+v", ts.Mounts)
	}
	if len(ts.Files) != 1 || ts.Files[0].Path != TailnetServePath || !ts.Files[0].Reload || !bytes.Equal(ts.Files[0].Content, ServeConfig(tailnetListen)) {
		t.Errorf("sg-tailnet's files %+v", ts.Files)
	}
	// sg-caddytailnet is in sg-tailnet's namespace, on no network of its
	// own: nothing but that namespace's loopback reaches its listener.
	ct := cs[1]
	if ct.NetworkOf != TailnetName || !slices.Equal(ct.DependsOn, []string{TailnetName}) || len(ct.Networks) != 0 || len(ct.IPv4) != 0 ||
		len(ct.Aliases) != 0 || len(ct.Sysctls) != 0 || ct.GatewayNetwork != "" {
		t.Errorf("sg-caddytailnet: network of %q, depends on %v, networks %v, addresses %v", ct.NetworkOf, ct.DependsOn, ct.Networks, ct.IPv4)
	}
	if ct.Image != "caddy:2" || len(ct.Env) != 0 {
		t.Errorf("sg-caddytailnet runs %s with %v", ct.Image, ct.Env)
	}
	if len(vs) != 3 {
		t.Errorf("volumes %+v", vs)
	}
	for _, v := range vs {
		if want := "default/" + PlatformApp + "/" + strings.TrimPrefix(v.Name, "sg-"); v.Path != want {
			t.Errorf("volume %s is at %s, want %s: named after the volume", v.Name, v.Path, want)
		}
	}
	// With a control server, it alone is added.
	e := tailEntry()
	e.ControlURL = "https://hs.example.net"
	cs2, _ := tailPlatform(t, e)
	if got := cs2[0].Env["TS_EXTRA_ARGS"]; got != "--login-server=https://hs.example.net" {
		t.Errorf("TS_EXTRA_ARGS = %q", got)
	}
}

// No value of sg-tailnet's env becomes a flag of its own: each is printable
// ASCII and one word, and the one flag is TS_EXTRA_ARGS's login server.
func TestTailnetEnvHoldsNoFlagButOurs(t *testing.T) {
	for _, u := range []string{"", "https://hs.example.net", "https://hs.example.net:8443/a/b%20c"} {
		e := tailEntry()
		e.ControlURL = u
		cs, _ := tailPlatform(t, e)
		for k, v := range cs[0].Env {
			if strings.ContainsFunc(v, func(r rune) bool { return r < 0x21 || r > 0x7e }) || len(strings.Fields(v)) > 1 {
				t.Errorf("%s: %s = %q is more than one printable word", u, k, v)
			}
			if strings.Contains(v, "--") && (k != "TS_EXTRA_ARGS" || v != "--login-server="+u) {
				t.Errorf("%s: %s = %q holds a flag", u, k, v)
			}
		}
	}
}

func names(cs []model.Container) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

// The auth key is in sg-tailnet's env alone, marked secret (so sealed to a
// keyed node and outside the hash), and the Cloudflare token in
// sg-caddytailnet's alike; neither is in a file, a label, the other
// container or an error.
func TestTailnetKeyOnlyInEnv(t *testing.T) {
	e := tailEntry()
	e.DNS01, e.CFToken, e.DNS01Zone = true, tailCFToken, tailZone
	cs, vs := tailPlatform(t, e)
	if !slices.Equal(cs[0].SecretEnv, []string{"TS_AUTHKEY"}) || cs[0].Env["TS_AUTHKEY"] != tailKey {
		t.Errorf("sg-tailnet SecretEnv %v", cs[0].SecretEnv)
	}
	if !slices.Equal(cs[1].SecretEnv, []string{CFTokenEnv}) || cs[1].Env[CFTokenEnv] != tailCFToken {
		t.Errorf("sg-caddytailnet SecretEnv %v", cs[1].SecretEnv)
	}
	for _, secret := range []string{tailKey, tailCFToken} {
		raw, _ := json.Marshal(struct {
			C []model.Container
			V []model.VolumeSpec
		}{cs, vs})
		if n := strings.Count(string(raw), secret); n != 1 {
			t.Errorf("a secret is in the pair %d times, want once (its env)", n)
		}
		for _, c := range cs {
			for _, f := range c.Files {
				if bytes.Contains(f.Content, []byte(secret)) {
					t.Errorf("%s's file %s holds a secret", c.Name, f.Path)
				}
			}
		}
	}
	// A change of either changes its container's hash, and nothing else's.
	e2 := e
	e2.AuthKey = tailKey + "x"
	cs2, _ := tailPlatform(t, e2)
	if cs2[0].ConfigHash == cs[0].ConfigHash || cs2[1].ConfigHash != cs[1].ConfigHash {
		t.Error("a new key does not recreate sg-tailnet alone")
	}
	// Refusals never quote the key, or the control server.
	bad := []TailnetEntry{
		{AuthKey: tailKey, Hostname: "Not A Label", Image: "i"},
		{AuthKey: tailKey, Hostname: "h", Image: "i", ControlURL: "https://hs.example.net --advertise-exit-node " + tailKey},
		{AuthKey: tailKey, Hostname: "h", Image: "i", ControlURL: "http://hs.example.net"},
		{AuthKey: tailKey, Hostname: "h", Image: ""},
		{AuthKey: tailKey, Hostname: "h", Image: "i", DNS01: true},
		{AuthKey: tailKey, Hostname: "h", Image: "i", DNS01: true, CFToken: tailCFToken},
		{AuthKey: "", Hostname: "h", Image: "i"},
		// containerboot splits TS_EXTRA_ARGS on every Unicode space.
		{AuthKey: tailKey, Hostname: "h", Image: "i", ControlURL: "https://hs.example.net/\u00a0--ssh"},
		{AuthKey: tailKey, Hostname: "h", Image: "i", ControlURL: "https://hs.example.net/\u2028--advertise-routes=10.0.0.0/8"},
		{AuthKey: tailKey, Hostname: "h", Image: "i", ControlURL: "https://hs.example.net/\u0085--ssh"},
		{AuthKey: tailKey, Hostname: "h", Image: "i", ControlURL: "https://hs.example.net/caf\u00e9"},
		{AuthKey: tailKey + "\u00a0--ssh", Hostname: "h", Image: "i"},
		{AuthKey: tailKey + " --ssh", Hostname: "h", Image: "i"},
	}
	for i, b := range bad {
		_, _, err := TailnetPlatform("default", "d-1", b, tailRoutes(t), nil, "caddy:2")
		if err == nil {
			t.Errorf("entry %d is taken", i)
			continue
		}
		if strings.Contains(err.Error(), "tskey") || strings.Contains(err.Error(), "hs.example.net") || strings.Contains(err.Error(), tailCFToken) {
			t.Errorf("entry %d: %v", i, err)
		}
	}
}

// sg-caddytailnet serves the routes whose list has a tailnet entry, and no
// other: not a route without a list, nor one whose list has none, nor the
// public edge's list of a route (which never holds a tailnet entry).
func TestCaddyTailnetServesOnlyTailnetRoutes(t *testing.T) {
	b := tailConfig(t, tailRoutes(t))
	for _, s := range []string{"open.example.net", "sg-open-web", "pub.example.net", "sg-pub-web", "edge.example.net", "sg-edge-web"} {
		if strings.Contains(string(b), s) {
			t.Errorf("sg-caddytailnet serves %s:\n%s", s, b)
		}
	}
	srv := tailServer(t, b)
	want := []string{"tail.example.net", "mixed.example.net", "token.example.test", "ips.example.net"}
	if got := srv["tls_connection_policies"].([]any)[0].(map[string]any)["match"].(map[string]any)["sni"]; !jsonEq(got, want) {
		t.Errorf("sni %v, want %v", got, want)
	}
	// NewTailnetAllow makes no list of one that has no tailnet entry.
	if a, err := NewTailnetAllow("pub.example.net", []spec.AllowEntry{{IPs: []string{"198.51.100.0/24"}}}); a != nil || err != nil {
		t.Errorf("a list without tailnet = %+v, %v", a, err)
	}
	if a, err := NewTailnetAllow("x.example.net", nil); a != nil || err != nil {
		t.Errorf("no list = %+v, %v", a, err)
	}
	// A closed route, or one whose list needs a verifier there is none of,
	// is the fixed 403 alone.
	rs := []Route{{Domain: "tail.example.net", Upstream: "sg-a:80", Allow: tailAllowOf(t, "tail.example.net", spec.AllowEntry{Tailnet: true}), Closed: true}}
	c, err := CaddyTailnetConfig(rs, "", nil)
	if err != nil || strings.Contains(string(c), "sg-a:80") || !strings.Contains(string(c), `"Forbidden\n"`) {
		t.Errorf("a closed route: %v\n%s", err, c)
	}
	rs[0].Closed = false
	if c, err = CaddyTailnetConfig(rs, "", nil); err != nil || strings.Contains(string(c), "sg-a:80") {
		t.Errorf("a tailnet list without a verifier: %v\n%s", err, c)
	}
	// Nothing to serve is a config that serves nothing.
	if c, err = CaddyTailnetConfig(nil, testVerifier, nil); err != nil || strings.Contains(string(c), "reverse_proxy") {
		t.Errorf("no route: %v\n%s", err, c)
	}
}

func tailServer(t *testing.T, b []byte) map[string]any {
	t.Helper()
	srvs := decodeCfg(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	if len(srvs) != 1 {
		t.Fatalf("%d servers", len(srvs))
	}
	return srvs[tailnetServer].(map[string]any)
}

// The listener is 127.0.0.2:8443 in sg-tailnet's namespace, which no
// interface but its loopback reaches (the kernel drops a loopback
// destination from any other), and which a tailnet peer can't name
// (netstack hands it 127.0.0.1 alone). Its PROXY wrapper takes a header
// from 127.0.0.1 only (where Serve dials from) and comes before TLS, and a
// request whose peer is no tailnet address is refused before any route.
// Nothing else of Caddy's listens: no admin API (a peer would reach it
// at 127.0.0.1:2019, Host header and all), no redirect server.
func TestCaddyTailnetListener(t *testing.T) {
	cfg := tailConfig(t, tailRoutes(t))
	srv := tailServer(t, cfg)
	if got := srv["listen"]; !jsonEq(got, []string{"127.0.0.2:8443"}) {
		t.Errorf("listen %v", got)
	}
	if got := decodeCfg(t, cfg)["admin"]; !jsonEq(got, map[string]any{"disabled": true}) {
		t.Errorf("admin %v, want it off", got)
	}
	// No listener anywhere else in the config: every "listen" is the server's.
	var listens []any
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if k == "listen" || k == "metrics" || k == "http_port" || k == "https_port" {
					listens = append(listens, map[string]any{k: x})
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(decodeCfg(t, cfg))
	if !jsonEq(listens, []any{map[string]any{"listen": []string{"127.0.0.2:8443"}}}) {
		t.Errorf("listeners %v, want 127.0.0.2:8443 alone", listens)
	}
	wantWrap := []any{
		map[string]any{"wrapper": "proxy_protocol", "timeout": "5s", "allow": []string{"127.0.0.1/32"}, "fallback_policy": "reject"},
		map[string]any{"wrapper": "tls"},
	}
	if got := srv["listener_wrappers"]; !jsonEq(got, wantWrap) {
		t.Errorf("listener_wrappers %v", got)
	}
	if got := srv["protocols"]; !jsonEq(got, []string{"h1", "h2"}) {
		t.Errorf("protocols %v", got)
	}
	if srv["trusted_proxies"] != nil || srv["client_ip_headers"] != nil {
		t.Error("sg-caddytailnet trusts a proxy")
	}
	if got := srv["automatic_https"]; !jsonEq(got, map[string]any{"disable_redirects": true}) {
		t.Errorf("automatic_https %v: a redirect server would listen on :80", got)
	}
	routes := srv["routes"].([]any)
	guard := routes[0].(map[string]any)
	wantGuard := map[string]any{
		"match":    []any{map[string]any{"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": tailnetRanges}}}}},
		"handle":   []any{forbidden()},
		"terminal": true,
	}
	if !jsonEq(guard, wantGuard) {
		t.Errorf("the first route is %v, want the guard", guard)
	}
	// Then every Cloudflare header goes: no Cloudflare stands in front.
	if del := routes[1].(map[string]any)["handle"].([]any)[0].(map[string]any)["request"].(map[string]any)["delete"]; !jsonEq(del, append([]string{"CF-Connecting-IP"}, cloudflareHeaders...)) {
		t.Errorf("the second route deletes %v", del)
	}
}

// The verifier hears of the peer (Sg-Peer), the request came through the
// entry whatever it says (Sg-Via), and a tailnet entry without a token is
// asked of it even without a token header.
func TestCaddyTailnetVerifierCall(t *testing.T) {
	b := string(tailConfig(t, tailRoutes(t)))
	for _, s := range []string{`"Sg-Peer": [`, `"{http.request.remote.host}"`, `"sg_via": "entry"`, `"Sg-Token-X-Tail": [`, `"Sg-Token-Authorization": [`} {
		if !strings.Contains(b, s) {
			t.Errorf("no %s in\n%s", s, b)
		}
	}
	if strings.Contains(b, `"sg_via": "other"`) {
		t.Error("a request on the tailnet is told it came from no entry")
	}
	only := tailConfig(t, []Route{{Domain: "tail.example.net", Upstream: "sg-a:80", Allow: tailAllowOf(t, "tail.example.net", spec.AllowEntry{Tailnet: true})}})
	if strings.Contains(string(only), `"header": {`) {
		t.Errorf("a tailnet entry without a token refuses a request with no token header:\n%s", only)
	}
	// The verifier's headers, as a client may send them, never reach the
	// app, whether the list has a token or not.
	var proxy map[string]any
	var find func(any)
	find = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if v["handler"] == "reverse_proxy" && jsonEq(v["upstreams"], []any{map[string]any{"dial": "sg-a:80"}}) {
				proxy = v
			}
			for _, x := range v {
				find(x)
			}
		case []any:
			for _, x := range v {
				find(x)
			}
		}
	}
	find(decodeCfg(t, only))
	if proxy == nil {
		t.Fatalf("no proxy to the app in\n%s", only)
	}
	del := proxy["headers"].(map[string]any)["request"].(map[string]any)["delete"].([]any)
	if !slices.Contains(del, any("Sg-*")) || !slices.Contains(del, any("Sg_*")) {
		t.Errorf("a tailnet list's proxy deletes %v, want every Sg- header too", del)
	}
	tok := tailConfig(t, []Route{{Domain: "t.example.net", Upstream: "sg-a:80", Allow: tailAllowOf(t, "t.example.net", spec.AllowEntry{Tailnet: true, Token: "T"})}})
	if !strings.Contains(string(tok), `"Authorization": []`) {
		t.Errorf("a token entry asks the verifier without a token:\n%s", tok)
	}
}

// The public edge never checks a tailnet entry: sg-caddy (tunnel and
// direct mode, through which sg-caddypublic hands app domains) answers a
// list of tailnet entries alone with the fixed 403, and a list built for
// the tailnet edge, given to it by mistake, closes its route.
func TestTailnetOnlyListIs403OnTheEdge(t *testing.T) {
	only := []spec.AllowEntry{{Tailnet: true}, {Tailnet: true, IPs: []string{"203.0.113.0/24"}, Token: "T"}}
	direct := allowOptions()
	_, direct.DirectProxy, _ = ProxyAddresses(direct.EdgeSubnet)
	for name, o := range map[string]CaddyOptions{"tunnel": allowOptions(), "direct": direct} {
		for kind, a := range map[string]*Allow{"public": allowOf(t, "a.example.net", only...), "tailnet": tailAllowOf(t, "a.example.net", only...)} {
			b, err := CaddyConfig([]Route{{Domain: "a.example.net", Upstream: "sg-a:80", Allow: a}}, o)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "sg-a:80") || !strings.Contains(string(b), `"Forbidden\n"`) || strings.Contains(string(b), "203.0.113.0") {
				t.Errorf("%s, %s list: served\n%s", name, kind, b)
			}
		}
	}
	// A tailnet entry is never read back from sg-caddy's stored config.
	if _, err := (allowDecl{Entries: []declEntry{{Slot: -1, Tailnet: true}}}).allow("a.example.net"); err == nil {
		t.Error("sg-caddy's stored list reads back a tailnet entry")
	}
}

func TestCaddyTailnetGolden(t *testing.T) {
	got := tailConfig(t, tailRoutes(t), "tail.example.net", "mixed.example.net")
	golden := sourcePath(t, "testdata/caddytailnet.golden.json")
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

// DNS-01 is for the served domains of the token's zone alone; the others
// take Caddy's internal issuer, and nothing takes a public ACME challenge
// (no port 80 or 443 reaches sg-caddytailnet from the internet).
func TestCaddyTailnetIssuers(t *testing.T) {
	pols := func(b []byte) []any {
		return decodeCfg(t, b)["apps"].(map[string]any)["tls"].(map[string]any)["automation"].(map[string]any)["policies"].([]any)
	}
	all := []string{"tail.example.net", "mixed.example.net", "token.example.test", "ips.example.net"}
	internal := pols(tailConfig(t, tailRoutes(t)))
	if len(internal) != 1 || !jsonEq(internal[0], map[string]any{"subjects": all, "issuers": []any{map[string]any{"module": "internal"}}}) {
		t.Errorf("without DNS-01: %v", internal)
	}
	e := tailEntry()
	e.DNS01, e.CFToken, e.DNS01Zone = true, tailCFToken, tailZone
	cs, _ := tailPlatform(t, e)
	p := pols(cs[1].Files[0].Content)
	if len(p) != 2 {
		t.Fatalf("with DNS-01: %v", p)
	}
	dns := p[0].(map[string]any)
	if !jsonEq(dns["subjects"], []string{"tail.example.net", "mixed.example.net", "ips.example.net"}) ||
		!strings.Contains(string(cs[1].Files[0].Content), `"api_token": "{env.CF_API_TOKEN}"`) {
		t.Errorf("DNS-01 policy %v", dns)
	}
	if !jsonEq(p[1], map[string]any{"subjects": []string{"token.example.test"}, "issuers": []any{map[string]any{"module": "internal"}}}) {
		t.Errorf("internal policy %v", p[1])
	}
}

// The same input makes the same pair, whatever the order of the app
// networks; a route change is in the Reload file alone.
func TestTailnetPlatformDeterministic(t *testing.T) {
	a, av := tailPlatform(t, tailEntry(), "sg-b-net", "sg-a-net", "sg-b-net")
	b, bv := tailPlatform(t, tailEntry(), "sg-a-net", "sg-b-net")
	ja, _ := json.Marshal([]any{a, av})
	jb, _ := json.Marshal([]any{b, bv})
	if !bytes.Equal(ja, jb) {
		t.Errorf("two makes differ:\n%s\n%s", ja, jb)
	}
	for i := range a {
		if a[i].ConfigHash == "" || a[i].ConfigHash != b[i].ConfigHash {
			t.Errorf("%s: hashes %q and %q", a[i].Name, a[i].ConfigHash, b[i].ConfigHash)
		}
	}
	fewer, _, err := TailnetPlatform("default", "d-1", tailEntry(), tailRoutes(t)[:1], []string{"sg-a-net", "sg-b-net"}, "caddy:2")
	if err != nil {
		t.Fatal(err)
	}
	for i := range a {
		if fewer[i].ConfigHash != a[i].ConfigHash {
			t.Errorf("%s: a route change changes its hash", a[i].Name)
		}
	}
	if bytes.Equal(fewer[1].Files[0].Content, a[1].Files[0].Content) {
		t.Error("a route change changes no config")
	}
}

// On the tailnet edge a public address range never admits: a tailnet
// address is not what a public range means (100.64.0.0/10 written for "my
// tailnet" would let in a shared device without WhoIs). Only the tailnet
// entries, and the route's public token entries, hold there.
func TestTailnetEdgeTakesNoPublicRange(t *testing.T) {
	const domain = "ops.example.net"
	a := tailAllowOf(t, domain, spec.AllowEntry{Tailnet: true}, spec.AllowEntry{IPs: []string{"100.64.0.0/10"}},
		spec.AllowEntry{Token: "OPS_GATE"}, spec.AllowEntry{IPs: []string{"203.0.113.0/24"}, Token: "OPS_GATE"})
	for _, e := range a.Entries {
		if !e.Tailnet && e.Slot < 0 {
			t.Errorf("the tailnet edge keeps a public range: %+v", e)
		}
	}
	if n := len(a.Entries); n != 3 {
		t.Errorf("%d entries, want the tailnet entry and both token entries: %+v", n, a.Entries)
	}
	b, err := json.Marshal(tailnetListRoutes(Route{Domain: domain, Upstream: "sg-ops-web:80", Allow: a}, map[string]any{}, testVerifier))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "remote_ip") || strings.Contains(string(b), "100.64.0.0/10") {
		t.Errorf("sg-caddytailnet admits by a public range: %s", b)
	}
}

// Once the device has joined (Joined: its state is in sg-tailnetstate),
// sg-tailnet is made without its auth key: no env and no secret of it,
// TS_AUTH_ONCE and the state volume keep it joined. A key given beside is
// ignored. Without Joined the key is required, as before.
func TestTailnetJoinedHasNoKey(t *testing.T) {
	e := tailEntry()
	e.Joined = true
	cs, _ := tailPlatform(t, e, "sg-shop-net")
	ts := cs[0]
	if _, ok := ts.Env["TS_AUTHKEY"]; ok || slices.Contains(ts.SecretEnv, "TS_AUTHKEY") {
		t.Errorf("a joined sg-tailnet has its key: env %v, secrets %v", ts.Env["TS_AUTHKEY"] != "", ts.SecretEnv)
	}
	for k, v := range ts.Env {
		if strings.Contains(v, tailKey) {
			t.Errorf("%s holds the key", k)
		}
	}
	if ts.Env["TS_AUTH_ONCE"] != "true" || !slices.ContainsFunc(ts.Mounts, func(m model.Mount) bool { return m.Volume == TailnetStateVolume("") }) {
		t.Errorf("a joined sg-tailnet loses its state: %v, %v", ts.Env["TS_AUTH_ONCE"], ts.Mounts)
	}
	e.AuthKey = ""
	if _, _, err := TailnetPlatform("default", "d-1", e, tailRoutes(t), nil, "caddy:2"); err != nil {
		t.Errorf("joined, without a key: %v", err)
	}
	e.Joined = false
	if _, _, err := TailnetPlatform("default", "d-1", e, tailRoutes(t), nil, "caddy:2"); err == nil {
		t.Error("not joined, and no key is refused nothing")
	}
}

// What CaddyTailnetConfig writes comes back from StoredTailnetRoutes with
// its upstream, its fallback, its logged paths and its list as the config
// declares it (a tailnet entry without its tags, a token without its name:
// the server's, which its verifier table holds), and a route changed by
// hand is refused.
func TestStoredTailnetRoutesReadsWhatItWrites(t *testing.T) {
	routes := tailRoutes(t)
	b := tailConfig(t, append(routes, Route{Domain: "shut.example.net", Closed: true, Allow: tailAllowOf(t, "shut.example.net", spec.AllowEntry{Tailnet: true})}))
	c := model.Container{Files: []model.File{{Path: CaddyTailnetConfigPath, Content: b}}}
	got, err := StoredTailnetRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	var want []Route
	for _, r := range routes {
		if r.Allow.HasTailnet() {
			want = append(want, r)
		}
	}
	if len(got) != len(want)+1 {
		t.Fatalf("read back %d routes, want %d: %+v", len(got), len(want)+1, got)
	}
	for i, w := range want {
		g := got[i]
		if g.Domain != w.Domain || g.Upstream != w.Upstream || g.Fallback != w.Fallback || g.LogPaths != w.LogPaths || g.Closed {
			t.Errorf("route %d: %+v, want %+v", i, g, w)
		}
		if !jsonSame(decl(g.Allow), decl(w.Allow)) {
			t.Errorf("%s: list %+v, want %+v", w.Domain, decl(g.Allow), decl(w.Allow))
		}
		for _, e := range g.Allow.Entries {
			if len(e.Tags) > 0 || e.Token != "" {
				t.Errorf("%s: an entry read back with what the config never holds: %+v", w.Domain, e)
			}
		}
	}
	if last := got[len(got)-1]; last.Domain != "shut.example.net" || !last.Closed {
		t.Errorf("the closed route reads back as %+v", last)
	}
	// Written again from what was read, the same config.
	if again := tailConfig(t, got); !bytes.Equal(again, b) {
		t.Errorf("written again, the config differs:\n%s\nwant\n%s", again, b)
	}
	// A check changed by hand (the device's address no longer sent to the
	// verifier): refused.
	changed := bytes.Replace(b, []byte(`"Sg-Peer"`), []byte(`"Sg-Pear"`), 1)
	if bytes.Equal(changed, b) {
		t.Fatal("no check to change")
	}
	if _, err := StoredTailnetRoutes(model.Container{Files: []model.File{{Path: CaddyTailnetConfigPath, Content: changed}}}); err == nil {
		t.Error("a changed check was read back")
	}
	if _, err := StoredTailnetRoutes(model.Container{}); err == nil {
		t.Error("a container without the config was read")
	}
}

func decl(a *Allow) allowDecl {
	if a == nil {
		return allowDecl{}
	}
	return a.decl()
}

// The pair's state volume is the control server's: its name and directory
// change with the server (a new server's device starts with no state), and
// not with a spelling of the same server; the default server is Tailscale's.
func TestTailnetStateIsTheControlServers(t *testing.T) {
	if TailnetServer("") != TailnetServer(DefaultControlURL) || TailnetServer("https://HS.example.net/") != TailnetServer("https://hs.example.net") {
		t.Error("one server hashes two ways")
	}
	if TailnetServer("https://hs.example.net") == TailnetServer("https://hs2.example.net") || TailnetServer("") == TailnetServer("https://hs.example.net") {
		t.Error("two servers hash alike")
	}
	stateOf := func(control string) (model.Mount, model.VolumeSpec) {
		e := tailEntry()
		e.ControlURL = control
		cs, vs, err := TailnetPlatform("default", "d-1", e, tailRoutes(t), nil, "caddy:2")
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(cs[0].Mounts, func(m model.Mount) bool { return m.ContainerPath == "/var/lib/tailscale" })
		j := slices.IndexFunc(vs, func(v model.VolumeSpec) bool { return i >= 0 && v.Name == cs[0].Mounts[i].Volume })
		if i < 0 || j < 0 {
			t.Fatalf("no state volume: %+v %+v", cs[0].Mounts, vs)
		}
		return cs[0].Mounts[i], vs[j]
	}
	m1, v1 := stateOf("")
	m2, v2 := stateOf("https://hs.example.net")
	if m1.Volume != TailnetStateVolume("") || !isTailnetState(m1.Volume) || m1.Volume == m2.Volume || v1.Path == v2.Path {
		t.Errorf("state volumes %+v %+v / %+v %+v", m1, v1, m2, v2)
	}
	if v2 != TailnetStateSpec("default", TailnetStateVolume("https://hs.example.net")) || v2.Path != "default/_platform/tailnetstate-"+TailnetServer("https://hs.example.net") {
		t.Errorf("the state's spec is %+v", v2)
	}
}

func isTailnetState(name string) bool {
	return strings.HasPrefix(name, "sg-tailnetstate-") && len(name) == len("sg-tailnetstate-")+16
}
