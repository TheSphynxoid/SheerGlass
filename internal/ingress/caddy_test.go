package ingress

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

var update = flag.Bool("update", false, "rewrite golden files")

const edge = "10.254.254.0/24"

func galerieRoutes(t *testing.T) []Route {
	t.Helper()
	b, err := os.ReadFile(sourcePath(t, "../spec/testdata/galerie.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := spec.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	exps, err := Exposures(a, func(sn string) string { return "sg-galerie-" + sn })
	if err != nil {
		t.Fatal(err)
	}
	var routes []Route
	for _, e := range exps {
		routes = append(routes, e.Route)
	}
	if len(routes) != 1 || routes[0] != (Route{Domain: "galerie.example.net", Upstream: "sg-galerie-caddy:80"}) {
		t.Fatalf("galerie routes = %+v", routes)
	}
	return routes
}

func TestCaddyGolden(t *testing.T) {
	got, err := CaddyConfig(galerieRoutes(t), CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	golden := sourcePath(t, "testdata/caddy_galerie.golden.json")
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

// walk calls fn for every object key and value in v.
func walk(v any, path string, fn func(path, key string, val any)) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			fn(path, k, val)
			walk(val, path+"."+k, fn)
		}
	case []any:
		for _, val := range x {
			walk(val, path+"[]", fn)
		}
	}
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNoTimeoutsAndNoBuffering(t *testing.T) {
	routes := append(galerieRoutes(t), Route{Domain: "b.example.test", Upstream: "sg-b-web:8080", LogPaths: true})
	b, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	// The only timeouts are explicit, bounded ones that never apply while
	// a body is in flight: waiting for request headers, and an idle
	// keep-alive connection between requests.
	allowed := map[string]any{
		".apps.http.servers." + serverName + ".read_header_timeout": "1m",
		".apps.http.servers." + serverName + ".idle_timeout":        "5m",
	}
	proxies := 0
	walk(decode(t, b), "", func(path, key string, val any) {
		if strings.Contains(strings.ToLower(key), "timeout") {
			if want, ok := allowed[path+"."+key]; !ok || val != want {
				t.Errorf("%s.%s = %v: timeout key not allowed", path, key, val)
			}
			delete(allowed, path+"."+key)
		}
		if key == "handler" && val == "reverse_proxy" {
			proxies++
		}
		if key == "buffer_requests" || key == "buffer_responses" || key == "max_buffer_size" ||
			key == "request_buffers" || key == "response_buffers" {
			t.Errorf("%s.%s: buffering key present", path, key)
		}
	})
	if proxies != 2 {
		t.Fatalf("reverse_proxy handlers = %d, want 2", proxies)
	}
	if len(allowed) != 0 {
		t.Errorf("explicit timeouts missing: %v", allowed)
	}
	flushes := 0
	walk(decode(t, b), "", func(path, key string, val any) {
		if key == "flush_interval" {
			flushes++
			if val != float64(-1) {
				t.Errorf("%s.flush_interval = %v, want -1", path, val)
			}
		}
	})
	if flushes != proxies {
		t.Errorf("flush_interval set on %d of %d proxies", flushes, proxies)
	}
}

// accessLogs returns, for each log in the config, its include list and
// whether its encoder deletes request>uri.
func uriDeleted(t *testing.T, logs map[string]any, name string) bool {
	t.Helper()
	l, ok := logs[name].(map[string]any)
	if !ok {
		t.Fatalf("no log %q in %v", name, logs)
	}
	enc, _ := l["encoder"].(map[string]any)
	fields, _ := enc["fields"].(map[string]any)
	f, _ := fields["request>uri"].(map[string]any)
	return enc["format"] == "filter" && f["filter"] == "delete"
}

// A redirect's target stays out of every log that keeps no paths: the
// consent's redirect carries an OAuth code, and the http-to-https one the
// request's query.
func TestNoRedirectTargetInQuietLogs(t *testing.T) {
	routes := []Route{
		{Domain: "quiet.example.test", Upstream: "sg-q-web:80"},
		{Domain: "loud.example.test", Upstream: "sg-l-web:80", LogPaths: true},
	}
	b, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	logs := decode(t, b)["logging"].(map[string]any)["logs"].(map[string]any)
	for name, l := range logs {
		if name == pathsLog {
			continue
		}
		fields, _ := l.(map[string]any)["encoder"].(map[string]any)["fields"].(map[string]any)
		if f, _ := fields["resp_headers>Location"].(map[string]any); f["filter"] != "delete" {
			t.Errorf("log %q keeps the Location header", name)
		}
	}
}

// Cloudflare Access's identity of a person, and the other headers
// Cloudflare sets, reach an upstream from cloudflared only: from any other
// peer (another app's container on the app's network) they are deleted.
func TestCloudflareIdentityOnlyFromCloudflared(t *testing.T) {
	b, err := CaddyConfig([]Route{{Domain: "a.example.test", Upstream: "sg-a-web:80"}}, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	routes := decode(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)["routes"].([]any)
	first, _ := json.Marshal(routes[0])
	if !strings.Contains(string(first), `"not"`) || !strings.Contains(string(first), `"remote_ip"`) {
		t.Fatalf("the first route is not for peers other than cloudflared: %s", first)
	}
	for _, h := range []string{"CF-Connecting-IP", "Cf-*"} {
		if !strings.Contains(string(first), `"`+h+`"`) {
			t.Errorf("%s is kept from other peers: %s", h, first)
		}
	}
}

func TestNoURIInLogsByDefault(t *testing.T) {
	routes := []Route{
		{Domain: "quiet.example.test", Upstream: "sg-q-web:80"},
		{Domain: "loud.example.test", Upstream: "sg-l-web:80", LogPaths: true},
	}
	b, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, b)
	logs := m["logging"].(map[string]any)["logs"].(map[string]any)
	// Every log except the paths log deletes the URI (and so the query).
	for name := range logs {
		if name != pathsLog && !uriDeleted(t, logs, name) {
			t.Errorf("log %q keeps request>uri", name)
		}
	}
	if uriDeleted(t, logs, pathsLog) {
		t.Error("paths log deletes request>uri; LogPaths routes should keep it")
	}
	if inc := logs[pathsLog].(map[string]any)["include"]; !jsonEq(inc, []any{"http.log.access." + pathsLog}) {
		t.Errorf("paths log include = %v", inc)
	}
	srv := m["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
	names := srv["logs"].(map[string]any)["logger_names"].(map[string]any)
	if _, ok := names["quiet.example.test"]; ok || names["loud.example.test"] != pathsLog {
		t.Errorf("logger_names = %v, want only loud.example.test -> %s", names, pathsLog)
	}

	// Without LogPaths routes there is no paths log at all.
	b, err = CaddyConfig(routes[:1], CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	logs = decode(t, b)["logging"].(map[string]any)["logs"].(map[string]any)
	if _, ok := logs[pathsLog]; ok {
		t.Error("paths log present without LogPaths routes")
	}
	for name := range logs {
		if !uriDeleted(t, logs, name) {
			t.Errorf("log %q keeps request>uri", name)
		}
	}
}

func jsonEq(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func TestCaddyPins(t *testing.T) {
	b, err := CaddyConfig(galerieRoutes(t), CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, b)
	if a := m["admin"].(map[string]any)["listen"]; a != "localhost:2019" {
		t.Errorf("admin listen = %v, want container loopback only", a)
	}
	srv := m["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
	if !jsonEq(srv["listen"], []any{":80"}) {
		t.Errorf("listen = %v", srv["listen"])
	}
	// Only cloudflared is trusted, never the rest of sg-edge (its gateway
	// carries host traffic).
	cfd := []any{"10.254.254.2/32"}
	if !jsonEq(srv["trusted_proxies"], map[string]any{"source": "static", "ranges": cfd}) {
		t.Errorf("trusted_proxies = %v", srv["trusted_proxies"])
	}
	if !jsonEq(srv["client_ip_headers"], []any{"CF-Connecting-IP"}) {
		t.Errorf("client_ip_headers = %v", srv["client_ip_headers"])
	}
	// First, CF-Connecting-IP and Cloudflare's other headers are deleted
	// unless the peer is cloudflared.
	strip := srv["routes"].([]any)[0].(map[string]any)
	wantStrip := map[string]any{
		"match":  []any{map[string]any{"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": cfd}}}}},
		"handle": []any{map[string]any{"handler": "headers", "request": map[string]any{"delete": cfStripped()}}},
	}
	if !jsonEq(strip, wantStrip) {
		t.Errorf("first route = %v, want %v", strip, wantStrip)
	}
	route := srv["routes"].([]any)[1].(map[string]any)
	if !jsonEq(route["match"], []any{map[string]any{"host": []any{"galerie.example.net"}}}) {
		t.Errorf("match = %v", route["match"])
	}
	h := route["handle"].([]any)[0].(map[string]any)
	if !jsonEq(h["upstreams"], []any{map[string]any{"dial": "sg-galerie-caddy:80"}}) {
		t.Errorf("upstreams = %v", h["upstreams"])
	}
	set := h["headers"].(map[string]any)["request"].(map[string]any)["set"].(map[string]any)
	if _, ok := set["CF-Connecting-IP"]; ok {
		t.Error("CF-Connecting-IP is rewritten; it must pass through unchanged")
	}
	if !jsonEq(set["X-Forwarded-For"], []any{"{http.vars.client_ip}"}) {
		t.Errorf("X-Forwarded-For = %v", set["X-Forwarded-For"])
	}
	if !jsonEq(set["X-Real-IP"], []any{"{http.vars.client_ip}"}) {
		t.Errorf("X-Real-IP = %v", set["X-Real-IP"])
	}
	// Other client-address headers are deleted for every peer, on every
	// route (not only in the non-cloudflared first route).
	for _, rt := range srv["routes"].([]any)[1:] {
		hs := rt.(map[string]any)["handle"].([]any)[0].(map[string]any)
		if hs["handler"] != "reverse_proxy" {
			continue
		}
		del := hs["headers"].(map[string]any)["request"].(map[string]any)["delete"]
		if !jsonEq(del, proxyStripped()) {
			t.Errorf("route %v deletes %v", rt.(map[string]any)["match"], del)
		}
	}
}

func TestCaddyConfigRefusesBadInput(t *testing.T) {
	for _, tc := range []struct {
		routes []Route
		edge   string
	}{
		{[]Route{{Domain: "a.test", Upstream: "x:80"}}, "not-a-subnet"},
		{[]Route{{Domain: "a.test", Upstream: "x:80"}}, "10.0.0.0/30"},
		{[]Route{{Domain: "a.test", Upstream: "x:80"}}, "fd00::/64"},
		{[]Route{{Domain: "", Upstream: "x:80"}}, edge},
		{[]Route{{Domain: "a.test", Upstream: "x"}}, edge},
		{[]Route{{Domain: "a.test", Upstream: "x:80"}, {Domain: "a.test", Upstream: "y:80"}}, edge},
	} {
		if _, err := CaddyConfig(tc.routes, CaddyOptions{EdgeSubnet: tc.edge}); err == nil {
			t.Errorf("CaddyConfig(%+v, %q) succeeded", tc.routes, tc.edge)
		}
	}
}

// Whatever a client (or a non-cloudflared peer) sends, the public route
// passes the original Host and exactly one X-Forwarded-For: our Caddy's own
// view of the client. The forgeable client-address headers are deleted.
func TestCaddyOverwritesForgedClientHeaders(t *testing.T) {
	routes := append(galerieRoutes(t), PublicRoute("sheerglass.example.net", "10.254.254.1:7701"))
	b, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	srv := decode(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
	cfd := []any{"10.254.254.2/32"}
	rs := srv["routes"].([]any)
	// CF-Connecting-IP and Cloudflare's other headers survive only from
	// cloudflared.
	wantStrip := map[string]any{
		"match":  []any{map[string]any{"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": cfd}}}}},
		"handle": []any{map[string]any{"handler": "headers", "request": map[string]any{"delete": cfStripped()}}},
	}
	if !jsonEq(rs[0], wantStrip) {
		t.Errorf("first route = %v", rs[0])
	}
	var pub map[string]any
	for _, r := range rs {
		if jsonEq(r.(map[string]any)["match"], []any{map[string]any{"host": []any{"sheerglass.example.net"}}}) {
			pub = r.(map[string]any)
		}
	}
	if pub == nil {
		t.Fatal("no route for the public hostname")
	}
	h := pub["handle"].([]any)[0].(map[string]any)
	if h["handler"] != "reverse_proxy" || !jsonEq(h["upstreams"], []any{map[string]any{"dial": "10.254.254.1:7701"}}) {
		t.Errorf("public route handler = %v", h)
	}
	req := h["headers"].(map[string]any)["request"].(map[string]any)
	set := req["set"].(map[string]any)
	if !jsonEq(set["X-Forwarded-For"], []any{"{http.vars.client_ip}"}) {
		t.Errorf("X-Forwarded-For = %v: not exactly one entry, the client's", set["X-Forwarded-For"])
	}
	if _, ok := set["Host"]; ok {
		t.Error("the public route rewrites Host; the original must reach the listener")
	}
	if _, ok := h["rewrite"]; ok {
		t.Error("the public route rewrites the request")
	}
	if !jsonEq(req["delete"], proxyStripped()) {
		t.Errorf("public route deletes %v", req["delete"])
	}
	// Only cloudflared is trusted to name a client; the client IP comes
	// from CF-Connecting-IP through it.
	if !jsonEq(srv["trusted_proxies"], map[string]any{"source": "static", "ranges": cfd}) ||
		!jsonEq(srv["client_ip_headers"], []any{"CF-Connecting-IP"}) {
		t.Errorf("trusted_proxies %v, client_ip_headers %v", srv["trusted_proxies"], srv["client_ip_headers"])
	}
}

// Cloudflare may serve the hostname over plain http; the public route (and
// no other) answers such a request with a redirect to https, ahead of the
// proxy, believing only cloudflared's report of the scheme.
func TestPublicRouteRedirectsPlainHTTPFromTheTunnel(t *testing.T) {
	b, err := CaddyConfig(append(galerieRoutes(t), PublicRoute("sheerglass.example.net", "10.254.254.1:7701")), CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	srv := decode(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
	rs := srv["routes"].([]any)
	redirects, proxyAt, redirectAt := 0, -1, -1
	for i, r := range rs {
		h := r.(map[string]any)["handle"].([]any)[0].(map[string]any)
		if h["handler"] == "static_response" && h["status_code"] == float64(308) {
			redirects++
			redirectAt = i
			m := r.(map[string]any)["match"].([]any)
			if len(m) != 2 || !strings.Contains(string(b), `"X-Forwarded-Proto"`) || !strings.Contains(string(b), `CF-Visitor`) {
				t.Errorf("redirect match = %v", m)
			}
			for _, e := range m {
				if _, ok := e.(map[string]any)["remote_ip"]; !ok {
					t.Errorf("redirect match %v does not require cloudflared", e)
				}
			}
			if !jsonEq(h["headers"], map[string]any{"Location": []any{"https://sheerglass.example.net{http.request.uri}"}}) {
				t.Errorf("Location = %v", h["headers"])
			}
		}
		if h["handler"] == "reverse_proxy" && jsonEq(h["upstreams"], []any{map[string]any{"dial": "10.254.254.1:7701"}}) {
			proxyAt = i
		}
	}
	if redirects != 1 || redirectAt >= proxyAt || proxyAt < 0 {
		t.Errorf("redirects %d at %d, proxy at %d", redirects, redirectAt, proxyAt)
	}
	// Without the public route nothing changes.
	off, _ := CaddyConfig(galerieRoutes(t), CaddyOptions{EdgeSubnet: edge})
	if strings.Contains(string(off), "308") {
		t.Error("a redirect appears with the public entry off")
	}
}

// With two connector slots Caddy trusts exactly both, everywhere it
// trusts cloudflared: as a proxy, for CF-Connecting-IP and for its report
// of plain http; without, only the first.
func TestCaddyTrustsBothConnectors(t *testing.T) {
	routes := append(galerieRoutes(t), PublicRoute("sheerglass.example.net", "10.254.254.1:7701"))
	for _, tc := range []struct {
		two  bool
		want []any
	}{
		{true, []any{"10.254.254.2/32", "10.254.254.5/32"}},
		{false, []any{"10.254.254.2/32"}},
	} {
		b, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge, TwoSlots: tc.two})
		if err != nil {
			t.Fatal(err)
		}
		srv := decode(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
		if got := srv["trusted_proxies"].(map[string]any)["ranges"]; !jsonEq(got, tc.want) {
			t.Errorf("twoSlots=%v: trusted_proxies.ranges = %v, want %v", tc.two, got, tc.want)
		}
		rs := srv["routes"].([]any)
		not := rs[0].(map[string]any)["match"].([]any)[0].(map[string]any)["not"].([]any)[0].(map[string]any)["remote_ip"].(map[string]any)["ranges"]
		if !jsonEq(not, tc.want) {
			t.Errorf("twoSlots=%v: not remote_ip ranges = %v, want %v", tc.two, not, tc.want)
		}
		n := 0
		walk(srv, "", func(_, key string, val any) {
			if key == "remote_ip" {
				n++
				if r := val.(map[string]any)["ranges"]; !jsonEq(r, tc.want) {
					t.Errorf("twoSlots=%v: a remote_ip matcher has ranges %v, want %v", tc.two, r, tc.want)
				}
			}
		})
		if n < 3 {
			t.Errorf("twoSlots=%v: %d remote_ip matchers, want the strip and both redirect matchers", tc.two, n)
		}
	}
	if _, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: "10.1.1.8/29", TwoSlots: true}); err == nil {
		t.Error("two slots on a /29 edge were accepted")
	}
}

// TestCaddyFallbackUpstream: a route with a Fallback proxies to its
// upstream, then its fallback, the first that answers, a failed dial
// leaving that upstream out for a moment; a route without one is byte for
// byte what it was (the golden file), and the other routes are untouched.
func TestCaddyFallbackUpstream(t *testing.T) {
	routes := galerieRoutes(t)
	plain, err := CaddyConfig(routes, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(sourcePath(t, "testdata/caddy_galerie.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, want) {
		t.Fatal("a route without a fallback is not the golden config")
	}

	renamed := []Route{
		{Domain: "galerie.example.net", Upstream: "sg-k3f9q2-galerie-caddy:80", Fallback: "sg-galerie-caddy:80"},
		{Domain: "shop.example.net", Upstream: "sg-shop-web:8080"},
	}
	b, err := CaddyConfig(renamed, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	proxies := map[string]map[string]any{}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	srv := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
	for _, r := range srv["routes"].([]any) {
		rm := r.(map[string]any)
		ms, _ := rm["match"].([]any)
		if len(ms) != 1 {
			continue
		}
		hosts, _ := ms[0].(map[string]any)["host"].([]any)
		if len(hosts) != 1 {
			continue
		}
		proxies[hosts[0].(string)] = rm["handle"].([]any)[0].(map[string]any)
	}
	g := proxies["galerie.example.net"]
	ups, _ := json.Marshal(g["upstreams"])
	if string(ups) != `[{"dial":"sg-k3f9q2-galerie-caddy:80"},{"dial":"sg-galerie-caddy:80"}]` {
		t.Errorf("galerie upstreams %s, want the new name then the old", ups)
	}
	lb, _ := json.Marshal(g["load_balancing"])
	if string(lb) != `{"selection_policy":{"policy":"first"},"try_duration":"5s"}` {
		t.Errorf("galerie load balancing %s", lb)
	}
	hc, _ := json.Marshal(g["health_checks"])
	if string(hc) != `{"passive":{"fail_duration":"1s","max_fails":1}}` {
		t.Errorf("galerie health checks %s", hc)
	}
	s := proxies["shop.example.net"]
	ups, _ = json.Marshal(s["upstreams"])
	if string(ups) != `[{"dial":"sg-shop-web:8080"}]` || s["load_balancing"] != nil || s["health_checks"] != nil {
		t.Errorf("shop's route without a fallback changed: %v", s)
	}
	// Everything but galerie's proxy is as for one upstream.
	one, err := CaddyConfig([]Route{{Domain: "galerie.example.net", Upstream: "sg-k3f9q2-galerie-caddy:80"}, renamed[1]}, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	strip := func(b []byte) string {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		srv := m["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
		for _, r := range srv["routes"].([]any) {
			for _, h := range r.(map[string]any)["handle"].([]any) {
				if h := h.(map[string]any); h["handler"] == "reverse_proxy" {
					delete(h, "upstreams")
					delete(h, "load_balancing")
					delete(h, "health_checks")
				}
			}
		}
		out, _ := json.Marshal(m)
		return string(out)
	}
	if strip(b) != strip(one) {
		t.Errorf("a fallback changed more than its route's proxy:\n%s\n%s", strip(b), strip(one))
	}
	if _, err := CaddyConfig([]Route{{Domain: "x.example.net", Upstream: "a:80", Fallback: "b"}}, CaddyOptions{EdgeSubnet: edge}); err == nil {
		t.Error("a fallback that is not container:port was taken")
	}
}

// cfStripped is what the first route deletes from a peer other than
// cloudflared.
func cfStripped() []any {
	out := []any{"CF-Connecting-IP"}
	for _, h := range cloudflareHeaders {
		out = append(out, h)
	}
	return out
}

// proxyStripped is what every proxy route deletes, whatever the peer.
func proxyStripped() []any {
	out := []any{"True-Client-IP", "Forwarded", "X-Client-IP"}
	for _, h := range underscoreHeaders {
		out = append(out, h)
	}
	return out
}
