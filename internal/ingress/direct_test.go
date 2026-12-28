package ingress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

const (
	directHost   = "sheerglass.example.net"
	directListen = "10.254.254.1:7701"
	cfSecret     = "cf-t0ken-value"
)

// directApps are app domains direct mode serves through sg-caddy.
var directApps = []string{"perline.example.net", "shop.example.test"}

func direct(t *testing.T, dns01 bool, apps ...string) (model.Container, model.VolumeSpec) {
	t.Helper()
	d := DirectEntry{Hostname: directHost, Listen: directListen, Apps: apps}
	if dns01 {
		d.DNS01, d.CFToken = true, cfSecret
	}
	c, v, err := DirectPlatform(conf, "default", "d-1", d)
	if err != nil {
		t.Fatal(err)
	}
	return c, v
}

// decode is a generated config as nested maps.
func decodeCfg(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("config is not JSON: %v\n%s", err, b)
	}
	return m
}

func servers(t *testing.T, cfg map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for k, v := range cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any) {
		out[k] = v.(map[string]any)
	}
	return out
}

func TestDirectCaddyHasNoAppNetworksAndOnlyItsHosts(t *testing.T) {
	for _, apps := range [][]string{nil, directApps} {
		c, _ := direct(t, false, apps...)
		hosts := append([]string{directHost}, apps...)
		if !slices.Equal(c.Networks, []string{EdgeNetwork}) {
			t.Errorf("networks = %v, want sg-edge alone", c.Networks)
		}
		if c.Name != "sg-caddypublic" || c.Image != "caddy:2" {
			t.Errorf("name/image = %s %s", c.Name, c.Image)
		}
		if c.Labels[resolve.LabelManaged] != "true" || c.Labels[resolve.LabelApp] != PlatformApp {
			t.Errorf("labels = %v", c.Labels)
		}
		_, pub, _ := ProxyAddresses(edge)
		if !maps.Equal(c.IPv4, map[string]string{EdgeNetwork: pub.String()}) {
			t.Errorf("IPv4 = %v, want %s pinned on sg-edge", c.IPv4, pub)
		}
		if len(c.Files) != 1 || !c.Files[0].Reload || c.Files[0].Path != CaddyPublicConfigPath {
			t.Fatalf("files = %+v", c.Files)
		}
		conf := string(c.Files[0].Content)
		cfg := decodeCfg(t, c.Files[0].Content)
		// Each host has one matcher in each server, and no other host appears.
		if n := strings.Count(conf, `"host"`); n != 2*len(hosts) {
			t.Errorf("%d host matchers, want %d (a redirect and a proxy each)", n, 2*len(hosts))
		}
		for name, s := range servers(t, cfg) {
			var got []string
			for _, r := range s["routes"].([]any) {
				match, _ := r.(map[string]any)["match"].([]any)
				for _, m := range match {
					for _, h := range m.(map[string]any)["host"].([]any) {
						got = append(got, h.(string))
					}
				}
			}
			if !slices.Equal(got, hosts) {
				t.Errorf("%s: hosts %v, want %v, the public hostname first", name, got, hosts)
			}
			if ah, ok := s["automatic_https"].(map[string]any); ok && ah["disable"] == true {
				t.Error("automatic https is disabled")
			}
		}
		if strings.Contains(conf, `"disable": true`) {
			t.Error("something is disabled in the config")
		}
		// The last route of each server refuses any other host, with no proxy.
		for name, s := range servers(t, cfg) {
			routes := s["routes"].([]any)
			last, _ := json.Marshal(routes[len(routes)-1])
			if strings.Contains(string(last), "reverse_proxy") || !strings.Contains(string(last), "static_response") {
				t.Errorf("%s: last route = %s, want a refusal", name, last)
			}
		}
		// TLS: only its hosts' SNI are answered, and Host must match it.
		https := servers(t, cfg)["sheerglass-https"]
		if https["strict_sni_host"] != true {
			t.Error("strict_sni_host is not on")
		}
		want, _ := json.Marshal([]any{map[string]any{"match": map[string]any{"sni": hosts}}})
		if raw, _ := json.Marshal(https["tls_connection_policies"]); string(raw) != string(want) {
			t.Errorf("tls_connection_policies = %s, want %s", raw, want)
		}
		// Each app domain's :80 route redirects it to https, alone.
		for _, r := range servers(t, cfg)["sheerglass-http"]["routes"].([]any)[1:len(hosts)] {
			raw, _ := json.Marshal(r)
			h := r.(map[string]any)["match"].([]any)[0].(map[string]any)["host"].([]any)[0].(string)
			if !strings.Contains(string(raw), `"Location":["https://`+h+`{http.request.uri}"]`) || !strings.Contains(string(raw), `"status_code":308`) {
				t.Errorf(":80 route of %s = %s", h, raw)
			}
		}
		// No default site and no admin endpoint beyond the container's loopback.
		if cfg["admin"].(map[string]any)["listen"] != "localhost:2019" {
			t.Errorf("admin = %v", cfg["admin"])
		}
		if !slices.Equal(c.Cmd, []string{"caddy", "run", "--config", CaddyPublicConfigPath, "--watch"}) {
			t.Errorf("cmd = %v", c.Cmd)
		}
	}
}

// An app domain is proxied to sg-caddy, on sg-edge, by its name: a client's
// copies of the address headers and every Cloudflare header are deleted
// first, then the TCP peer is set as the client address sg-caddy takes
// from a trusted proxy (CF-Connecting-IP), with X-Real-IP and
// X-Forwarded-For, and the scheme as https.
func TestDirectAppRouteProxiesToCaddy(t *testing.T) {
	c, _ := direct(t, false, directApps...)
	cfg := decodeCfg(t, c.Files[0].Content)
	routes := servers(t, cfg)["sheerglass-https"]["routes"].([]any)
	if raw, _ := json.Marshal(routes[0]); !strings.Contains(string(raw), `"dial":"`+directListen+`"`) || !strings.Contains(string(raw), directHost) {
		t.Errorf("first route = %s, want the public hostname's", raw)
	}
	for i, app := range directApps {
		r := routes[i+1].(map[string]any)
		if r["terminal"] != true {
			t.Errorf("%s: not terminal", app)
		}
		handle := r["handle"].([]any)
		if len(handle) != 2 {
			t.Fatalf("%s: %d handlers, want a headers handler and the proxy", app, len(handle))
		}
		del := handle[0].(map[string]any)
		if del["handler"] != "headers" {
			t.Fatalf("%s: first handler %v", app, del["handler"])
		}
		h := sentHeaders()
		for _, k := range []string{"X-Forwarded-For", "X-Real-IP", "X-Forwarded-Proto", "Forwarded", "True-Client-IP", "X-Client-IP"} {
			h.Set(k, "forged")
		}
		caddyDelete(h, del["request"].(map[string]any)["delete"].([]any))
		if len(del["request"].(map[string]any)) != 1 {
			t.Errorf("%s: the headers handler does more than delete: %v", app, del["request"])
		}
		for k := range h {
			if k != "X-App-Header" {
				t.Errorf("%s: a client's %s reaches sg-caddy", app, k)
			}
		}
		proxy := handle[1].(map[string]any)
		if proxy["handler"] != "reverse_proxy" || proxy["flush_interval"] != -1.0 {
			t.Errorf("%s: proxy = %v", app, proxy)
		}
		if raw, _ := json.Marshal(proxy["upstreams"]); string(raw) != `[{"dial":"sg-caddy:80"}]` {
			t.Errorf("%s: upstreams = %s", app, raw)
		}
		req := proxy["headers"].(map[string]any)["request"].(map[string]any)
		if _, ok := req["delete"]; ok {
			t.Errorf("%s: the proxy deletes after it sets: %v", app, req)
		}
		want := `{"CF-Connecting-IP":["{http.vars.client_ip}"],"X-Forwarded-For":["{http.vars.client_ip}"],"X-Forwarded-Proto":["https"],"X-Real-IP":["{http.vars.client_ip}"]}`
		if raw, _ := json.Marshal(req["set"]); string(raw) != want {
			t.Errorf("%s: set = %s, want %s", app, raw, want)
		}
	}
	// Nothing names a timeout that cuts a body.
	if conf := string(c.Files[0].Content); strings.Contains(conf, "read_timeout") || strings.Contains(conf, "write_timeout") || strings.Contains(conf, "response_header_timeout") {
		t.Error("a timeout that cuts a body")
	}
}

// Adding app domains, changing them or taking them away changes
// sg-caddypublic's Reload file alone: its hash, ports, mounts, networks,
// address, env and memory are what they are without any, and what v0.20.5
// made for the same settings. Nothing that serves the public hostname is
// recreated.
func TestDirectAppRoutesRecreateNothing(t *testing.T) {
	for _, dns01 := range []bool{false, true} {
		bare, _ := direct(t, dns01)
		want := goldenPublicHashHTTP01
		if dns01 {
			want = goldenPublicHashDNS01
		}
		if bare.ConfigHash != want {
			t.Errorf("dns01=%v: hash %s, want v0.20.5's %s", dns01, bare.ConfigHash, want)
		}
		for _, apps := range [][]string{directApps[:1], directApps} {
			c, v := direct(t, dns01, apps...)
			_, bv := direct(t, dns01)
			if c.ConfigHash != bare.ConfigHash {
				t.Errorf("dns01=%v apps=%v: hash %s, want %s", dns01, apps, c.ConfigHash, bare.ConfigHash)
			}
			if !slices.Equal(c.Ports, bare.Ports) || !slices.Equal(c.Mounts, bare.Mounts) || !slices.Equal(c.Networks, bare.Networks) ||
				!maps.Equal(c.IPv4, bare.IPv4) || !maps.Equal(c.Env, bare.Env) || c.MemoryMB != bare.MemoryMB ||
				!slices.Equal(c.SecretEnv, bare.SecretEnv) || !slices.Equal(c.Cmd, bare.Cmd) || c.Image != bare.Image || v != bv {
				t.Errorf("dns01=%v apps=%v: a field besides the Reload file changed:\n%+v\n%+v", dns01, apps, c, bare)
			}
			if len(c.Files) != 1 || !c.Files[0].Reload || string(c.Files[0].Content) == string(bare.Files[0].Content) {
				t.Errorf("dns01=%v apps=%v: the routes are not in the Reload file", dns01, apps)
			}
		}
	}
}

func TestDirectCaddyIgnoresClientAddressHeaders(t *testing.T) {
	c, _ := direct(t, false)
	cfg := decodeCfg(t, c.Files[0].Content)
	for name, s := range servers(t, cfg) {
		if _, ok := s["trusted_proxies"]; ok {
			t.Errorf("%s: trusted_proxies set: the TCP peer is the client", name)
		}
		if _, ok := s["client_ip_headers"]; ok {
			t.Errorf("%s: client_ip_headers set", name)
		}
	}
	raw, _ := json.Marshal(servers(t, cfg)["sheerglass-https"]["routes"])
	conf := string(raw)
	for _, want := range []string{`"X-Forwarded-For":["{http.vars.client_ip}"]`, `"X-Real-IP":["{http.vars.client_ip}"]`,
		`"flush_interval":-1`, `"dial":"` + directListen + `"`} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %s:\n%s", want, conf)
		}
	}
	for _, h := range []string{"CF-Connecting-IP", "True-Client-IP", "Forwarded", "X-Client-IP", "Cf-*", "Cf_*", "X_forwarded_*"} {
		if !strings.Contains(conf, `"`+h+`"`) {
			t.Errorf("config does not delete %s", h)
		}
	}
	if strings.Contains(conf, "read_timeout") || strings.Contains(conf, "write_timeout") || strings.Contains(conf, "response_header_timeout") {
		t.Error("a timeout that cuts a body")
	}
	// Request URIs and headers stay out of the logs.
	full := string(c.Files[0].Content)
	if !strings.Contains(full, `"request>uri"`) || !strings.Contains(full, `"request>headers"`) {
		t.Error("logs keep URIs or request headers")
	}
	if !strings.Contains(full, `"resp_headers>Location"`) {
		t.Error("logs keep the Location header")
	}
}

func TestDirectPublishesOnly80And443(t *testing.T) {
	c, _ := direct(t, false)
	want := []model.PortBinding{{HostIP: "0.0.0.0", HostPort: 80, ContainerPort: 80}, {HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443}}
	if !slices.Equal(c.Ports, want) {
		t.Errorf("ports = %v", c.Ports)
	}
	// HTTP/3 would need 443/udp: the server speaks h1 and h2 only.
	cfg := decodeCfg(t, c.Files[0].Content)
	if raw, _ := json.Marshal(servers(t, cfg)["sheerglass-https"]["protocols"]); string(raw) != `["h1","h2"]` {
		t.Errorf("protocols = %s", raw)
	}
	// The loopback port stays on sg-caddy, which gets no public route.
	cs, _, err := Platform(conf, "default", "d-1", galerieRoutes(t), nil, tunToken, nil, false, PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if caddy := byName(t, cs, CaddyName); !slices.Equal(caddy.Ports, []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 18080, ContainerPort: 80}}) {
		t.Errorf("sg-caddy ports = %v", caddy.Ports)
	}
	if strings.Contains(string(byName(t, cs, CaddyName).Files[0].Content), directHost) {
		t.Error("sg-caddy routes the public hostname in direct mode")
	}
}

func TestDirectVolumeHoldsCertificates(t *testing.T) {
	c, v := direct(t, false)
	if v.Name == "" || !strings.Contains(v.Path, "default/_platform/") {
		t.Errorf("volume = %+v", v)
	}
	if !slices.Contains(c.Mounts, model.Mount{Volume: v.Name, ContainerPath: "/data"}) {
		t.Errorf("mounts = %+v", c.Mounts)
	}
	for _, m := range c.Mounts {
		if m.HostPath != "" {
			t.Errorf("host path mount %+v on the internet-facing container", m)
		}
	}
}

func TestDirectDNS01TokenReachesOnlyTheEnv(t *testing.T) {
	c, _ := direct(t, true)
	if c.Env["CF_API_TOKEN"] != cfSecret {
		t.Errorf("env = %v", c.Env)
	}
	conf := string(c.Files[0].Content)
	if strings.Contains(conf, cfSecret) || !strings.Contains(conf, "{env.CF_API_TOKEN}") || !strings.Contains(conf, `"cloudflare"`) {
		t.Errorf("config must reference the env, never hold the token:\n%s", conf)
	}
	if strings.Contains(c.ConfigHash, cfSecret) {
		t.Error("hash holds the token")
	}
	// HTTP-01 puts nothing in the env and no dns provider in the config.
	h, _ := direct(t, false)
	if len(h.Env) != 0 || strings.Contains(string(h.Files[0].Content), "cloudflare") {
		t.Errorf("http-01: env %v", h.Env)
	}
	// DNS-01 needs the token.
	if _, _, err := DirectPlatform(conf0(), "default", "d-1", DirectEntry{Hostname: directHost, Listen: directListen, DNS01: true}); err == nil {
		t.Error("dns01 without a token was accepted")
	}
	// Errors never carry the token.
	if _, _, err := DirectPlatform(conf0(), "default", "d-1", DirectEntry{Hostname: "Bad Host", Listen: directListen, DNS01: true, CFToken: cfSecret}); err == nil || strings.Contains(err.Error(), cfSecret) {
		t.Errorf("err = %v", err)
	}
}

func TestDirectConfigRefusesBadInput(t *testing.T) {
	for _, tc := range []struct{ host, up string }{
		{"", directListen}, {"two words", directListen}, {"a.example.net,b.example.net", directListen},
		{"*.example.net", directListen}, {directHost, ""}, {directHost, "nocolon"}, {directHost, "10.254.254.1:0"},
	} {
		if _, err := CaddyPublicConfig(tc.host, tc.up, false, nil); err == nil {
			t.Errorf("CaddyPublicConfig(%q, %q) accepted", tc.host, tc.up)
		}
	}
	// An app domain that is no plain host, given twice, or the public
	// hostname, is refused: it could match more than its own name, or
	// stand before the public hostname's route.
	for _, apps := range [][]string{
		{"*.example.net"}, {"Shop.example.net"}, {"shop.example.net."}, {"{http.request.host}"}, {"localhost"}, {""},
		{"shop.example.net", "shop.example.net"}, {directHost},
	} {
		if _, err := CaddyPublicConfig(directHost, directListen, false, apps); err == nil {
			t.Errorf("app domains %q accepted", apps)
		}
	}
}

// The HTTP-01 config is pinned: a change is a decision, not an accident.
func TestDirectCaddyConfigGolden(t *testing.T) {
	b, err := CaddyPublicConfig(directHost, directListen, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashOf(b); got != goldenDirectHTTP01 {
		t.Errorf("HTTP-01 config hash = %s, want %s:\n%s", got, goldenDirectHTTP01, b)
	}
	b, err = CaddyPublicConfig(directHost, directListen, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashOf(b); got != goldenDirectDNS01 {
		t.Errorf("DNS-01 config hash = %s, want %s:\n%s", got, goldenDirectDNS01, b)
	}
}

// With a caddy binary on the path, every generated config validates. CI's
// docker job puts the one of the ingress's image there, and sets
// SG_NEED_CADDY so that this fails rather than skips without it.
func TestCaddyValidateGeneratedConfigs(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		if os.Getenv("SG_NEED_CADDY") != "" {
			t.Fatalf("SG_NEED_CADDY is set and there is no caddy on the path: %v", err)
		}
		t.Skip("no caddy binary on the path: CI's docker job validates with the one of " + config.DefaultCaddyImage)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tun, _ := CaddyConfig(append(galerieRoutes(t), PublicRoute(directHost, directListen)), CaddyOptions{EdgeSubnet: edge})
	pub, _ := CaddyPublicConfig(directHost, directListen, false, nil)
	allow, err := CaddyConfig(allowRoutes(t), allowOptions())
	if err != nil {
		t.Fatal(err)
	}
	pubApps, err := CaddyPublicConfig(directHost, directListen, false, directApps)
	if err != nil {
		t.Fatal(err)
	}
	o := allowOptions()
	_, o.DirectProxy, _ = ProxyAddresses(o.EdgeSubnet)
	allowDirect, err := CaddyConfig(allowRoutes(t), o)
	if err != nil {
		t.Fatal(err)
	}
	// sg-caddytailnet with its internal CA (DNS-01 needs a Caddy with the
	// Cloudflare module, which the stock image lacks), and with no route.
	tail, err := CaddyTailnetConfig(tailRoutes(t), tailFrom, tailAt, testVerifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	tailNone, err := CaddyTailnetConfig(nil, tailFrom, tailAt, testVerifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"tunnel.json": tun, "direct.json": pub, "allow.json": allow,
		"direct-apps.json": pubApps, "allow-direct.json": allowDirect, "tailnet.json": tail, "tailnet-none.json": tailNone} {
		if out, err := exec.Command(bin, "validate", "--config", write(name, b)).CombinedOutput(); err != nil {
			t.Errorf("caddy validate %s: %v\n%s", name, err, out)
		}
	}
}

func conf0() config.IngressConf { return conf }

const (
	goldenDirectHTTP01 = "090da14f8ae65568bf55ed976628c6212c5041e7076cfe186a7be8b0ebfb18c7"
	goldenDirectDNS01  = "84b3ce81094c1144a74393de15d8df26d17cce869a0812bf3c9f7c960b606b7f"
	// sg-caddypublic's ConfigHash as v0.20.5 made it for direct(t, false)
	// and direct(t, true): a different one recreates the container that
	// serves the public hostname at the upgrade.
	goldenPublicHashHTTP01 = "a85f4e0fe33bea6c0198af401f97680cb1158c4fccac172d9b9f95ae5b1c3dc4"
	goldenPublicHashDNS01  = "a66d0a4dc012aad82e5b3777baea5f24d3215dc8cc2387086086c613acbd953a"
)

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestDirectMarksItsDNS01TokenSecret(t *testing.T) {
	c, _ := direct(t, true)
	if !slices.Equal(c.SecretEnv, []string{CFTokenEnv}) {
		t.Errorf("SecretEnv = %v", c.SecretEnv)
	}
	if c2, _ := direct(t, false); len(c2.SecretEnv) != 0 {
		t.Errorf("HTTP-01 SecretEnv = %v", c2.SecretEnv)
	}
}

// The DNS challenge's token covers the public hostname's zone alone: with
// DNS-01 only the hostname is a subject of its policy, and the app domains
// take their certificates by Caddy's default issuer (HTTP-01 on :80, or
// TLS-ALPN-01 on :443), as with HTTP-01, where there is no policy at all.
func TestDirectAppDomainsGetTheirCertificates(t *testing.T) {
	c, _ := direct(t, true, directApps...)
	pols := decodeCfg(t, c.Files[0].Content)["apps"].(map[string]any)["tls"].(map[string]any)["automation"].(map[string]any)["policies"].([]any)
	if len(pols) != 1 {
		t.Fatalf("%d policies", len(pols))
	}
	if got := pols[0].(map[string]any)["subjects"]; !jsonEq(got, []string{directHost}) {
		t.Errorf("subjects = %v, want the public hostname alone", got)
	}
	if bare, _ := direct(t, true); string(bare.Files[0].Content) == string(c.Files[0].Content) {
		t.Error("the app domains are not served")
	}
	h, _ := direct(t, false, directApps...)
	if _, ok := decodeCfg(t, h.Files[0].Content)["apps"].(map[string]any)["tls"]; ok {
		t.Error("HTTP-01 has a TLS policy")
	}
}

// DirectServed reads the app domains back from a stored sg-caddypublic:
// what it serves, the public hostname aside; none of another container
// or of a config that is not sg-caddypublic's.
func TestDirectServedReadsTheAppsBack(t *testing.T) {
	c, _ := direct(t, false, directApps...)
	if got := DirectServed(c); !slices.Equal(got, directApps) {
		t.Errorf("served %v, want %v", got, directApps)
	}
	bare, _ := direct(t, true)
	if got := DirectServed(bare); len(got) != 0 {
		t.Errorf("served %v without apps", got)
	}
	other := c
	other.Name = CaddyName
	if got := DirectServed(other); got != nil {
		t.Errorf("served %v of sg-caddy", got)
	}
	broken := c
	broken.Files = []model.File{{Path: c.Files[0].Path, Content: []byte("{")}}
	if got := DirectServed(broken); got != nil {
		t.Errorf("served %v of a broken config", got)
	}
}
