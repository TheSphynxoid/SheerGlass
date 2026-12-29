package ingress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	objnames "github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// The tailnet: routes whose list has a tailnet entry are served to the
// box's tailnet by a pair of platform containers on the ingress node, apart
// from sg-caddy and sg-caddypublic (which are never recreated for it).
//
//   - sg-tailnet is the official tailscale/tailscale image in userspace
//     mode: a device of the tailnet of its own, with no capability, device,
//     port or Docker socket, never the host's tailscaled. Its Serve config
//     (ServeConfig) passes TCP 443 to sg-caddytailnet with the peer's
//     tailnet address in a PROXY v2 header. It holds the pair's network
//     namespace: on sg-edge (its way out, with the default route, and to
//     the verifier) and on the routes' app networks, forwarding off.
//   - sg-caddytailnet is a Caddy of its own, in sg-tailnet's namespace, that
//     serves those routes alone (CaddyTailnetConfig) on 127.0.0.2:8443.
//     Nothing outside the namespace reaches a loopback address there (the
//     kernel drops one from any other interface), and netstack hands a
//     tailnet peer 127.0.0.1 alone, so only Serve, dialling from
//     127.0.0.1, reaches it. Its PROXY wrapper takes a header from
//     127.0.0.1 alone, and a request whose peer is no tailnet address is
//     refused before any route. Nothing of it listens on 127.0.0.1: no
//     admin API. A tailnet entry is decided by the verifier, which asks
//     sg-tailnet's LocalAPI who the peer is (WhoIs).
//
// Docker binds the shared namespace to sg-tailnet's id: whenever
// sg-tailnet is made or started anew, sg-caddytailnet is made anew after
// it (the runtime's NetworkOf), a short stop of the tailnet routes alone.
//
// The platform names have a single hyphen after "sg", which no app's
// object can have (see CaddyPublicName).
const (
	TailnetName      = "sg-tailnet"
	CaddyTailnetName = "sg-caddytailnet"
	// TailnetRunVolume holds tailscaled.sock; the agent reads it from the host.
	TailnetRunVolume = "sg-tailnetrun"
	TailnetSocket    = "tailscaled.sock"
	// CaddyTailnetVolume is sg-caddytailnet's data (/data): its internal
	// CA, which the tailnet's devices trust, and its certificates. Kept
	// across a recreate, so that the CA a device trusts stays the same.
	CaddyTailnetVolume = "sg-tailnetcerts"
	// TailnetServePath is where sg-tailnet reads its Serve config, a
	// Reload file (containerboot applies a rewrite live).
	TailnetServePath = "/etc/sheerglass/serve.json"
	// CaddyTailnetConfigPath is where sg-caddytailnet reads its watched
	// config.
	CaddyTailnetConfigPath = "/etc/sheerglass/caddytailnet.json"
	caddyTailnetPort       = 8443
	// tailnetServeFrom is where Serve dials sg-caddytailnet from.
	tailnetServeFrom = "127.0.0.1/32"

	tailnetStateDir = "/var/lib/tailscale"
	tailnetRunDir   = "/run/sg"
	tailnetServer   = "sheerglass-tailnet"
	// tailnetProxyTimeout is how long the PROXY wrapper waits for the
	// header: sg-tailnet writes it as it connects.
	tailnetProxyTimeout = "5s"
)

// tailnetRanges are every address a tailnet device can have: Tailscale's
// CGNAT range and its ULA range, which Headscale's prefixes must lie in
// too. A request to sg-caddytailnet from any other address (the pair's
// gateway, which the host reaches it by, a container on a network it
// joins) came through no tailnet.
var tailnetRanges = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

// tailnetListenerEnv are containerboot's settings that would open a
// listener in sg-tailnet's namespace, each off. Its netstack forwards a
// tailnet connection to 127.0.0.1 there, so a peer would reach any of them.
// TS_LOCAL_ADDR_PORT is not among them: empty, it is its default
// ([::]:9002), which only TS_ENABLE_HEALTH_CHECK or TS_ENABLE_METRICS
// opens, and both are false.
var tailnetListenerEnv = map[string]string{
	"TS_ENABLE_HEALTH_CHECK":        "false",
	"TS_ENABLE_METRICS":             "false",
	"TS_HEALTHCHECK_ADDR_PORT":      "",
	"TS_SOCKS5_SERVER":              "",
	"TS_OUTBOUND_HTTP_PROXY_LISTEN": "",
}

// TailnetEntry is the tailnet pair as the ingress node runs it: the auth
// key (from the vault; it reaches only sg-tailnet's env), the control
// server ("" for Tailscale's), the device's host name and the image
// (tailnet.*). Verifier is the verifier's address, as
// PlatformOptions.Verifier. With DNS01 sg-caddytailnet gets the
// Cloudflare token (CFToken, its env alone) and takes the certificates of
// the served domains in DNS01Zone (the token's zone) by DNS-01; every
// other domain's comes from Caddy's internal CA.
//
// Joined says the device has joined, its state in its TailnetStateVolume:
// sg-tailnet then gets no auth key at all (AuthKey is ignored), so the
// key is in the container's config only until the first join. TS_AUTH_ONCE
// and the state keep the device joined.
type TailnetEntry struct {
	AuthKey, ControlURL, Hostname, Image string
	Joined                               bool
	DNS01                                bool
	CFToken                              string
	DNS01Zone                            string
	Verifier                             string
}

// tailnetListen is sg-caddytailnet's address in sg-tailnet's namespace: a
// loopback address that is not 127.0.0.1, which netstack hands to tailnet
// peers. (127.0.0.3 would be a roll's.)
var tailnetListen = netip.MustParseAddr("127.0.0.2")

// DefaultControlURL is the control server a device joins without
// tailnet.control_url: Tailscale's, as tailscaled names it.
const DefaultControlURL = "https://controlplane.tailscale.com"

// TailnetServer is the hash of the control server controlURL ("" for
// DefaultControlURL): 16 lowercase hex of the SHA-256 of its URL without a
// trailing slash, in lower case. The agent reports it of the server its
// device is on (tailscaled's prefs), and the pair's state volume is named
// for it (TailnetStateVolume).
func TailnetServer(controlURL string) string {
	u := controlURL
	if u == "" {
		u = DefaultControlURL
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimRight(u, "/"))))
	return hex.EncodeToString(sum[:8])
}

// TailnetStateVolume is the name of sg-tailnet's state for the control
// server controlURL: the device's identity there (names.TailnetState).
// Losing it needs a new auth key (TS_AUTH_ONCE: a spent key is never used
// again), so it is kept when the pair is removed; a new control server has
// a volume of its own, empty, and the old one is dropped once the device
// joined the new server (Assignment.DropVolumes).
func TailnetStateVolume(controlURL string) string {
	return objnames.TailnetState(TailnetServer(controlURL))
}

// TailnetStateSpec is org's tailnet state volume name: under its platform
// app's directory, at tailnetstate-<server hash>.
func TailnetStateSpec(org, name string) model.VolumeSpec {
	return model.VolumeSpec{Name: name, Path: org + "/" + PlatformApp + "/" + strings.TrimPrefix(name, "sg-")}
}

// tailnetSysctls turn forwarding off in sg-tailnet's namespace (on sg-edge
// and every app network of the tailnet routes, it would otherwise route
// between them; Serve needs none, netstack is no kernel forwarding), and
// IPv6 off: sg-edge has no IPv6, so gw-priority can't keep an IPv6 default
// route off an app network that has IPv6. Docker gives the namespace no
// IPv6 address there, and a tailnet peer's IPv6 connection is netstack's.
var tailnetSysctls = map[string]string{
	"net.ipv4.ip_forward":                "0",
	"net.ipv6.conf.all.disable_ipv6":     "1",
	"net.ipv6.conf.default.disable_ipv6": "1",
}

var tailnetLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// printableASCII reports whether s is printable ASCII without a space
// (0x21 to 0x7e), as settings.validTailnet* check it: a value of
// sg-tailnet's env that no split on spaces makes two.
func printableASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// ServeConfig is sg-tailnet's Serve config: TCP 443 forwarded to
// sg-caddytailnet's port at caddy (tailnetListen, in sg-tailnet's own
// namespace) with a PROXY v2 header, and nothing else (no Web handler, no
// Funnel: the routes never leave the tailnet).
func ServeConfig(caddy netip.Addr) []byte {
	type handler struct {
		TCPForward    string
		ProxyProtocol int
	}
	b, _ := json.Marshal(struct {
		TCP map[string]handler
	}{map[string]handler{"443": {TCPForward: netip.AddrPortFrom(caddy, caddyTailnetPort).String(), ProxyProtocol: 2}}})
	return b
}

// CaddyTailnetConfig is sg-caddytailnet's JSON config. It pins:
//   - one server listening on 127.0.0.2:8443 alone (tailnetListen), its
//     listener wrapped by proxy_protocol, which takes a header from
//     127.0.0.1 (Serve) alone and refuses one from any other peer, then
//     TLS. A connection without a header keeps its own address, so the
//     first route refuses (the fixed 403) every request whose peer is no
//     tailnet address (tailnetRanges). Only HTTP/1.1 and HTTP/2; no
//     redirect server (nothing on :80);
//   - no admin API: on 127.0.0.1 a tailnet peer would reach it (netstack
//     forwards there), whatever Host it sends. The config is reloaded by
//     the file watch (--watch);
//   - the routes whose list has a tailnet entry (Allow.HasTailnet, a list
//     of NewTailnetAllow), each as on sg-caddy (listRoutes), but with the
//     peer as the client: no proxy is trusted. An entry of addresses alone
//     holds in Caddy when the peer is in a range; any other entry goes to
//     the verifier at verifier, told it came through the entry (Sg-Via:
//     entry) and the peer (Sg-Peer). A route without such a list is not
//     served (404), a Closed one or one whose list can't be written is the
//     fixed 403;
//   - the client-address and Cloudflare headers deleted as on
//     sg-caddypublic (no Cloudflare stands in front), the token headers as
//     on sg-caddy;
//   - TLS for the served domains: by DNS-01 through Cloudflare for those
//     in dns01 (the token is the placeholder {env.CF_API_TOKEN}), every
//     other's from Caddy's internal CA. None takes a public ACME challenge;
//   - logs as on sg-caddy.
func CaddyTailnetConfig(routes []Route, verifier string, dns01 []string) ([]byte, error) {
	if verifier != "" && !hostPort(verifier) {
		return nil, fmt.Errorf("ingress: the verifier %q is not address:port", verifier)
	}
	caddyRoutes := []any{
		map[string]any{
			"match":    []any{map[string]any{"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": tailnetRanges}}}}},
			"handle":   []any{forbidden()},
			"terminal": true,
		},
		map[string]any{"handle": []any{map[string]any{"handler": "headers", "request": map[string]any{
			"delete": append([]string{"CF-Connecting-IP"}, cloudflareHeaders...),
		}}}},
	}
	var hosts []string
	loud := map[string]any{}
	verifies := false
	for _, r := range routes {
		if !r.Allow.HasTailnet() {
			continue
		}
		if !hostname.Valid(r.Domain) {
			return nil, fmt.Errorf("ingress: tailnet route to %s: %q is not a plain host name", r.Upstream, r.Domain)
		}
		if slices.Contains(hosts, r.Domain) {
			return nil, fmt.Errorf("ingress: domain %s is routed twice on the tailnet", r.Domain)
		}
		hosts = append(hosts, r.Domain)
		if r.Closed {
			caddyRoutes = append(caddyRoutes, closedRoute(r.Domain))
			continue
		}
		if !hostPort(r.Upstream) {
			return nil, fmt.Errorf("ingress: domain %s: upstream %q is not container:port", r.Domain, r.Upstream)
		}
		if r.Fallback != "" && !hostPort(r.Fallback) {
			return nil, fmt.Errorf("ingress: domain %s: fallback upstream %q is not container:port", r.Domain, r.Fallback)
		}
		if r.Allow.check(r.Domain) != nil || verifier == "" && r.Allow.NeedsVerifier() {
			caddyRoutes = append(caddyRoutes, closedRoute(r.Domain))
			continue
		}
		verifies = verifies || r.Allow.NeedsVerifier()
		if r.LogPaths {
			loud[r.Domain] = pathsLog
		}
		caddyRoutes = append(caddyRoutes, tailnetListRoutes(r, appProxy(r), verifier)...)
	}
	caddyRoutes = append(caddyRoutes, map[string]any{
		"handle": []any{map[string]any{"handler": "static_response", "status_code": 404}},
	})

	serverLogs := map[string]any{}
	quiet := map[string]any{"encoder": map[string]any{
		"format": "filter",
		"wrap":   map[string]any{"format": "json"},
		"fields": quietFields(),
	}}
	logs := map[string]any{"default": quiet}
	if len(loud) > 0 {
		serverLogs["logger_names"] = loud
		quiet["exclude"] = []string{"http.log.access." + pathsLog}
		logs[pathsLog] = map[string]any{
			"encoder": pathsEncoder(),
			"include": []string{"http.log.access." + pathsLog},
		}
	}
	srv := map[string]any{
		"listen": []string{netip.AddrPortFrom(tailnetListen, caddyTailnetPort).String()},
		"listener_wrappers": []any{
			map[string]any{
				"wrapper": "proxy_protocol", "timeout": tailnetProxyTimeout,
				"allow": []string{tailnetServeFrom}, "fallback_policy": "reject",
			},
			map[string]any{"wrapper": "tls"},
		},
		"protocols":           []string{"h1", "h2"},
		"automatic_https":     map[string]any{"disable_redirects": true},
		"read_header_timeout": "1m",
		"idle_timeout":        "5m",
		"logs":                serverLogs,
		"routes":              caddyRoutes,
	}
	if verifies {
		srv["errors"] = map[string]any{"routes": errorRoutes()}
	}
	httpApp := map[string]any{"http": map[string]any{"servers": map[string]any{tailnetServer: srv}}}
	if len(hosts) > 0 {
		srv["strict_sni_host"] = true
		srv["tls_connection_policies"] = []any{map[string]any{"match": map[string]any{"sni": hosts}}}
		var byDNS, internal []string
		for _, h := range hosts {
			if slices.Contains(dns01, h) {
				byDNS = append(byDNS, h)
			} else {
				internal = append(internal, h)
			}
		}
		var policies []any
		if len(byDNS) > 0 {
			policies = append(policies, map[string]any{
				"subjects": byDNS,
				"issuers": []any{map[string]any{"module": "acme", "challenges": map[string]any{"dns": map[string]any{
					"provider": map[string]any{"name": "cloudflare", "api_token": "{env." + CFTokenEnv + "}"},
				}}}},
			})
		}
		if len(internal) > 0 {
			policies = append(policies, map[string]any{"subjects": internal, "issuers": []any{map[string]any{"module": "internal"}}})
		}
		httpApp["tls"] = map[string]any{"automation": map[string]any{"policies": policies}}
		// The root is for the owner to give the tailnet's devices (it is
		// in the data volume); Caddy installs it nowhere.
		httpApp["pki"] = map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}}
	}
	cfg := map[string]any{
		"admin":   map[string]any{"disabled": true},
		"logging": map[string]any{"logs": logs},
		"apps":    httpApp,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("ingress: caddy tailnet config: %w", err)
	}
	return buf.Bytes(), nil
}

// tailnetListRoutes are the routes of r, whose list has a tailnet entry,
// on sg-caddytailnet: as listRoutes, with the peer for the client (every
// request here came through sg-tailnet, the entry) and the peer told to
// the verifier. The verifier is asked of a request without a token header
// too when an entry it decides needs none (a tailnet entry alone).
func tailnetListRoutes(r Route, proxy map[string]any, verifier string) []any {
	a := r.Allow
	var out []any
	for _, e := range a.Entries {
		if e.Slot >= 0 || e.Tailnet {
			continue
		}
		ranges := make([]string, len(e.Prefixes))
		for i, p := range e.Prefixes {
			ranges[i] = p.String()
		}
		out = append(out, map[string]any{
			"match":    []any{map[string]any{"host": []string{r.Domain}, "remote_ip": map[string]any{"ranges": ranges}}},
			"handle":   []any{proxy},
			"terminal": true,
		})
	}
	if a.NeedsVerifier() {
		sub := []any{map[string]any{"handle": []any{map[string]any{"handler": "vars", verifyVar: "1", viaVar: "entry", allowVar: a.decl()}}}}
		if !a.tokenFree() {
			sub = append(sub, noTokenRoute(a))
		}
		sub = append(sub, map[string]any{"handle": []any{verifierCheck(a, proxy, verifier, true)}})
		out = append(out, map[string]any{
			"match":    []any{map[string]any{"host": []string{r.Domain}}},
			"handle":   []any{map[string]any{"handler": "subroute", "routes": sub}},
			"terminal": true,
		})
	}
	return append(out, closedRoute(r.Domain))
}

// TailnetPlatform is the tailnet pair of org's deployment and its volumes:
//   - sg-tailnet: t.Image in userspace mode (TS_USERSPACE), joined once
//     with t.AuthKey (TS_AUTH_ONCE; the key in its env alone, a secret,
//     and only until the device joined: t.Joined),
//     its state in TailnetStateVolume (its control server's) and its LocalAPI socket in
//     TailnetRunVolume, its Serve config a Reload file (ServeConfig), no
//     log sent to Tailscale (TS_NO_LOGS_NO_SUPPORT), every listener of
//     containerboot's off (tailnetListenerEnv), and the control server
//     (TS_EXTRA_ARGS) only with t.ControlURL. It holds the pair's
//     network namespace: on sg-edge, which keeps the default route
//     (GatewayNetwork), and on appNets (the upstreams' networks, joined
//     live), with forwarding off (tailnetSysctls), and no address pinned;
//   - sg-caddytailnet: caddyImage serving routes (CaddyTailnetConfig, a
//     Reload file) in sg-tailnet's namespace (NetworkOf), on no network of
//     its own; its data in CaddyTailnetVolume, and with t.DNS01 the
//     Cloudflare token in its env alone, a secret;
//   - neither has a port, a capability, a device or the Docker socket, and
//     each drops every capability Docker gives by default (CapDropAll).
//
// A change of routes or app networks changes no container's hash: the
// configs are Reload files and networks are joined live.
func TailnetPlatform(org, deployment string, t TailnetEntry, routes []Route, appNets []string, caddyImage string) ([]model.Container, []model.VolumeSpec, error) {
	fail := func(format string, a ...any) ([]model.Container, []model.VolumeSpec, error) {
		return nil, nil, fmt.Errorf("ingress: "+format, a...)
	}
	// Errors never quote the key, the token or the control server.
	switch {
	case t.AuthKey == "" && !t.Joined:
		return fail("the tailnet needs its auth key (tailnet.auth_key)")
	case !tailnetLabelRe.MatchString(t.Hostname):
		return fail("the tailnet host name is not a DNS label")
	case t.Image == "" || caddyImage == "":
		return fail("the tailnet pair needs its images")
	case t.DNS01 && (t.CFToken == "" || t.DNS01Zone == ""):
		return fail("DNS-01 on the tailnet needs the Cloudflare API token and its zone")
	}
	if !t.Joined && !printableASCII(t.AuthKey) {
		return fail("the tailnet auth key is not printable ASCII")
	}
	if t.ControlURL != "" {
		// containerboot splits TS_EXTRA_ARGS on every Unicode space: a URL
		// with one would pass flags of its own.
		u, err := url.Parse(t.ControlURL)
		if err != nil || !printableASCII(t.ControlURL) || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fail("the tailnet control server is not an https URL in printable ASCII")
		}
	}
	var dns01 []string
	if t.DNS01 {
		zone := hostname.Canonical(t.DNS01Zone)
		for _, r := range routes {
			if r.Domain == zone || strings.HasSuffix(r.Domain, "."+zone) {
				dns01 = append(dns01, r.Domain)
			}
		}
	}
	conf, err := CaddyTailnetConfig(routes, t.Verifier, dns01)
	if err != nil {
		return nil, nil, err
	}
	labels := func(kindKey, kindVal string) map[string]string {
		return map[string]string{
			resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: PlatformApp,
			resolve.LabelDeployment: deployment, kindKey: kindVal,
		}
	}
	env := map[string]string{
		"TS_USERSPACE":          "true",
		"TS_AUTH_ONCE":          "true",
		"TS_NO_LOGS_NO_SUPPORT": "true",
		"TS_STATE_DIR":          tailnetStateDir,
		"TS_SOCKET":             tailnetRunDir + "/" + TailnetSocket,
		"TS_SERVE_CONFIG":       TailnetServePath,
		"TS_HOSTNAME":           t.Hostname,
	}
	var secrets []string
	if !t.Joined {
		env["TS_AUTHKEY"], secrets = t.AuthKey, []string{"TS_AUTHKEY"}
	}
	for k, v := range tailnetListenerEnv {
		env[k] = v
	}
	if t.ControlURL != "" {
		// containerboot has no setting of its own for the server: it goes
		// in TS_EXTRA_ARGS, as one word. The host name goes in
		// TS_HOSTNAME, which containerboot passes as one argument.
		env["TS_EXTRA_ARGS"] = "--login-server=" + t.ControlURL
	}
	// Again where the env is built: no value can be split into a flag.
	for k, v := range env {
		if !printableASCII(v) {
			return fail("sg-tailnet's %s is not printable ASCII", k)
		}
	}
	state := TailnetStateVolume(t.ControlURL)
	nets := slices.Clone(appNets)
	slices.Sort(nets)
	nets = slices.Compact(nets)
	nets = slices.DeleteFunc(nets, func(n string) bool { return n == EdgeNetwork })
	ts := model.Container{
		Name:  TailnetName,
		Image: t.Image,
		Env:   env,
		// sg-edge first: the network it is made on, never left.
		Networks:       append([]string{EdgeNetwork}, nets...),
		GatewayNetwork: EdgeNetwork,
		Sysctls:        maps.Clone(tailnetSysctls),
		CapDropAll:     true,
		Labels:         labels(resolve.LabelService, "tailnet"),
		Mounts: []model.Mount{
			{Volume: state, ContainerPath: tailnetStateDir},
			{Volume: TailnetRunVolume, ContainerPath: tailnetRunDir},
		},
		Files: []model.File{{Path: TailnetServePath, Content: ServeConfig(tailnetListen), Mode: 0o644, Reload: true}},
		// Sealed to a keyed node's key like any secret env. Only the name
		// is outside the hash: the value is in it, so a new key recreates
		// sg-tailnet, and so does the key's going once the device joined.
		SecretEnv: secrets,
	}
	caddyEnv := map[string]string{}
	if t.DNS01 {
		caddyEnv[CFTokenEnv] = t.CFToken
	}
	ct := model.Container{
		Name:  CaddyTailnetName,
		Image: caddyImage,
		Cmd:   []string{"caddy", "run", "--config", CaddyTailnetConfigPath, "--watch"},
		Env:   caddyEnv,
		// In sg-tailnet's namespace: made anew whenever it is.
		NetworkOf:  TailnetName,
		DependsOn:  []string{TailnetName},
		CapDropAll: true,
		Labels:     labels(resolve.LabelService, "caddytailnet"),
		Mounts:     []model.Mount{{Volume: CaddyTailnetVolume, ContainerPath: "/data"}},
		Files:      []model.File{{Path: CaddyTailnetConfigPath, Content: conf, Mode: 0o644, Reload: true}},
	}
	if t.DNS01 {
		ct.SecretEnv = []string{CFTokenEnv}
	}
	cs := []model.Container{ts, ct}
	for i := range cs {
		if err := resolve.SetConfigHash(&cs[i]); err != nil {
			return nil, nil, fmt.Errorf("ingress: %w", err)
		}
	}
	base := org + "/" + PlatformApp + "/"
	vols := []model.VolumeSpec{
		TailnetStateSpec(org, state),
		{Name: TailnetRunVolume, Path: base + "tailnetrun"},
		{Name: CaddyTailnetVolume, Path: base + "tailnetcerts"},
	}
	return cs, vols, nil
}
