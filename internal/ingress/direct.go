package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	hn "github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Direct mode: the box answers the public hostname itself, from a second
// Caddy (sg-caddypublic) on the box's ports 80 and 443 with its own
// ACME certificates. It is the one container SheerGlass publishes to the
// internet, so it is kept small: on sg-edge alone (no app network), at the
// pinned address the public listener accepts (ProxyAddresses), serving the
// public hostname, proxied to the public listener, and the app domains the
// tunnel does not carry, each proxied to sg-caddy on sg-edge, which routes
// it to its app and checks its list as it does for cloudflared.
const (
	// CaddyPublicName is direct mode's container. Platform names have a
	// single hyphen after "sg" ("sg-caddy", "sg-edge"), which no app's
	// container, volume or network can have: those are
	// "sg-<app>-<service>" with both parts non-empty, so two hyphens at
	// least. An app can never take this name, or mount the volume below.
	CaddyPublicName = "sg-caddypublic"
	// CaddyPublicConfigPath is where it reads its watched config.
	CaddyPublicConfigPath = "/etc/sheerglass/caddypublic.json"
	// CaddyPublicVolume holds its certificates and ACME account (/data).
	CaddyPublicVolume = "sg-acmedata"
	// CFTokenEnv is the container env variable the DNS-01 provider reads
	// the Cloudflare API token from; the config names it, never the value.
	CFTokenEnv = "CF_API_TOKEN"
	// caddyUpstream is where it sends an app domain: sg-caddy, by its name
	// on sg-edge (it is pinned in tunnel mode alone).
	caddyUpstream = CaddyName + ":80"

	publicHTTPServer  = "sheerglass-http"
	publicHTTPSServer = "sheerglass-https"
)

// DirectEntry is the public entry in direct mode: the hostname the box
// serves, the public listener's address (the edge gateway and port) it
// proxies to, and, for DNS-01, the Cloudflare API token (kept from the
// vault; it reaches only the container's env). Apps are the app domains
// it serves too, canonical and sorted, none the hostname: each goes to
// sg-caddy. They are in its Reload file alone, so they change no field of
// the container.
type DirectEntry struct {
	Hostname string
	Listen   string
	DNS01    bool
	CFToken  string
	Apps     []string
}

var hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// DirectPlatform is sg-caddypublic and its data volume for org's
// deployment: on sg-edge only, pinned at its ProxyAddresses address, host
// ports 80 and 443 on every address and nothing else, the config a Reload
// file, and with DNS-01 the Cloudflare token in the env alone. It uses
// cfg.CaddyImage; DNS-01 needs an image with the Cloudflare DNS module.
func DirectPlatform(cfg config.IngressConf, org, deployment string, d DirectEntry) (model.Container, model.VolumeSpec, error) {
	if d.DNS01 && d.CFToken == "" {
		return model.Container{}, model.VolumeSpec{}, fmt.Errorf("ingress: DNS-01 needs the Cloudflare API token")
	}
	conf, err := CaddyPublicConfig(d.Hostname, d.Listen, d.DNS01, d.Apps)
	if err != nil {
		return model.Container{}, model.VolumeSpec{}, err
	}
	_, ip, err := ProxyAddresses(cfg.EdgeSubnet)
	if err != nil {
		return model.Container{}, model.VolumeSpec{}, err
	}
	env := map[string]string{}
	if d.DNS01 {
		env[CFTokenEnv] = d.CFToken
	}
	c := model.Container{
		Name:     CaddyPublicName,
		Image:    cfg.CaddyImage,
		Cmd:      []string{"caddy", "run", "--config", CaddyPublicConfigPath, "--watch"},
		Env:      env,
		Networks: []string{EdgeNetwork},
		IPv4:     map[string]string{EdgeNetwork: ip.String()},
		Labels: map[string]string{
			resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: PlatformApp,
			resolve.LabelDeployment: deployment, resolve.LabelService: "caddypublic",
		},
		Ports: []model.PortBinding{
			{HostIP: "0.0.0.0", HostPort: 80, ContainerPort: 80},
			{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443},
		},
		Mounts: []model.Mount{{Volume: CaddyPublicVolume, ContainerPath: "/data"}},
		// The only container the internet reaches: capped so a flood
		// cannot take the box's memory.
		MemoryMB: 256,
		Files:    []model.File{{Path: CaddyPublicConfigPath, Content: conf, Mode: 0o644, Reload: true}},
	}
	if d.DNS01 {
		// Sealed to a keyed node's key like any secret env; outside the hash.
		c.SecretEnv = []string{CFTokenEnv}
	}
	if err := resolve.SetConfigHash(&c); err != nil {
		return model.Container{}, model.VolumeSpec{}, fmt.Errorf("ingress: %w", err)
	}
	return c, model.VolumeSpec{Name: CaddyPublicVolume, Path: org + "/" + PlatformApp + "/caddypublic"}, nil
}

// CaddyPublicConfig is sg-caddypublic's JSON config. It pins:
//   - two servers, :80 and :443, each serving exactly hostname and apps
//     (the app domains, in that order after it: Caddy's first matching
//     route wins, so the public hostname's comes first) and answering 404
//     to any other Host. :80 only redirects each to https (and answers
//     ACME HTTP-01 challenges, which Caddy handles before routes); :443
//     proxies the hostname to upstream ("<gateway>:<port>", the public
//     listener) and each app domain to sg-caddy (CaddyName on sg-edge).
//     Automatic HTTPS stays on: Caddy obtains and renews a certificate for
//     each of its hosts (HTTP-01, or for the hostname DNS-01 through
//     Cloudflare with dns01) and keeps no other. Its own redirect server is off, since :80 is
//     explicit. The TLS policy answers only its hosts' SNI, and
//     strict_sni_host refuses a Host that differs from the SNI. Only
//     HTTP/1.1 and HTTP/2 are spoken: HTTP/3 would need 443/udp, which is
//     not published;
//   - the client address: no proxy is trusted (trusted_proxies empty), so
//     the TCP peer is the client. To the public listener, X-Forwarded-For
//     and X-Real-IP are set to exactly that address (reverse_proxy replaces
//     what an untrusted peer sent); CF-Connecting-IP, the other
//     client-address headers, every header Cloudflare sets (Cf-*: no
//     Cloudflare stands in front here) and all of them written with _
//     (underscoreHeaders) are deleted. To sg-caddy, all of those are
//     deleted first (a headers handler: a proxy's delete would run after
//     its set), then CF-Connecting-IP, X-Forwarded-For and X-Real-IP are
//     set to that address and X-Forwarded-Proto to https: sg-caddy trusts
//     this container's pinned address (CaddyOptions.DirectProxy) and takes
//     the client address from CF-Connecting-IP, as from cloudflared.
//     Nothing a client sends can name its address;
//   - the same proxy behaviour as CaddyConfig: flush_interval -1, no
//     timeout that cuts a body, request URIs and headers out of the logs;
//   - the admin API on the container's loopback (it is the channel of the
//     watched config); no Docker network reaches it;
//   - with dns01, the ACME issuer solves the hostname's DNS challenge with
//     the cloudflare provider, whose token is the placeholder
//     {env.CF_API_TOKEN}: the value is only in the container's environment.
//     That token covers the hostname's zone alone (public.dns01_token), so
//     the app domains are no subjects of that policy: they take Caddy's
//     default issuer (HTTP-01 on :80, TLS-ALPN-01 on :443), as without
//     dns01;
//
// Without apps it is what it was before direct mode served apps, byte for
// byte. An app domain that is no plain host (hostname.Valid), the
// hostname, or one given twice is an error.
func CaddyPublicConfig(hostname, upstream string, dns01 bool, apps []string) ([]byte, error) {
	if !hostnameRe.MatchString(hostname) || len(hostname) > 253 {
		return nil, fmt.Errorf("ingress: the public hostname %q is not a host name", hostname)
	}
	host, port, err := net.SplitHostPort(upstream)
	if p, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("ingress: public upstream %q is not host:port", upstream)
	}
	for i, a := range apps {
		switch {
		case !hn.Valid(a):
			return nil, fmt.Errorf("ingress: app domain %q is not a plain host name", a)
		case a == hostname:
			return nil, fmt.Errorf("ingress: app domain %s is the public hostname", a)
		case slices.Contains(apps[:i], a):
			return nil, fmt.Errorf("ingress: app domain %s is given twice", a)
		}
	}
	notFound := map[string]any{"handle": []any{map[string]any{"handler": "static_response", "status_code": 404}}}
	redirect := func(h string) map[string]any {
		return map[string]any{
			"match": []any{map[string]any{"host": []string{h}}},
			"handle": []any{map[string]any{
				"handler": "static_response", "status_code": 308,
				"headers": map[string]any{"Location": []string{"https://" + h + "{http.request.uri}"}},
			}},
			"terminal": true,
		}
	}
	addressHeaders := slices.Concat([]string{"CF-Connecting-IP"}, untrustedClientIPHeaders, cloudflareHeaders, underscoreHeaders)
	proxy := map[string]any{
		"match": []any{map[string]any{"host": []string{hostname}}},
		"handle": []any{map[string]any{
			"handler":        "reverse_proxy",
			"upstreams":      []any{map[string]any{"dial": upstream}},
			"flush_interval": -1,
			"headers": map[string]any{"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-For": []string{"{http.vars.client_ip}"},
					"X-Real-IP":       []string{"{http.vars.client_ip}"},
				},
				"delete": addressHeaders,
			}},
		}},
		"terminal": true,
	}
	toCaddy := func(h string) map[string]any {
		return map[string]any{
			"match": []any{map[string]any{"host": []string{h}}},
			"handle": []any{
				map[string]any{"handler": "headers", "request": map[string]any{
					"delete": slices.Concat(addressHeaders, []string{"X-Forwarded-For", "X-Real-IP", "X-Forwarded-Proto", "X-Forwarded-Host"}),
				}},
				map[string]any{
					"handler":        "reverse_proxy",
					"upstreams":      []any{map[string]any{"dial": caddyUpstream}},
					"flush_interval": -1,
					"headers": map[string]any{"request": map[string]any{
						"set": map[string]any{
							"CF-Connecting-IP":  []string{"{http.vars.client_ip}"},
							"X-Forwarded-For":   []string{"{http.vars.client_ip}"},
							"X-Real-IP":         []string{"{http.vars.client_ip}"},
							"X-Forwarded-Proto": []string{"https"},
						},
					}},
				},
			},
			"terminal": true,
		}
	}
	httpRoutes := []any{redirect(hostname)}
	httpsRoutes := []any{proxy}
	for _, a := range apps {
		httpRoutes = append(httpRoutes, redirect(a))
		httpsRoutes = append(httpsRoutes, toCaddy(a))
	}
	hosts := append([]string{hostname}, apps...)
	common := func(listen string, routes []any) map[string]any {
		return map[string]any{
			"listen":              []string{listen},
			"read_header_timeout": "1m",
			"idle_timeout":        "5m",
			"logs":                map[string]any{},
			"routes":              routes,
		}
	}
	httpSrv := common(":80", append(httpRoutes, notFound))
	httpsSrv := common(":443", append(httpsRoutes, notFound))
	httpsSrv["automatic_https"] = map[string]any{"disable_redirects": true}
	httpsSrv["strict_sni_host"] = true
	httpsSrv["protocols"] = []string{"h1", "h2"}
	httpsSrv["tls_connection_policies"] = []any{map[string]any{"match": map[string]any{"sni": hosts}}}

	httpApp := map[string]any{"http": map[string]any{"servers": map[string]any{
		publicHTTPServer: httpSrv, publicHTTPSServer: httpsSrv,
	}}}
	if dns01 {
		httpApp["tls"] = map[string]any{"automation": map[string]any{"policies": []any{map[string]any{
			// The DNS challenge's token covers the hostname's zone alone:
			// the app domains take the default issuer's challenges.
			"subjects": []string{hostname},
			"issuers": []any{map[string]any{"module": "acme", "challenges": map[string]any{"dns": map[string]any{
				"provider": map[string]any{"name": "cloudflare", "api_token": "{env." + CFTokenEnv + "}"},
			}}}},
		}}}}
	}
	cfg := map[string]any{
		"admin": map[string]any{"listen": adminListen},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"encoder": map[string]any{
			"format": "filter",
			"wrap":   map[string]any{"format": "json"},
			"fields": quietFields(),
		}}}},
		"apps": httpApp,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("ingress: caddy public config: %w", err)
	}
	return buf.Bytes(), nil
}

// DirectServed is the app domains the stored sg-caddypublic c serves, in
// its config's order: its TLS policy's names after the public hostname.
// nil when c is no sg-caddypublic or its config can't be read, so that a
// caller keeps nothing it can't tell.
func DirectServed(c model.Container) []string {
	if c.Name != CaddyPublicName || len(c.Files) != 1 {
		return nil
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Policies []struct {
						Match struct {
							SNI []string `json:"sni"`
						} `json:"match"`
					} `json:"tls_connection_policies"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if json.Unmarshal(c.Files[0].Content, &cfg) != nil {
		return nil
	}
	srv, ok := cfg.Apps.HTTP.Servers[publicHTTPSServer]
	if !ok || len(srv.Policies) != 1 || len(srv.Policies[0].Match.SNI) == 0 {
		return nil
	}
	return append([]string{}, srv.Policies[0].Match.SNI[1:]...)
}
