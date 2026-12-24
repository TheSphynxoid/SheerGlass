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
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Direct mode: the box answers the public hostname itself, from a second
// Caddy (sg-caddypublic) on the box's ports 80 and 443 with its own
// ACME certificate. It is the one container SheerGlass publishes to the
// internet, so it is kept small: on sg-edge alone (no app network), at the
// pinned address the public listener accepts (ProxyAddresses), serving only
// the public hostname and proxying it to the public listener.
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

	publicHTTPServer  = "sheerglass-http"
	publicHTTPSServer = "sheerglass-https"
)

// DirectEntry is the public entry in direct mode: the hostname the box
// serves, the public listener's address (the edge gateway and port) it
// proxies to, and, for DNS-01, the Cloudflare API token (kept from the
// vault; it reaches only the container's env).
type DirectEntry struct {
	Hostname string
	Listen   string
	DNS01    bool
	CFToken  string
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
	conf, err := CaddyPublicConfig(d.Hostname, d.Listen, d.DNS01)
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
//   - two servers, :80 and :443, each serving exactly hostname and
//     answering 404 to any other Host. :80 only redirects the hostname to
//     https (and answers ACME HTTP-01 challenges, which Caddy handles
//     before routes); :443 proxies it to upstream ("<gateway>:<port>", the
//     public listener). Automatic HTTPS stays on: Caddy obtains and renews
//     the certificate for the hostname alone (HTTP-01, or DNS-01 through
//     Cloudflare with dns01) and keeps no other. Its own redirect server is
//     off, since :80 is explicit. The TLS policy answers only the
//     hostname's SNI, and strict_sni_host refuses a Host that differs from
//     the SNI. Only HTTP/1.1 and HTTP/2 are spoken: HTTP/3 would need
//     443/udp, which is not published;
//   - the client address: no proxy is trusted (trusted_proxies empty), so
//     the TCP peer is the client. X-Forwarded-For and X-Real-IP are set to
//     exactly that address (reverse_proxy replaces what an untrusted peer
//     sent); CF-Connecting-IP, the other client-address headers, every
//     header Cloudflare sets (Cf-*: no Cloudflare stands in front here)
//     and all of them written with _ (underscoreHeaders) are deleted.
//     Nothing a client sends can name its address;
//   - the same proxy behaviour as CaddyConfig: flush_interval -1, no
//     timeout that cuts a body, request URIs and headers out of the logs
//     (the User-Agent alone kept);
//   - the admin API on the container's loopback (it is the channel of the
//     watched config); no Docker network reaches it;
//   - with dns01, the ACME issuer solves DNS challenges with the cloudflare
//     provider, whose token is the placeholder {env.CF_API_TOKEN}: the
//     value is only in the container's environment.
func CaddyPublicConfig(hostname, upstream string, dns01 bool) ([]byte, error) {
	if !hostnameRe.MatchString(hostname) || len(hostname) > 253 {
		return nil, fmt.Errorf("ingress: the public hostname %q is not a host name", hostname)
	}
	host, port, err := net.SplitHostPort(upstream)
	if p, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("ingress: public upstream %q is not host:port", upstream)
	}
	notFound := map[string]any{"handle": []any{map[string]any{"handler": "static_response", "status_code": 404}}}
	match := []any{map[string]any{"host": []string{hostname}}}
	redirect := map[string]any{
		"match": match,
		"handle": []any{map[string]any{
			"handler": "static_response", "status_code": 308,
			"headers": map[string]any{"Location": []string{"https://" + hostname + "{http.request.uri}"}},
		}},
		"terminal": true,
	}
	proxy := map[string]any{
		"match": match,
		"handle": []any{map[string]any{
			"handler":        "reverse_proxy",
			"upstreams":      []any{map[string]any{"dial": upstream}},
			"flush_interval": -1,
			"headers": map[string]any{"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-For": []string{"{http.vars.client_ip}"},
					"X-Real-IP":       []string{"{http.vars.client_ip}"},
				},
				"delete": slices.Concat([]string{"CF-Connecting-IP"}, untrustedClientIPHeaders, cloudflareHeaders, underscoreHeaders),
			}},
		}},
		"terminal": true,
	}
	common := func(listen string, routes []any) map[string]any {
		return map[string]any{
			"listen":              []string{listen},
			"read_header_timeout": "1m",
			"idle_timeout":        "5m",
			"logs":                map[string]any{},
			"routes":              routes,
		}
	}
	httpSrv := common(":80", []any{logUserAgent(), redirect, notFound})
	httpsSrv := common(":443", []any{logUserAgent(), proxy, notFound})
	httpsSrv["automatic_https"] = map[string]any{"disable_redirects": true}
	httpsSrv["strict_sni_host"] = true
	httpsSrv["protocols"] = []string{"h1", "h2"}
	httpsSrv["tls_connection_policies"] = []any{map[string]any{"match": map[string]any{"sni": []string{hostname}}}}

	apps := map[string]any{"http": map[string]any{"servers": map[string]any{
		publicHTTPServer: httpSrv, publicHTTPSServer: httpsSrv,
	}}}
	if dns01 {
		apps["tls"] = map[string]any{"automation": map[string]any{"policies": []any{map[string]any{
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
		"apps": apps,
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
