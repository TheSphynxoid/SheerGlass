package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/TheSphynxoid/sheerglass/internal/hostname"
)

// Names inside the Caddy config.
const (
	serverName = "sheerglass"
	// pathsLog receives access logs of LogPaths routes, URIs kept; every
	// other log deletes request URIs (and so query strings).
	pathsLog = "paths"
	// adminListen keeps Caddy's admin API on the container's loopback:
	// no Docker network reaches it. Config arrives as a watched file.
	adminListen = "localhost:2019"
	// fallbackFailDuration is how long a route with a Fallback leaves an
	// upstream whose dial failed out of its choice: one request in that
	// time pays the failed dial, the others go straight to the other one.
	// It is well below the route's try_duration (5s), so at a rename, when
	// the name that answered stops answering while the other is still left
	// out, a request waits at most this long for the other, never fails.
	fallbackFailDuration = "1s"
)

// untrustedClientIPHeaders are client-address headers no peer may set:
// SheerGlass never sends them, so any value is forged. CF-Connecting-IP is
// handled apart (kept from cloudflared only); X-Forwarded-For and X-Real-IP
// are overwritten with the client IP.
var untrustedClientIPHeaders = []string{"True-Client-IP", "Forwarded", "X-Client-IP"}

// cloudflareHeaders are what Cloudflare tells an upstream of a request,
// every header whose name begins with Cf- (Caddy deletes by the pattern,
// without regard to case): the visitor's country, its scheme, its client
// certificate, Cloudflare Access's identity of the person (an app may sign
// a person in by them), and any Cloudflare adds later. Only cloudflared
// passes them on; from any other peer (another app's container through
// sg-caddy's address on its network, or the host) they are forged and
// deleted, as CF-Connecting-IP is.
var cloudflareHeaders = []string{"Cf-*"}

// underscoreHeaders are Cloudflare's headers and the client-address ones
// written with _ in place of -. Some app servers read such a name as the
// header with - (both become HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL), so
// that one could stand for the other. Neither Cloudflare nor SheerGlass
// writes them: they are deleted from every request, whatever the peer.
var underscoreHeaders = []string{"Cf_*", "X_forwarded_*", "X_real_ip", "True_client_ip", "X_client_ip"}

// CaddyOptions are what sg-caddy's config depends on besides its routes.
type CaddyOptions struct {
	EdgeSubnet string
	// TwoSlots: cloudflared rolls between two pinned slots
	// (ConnectorAddresses), and Caddy trusts both.
	TwoSlots bool
	// Verifier is the verifier's address, "<edge gateway>:<port>"; "" when
	// no route's list needs it (a list that does is then refused).
	Verifier string
	// DirectProxy is sg-caddypublic's pinned address on sg-edge (its
	// ProxyAddresses address) when it hands app domains to sg-caddy (direct
	// mode); the zero Addr otherwise. Caddy then trusts it as it trusts
	// cloudflared. Any other address is refused.
	DirectProxy netip.Addr
	// BoxRanges are, with DirectProxy, the pinned ranges of the app
	// networks on the node: with sg-edge and Docker's default address
	// pools (dockerPools) they are the client addresses on the box itself,
	// which pass no ips entry (insideVar). Ignored without DirectProxy.
	BoxRanges []netip.Prefix
}

// dockerPools are Docker's default address pools, where an app network
// that pins no range takes its subnet (and docker0 its own): a client
// address there is a container on the box.
var dockerPools = []string{"172.16.0.0/12", "192.168.0.0/16"}

// insideVar is "1" for a request whose client address is on the box itself
// (direct mode: CaddyConfig's mark route). No ips entry admits it, and the
// verifier is told it came from no entry (Sg-Via other): such a peer
// reaches sg-caddypublic through the box's published ports (sg-edge's
// gateway through Docker's proxy, a container of another network), so the
// address sg-caddypublic sets for it is the box's, not a visitor's.
const insideVar = "sg_inside"

// edgeTrust is what a route's list trusts: the entry proxies' ranges
// (trusted_proxies), and whether a client on the box is marked (insideVar).
type edgeTrust struct {
	proxies []string
	inside  bool
}

// CaddyConfig is sg-caddy's JSON config. It pins:
//   - one server listening on :80 (TLS ends at Cloudflare), with a host
//     matcher per route and a 404 for any other host;
//   - reverse_proxy with flush_interval -1 (never buffer) and no timeouts on
//     the proxy or its transport. The server sets only read_header_timeout
//     1m (time to receive a request's headers) and idle_timeout 5m (an idle
//     keep-alive connection between requests), Caddy's own defaults made
//     explicit. No read, write or response-header timeout exists, so
//     nothing cuts a request or response body in flight;
//   - the client address: only cloudflared, at its pinned address on sg-edge
//     (EdgeAddresses), and with TwoSlots at its second slot too
//     (ConnectorAddresses), is a trusted proxy, and in direct mode
//     sg-caddypublic at its pinned address (DirectProxy), which sets
//     CF-Connecting-IP from its TCP peer; not the rest of sg-edge, whose
//     gateway carries traffic from the host. These are the entry proxies.
//     From one, the client IP
//     is CF-Connecting-IP, which passes to the upstream unchanged. From any
//     other peer CF-Connecting-IP and the other headers Cloudflare sets
//     (cloudflareHeaders, Access's identity among them) are deleted and the
//     client IP is the peer address. X-Forwarded-For and X-Real-IP are set to exactly that client
//     IP: one entry, never cloudflared's address, a duplicate or a forged
//     value. The other client-address headers upstreams might trust
//     (untrustedClientIPHeaders), and every header of either kind written
//     with _ for - (underscoreHeaders), are deleted from every request,
//     whatever the peer;
//   - logs: request URIs (paths and query strings) are deleted from every
//     log, except access logs of LogPaths routes; request headers from
//     every log;
//   - a route with a Fallback (a container being renamed live) proxies to
//     Upstream, else Fallback: the first that answers, a failed dial
//     leaving that upstream out for fallbackFailDuration. A route without
//     one is exactly as before;
//   - a route with a list (Route.Allow) admits a request only when an entry
//     does (listRoutes): an entry of addresses alone in Caddy, for a
//     request that came through an entry proxy only; an entry with a token
//     through the verifier at o.Verifier. Anything else is the fixed 403
//     (ForbiddenBody), the verifier's absence or slowness too (errorRoutes).
//     A list that can't be written (no verifier for its token, a malformed
//     one) and a Closed route are the fixed 403 alone for their host: one
//     app's list never fails the config of the others. A route without a
//     list, and a config without one, are exactly as before;
//   - a route's redirect to https (HTTPSOnly) believes cloudflared's report
//     of plain http alone, DirectProxy or not.
func CaddyConfig(routes []Route, o CaddyOptions) ([]byte, error) {
	cfdIP, alt, two, err := ConnectorAddresses(o.EdgeSubnet)
	if err != nil {
		return nil, err
	}
	trusted := []string{netip.PrefixFrom(cfdIP, 32).String()}
	if o.TwoSlots {
		if !two {
			return nil, fmt.Errorf("ingress: edge subnet %q is too small for a second connector slot; use a /28 or larger", o.EdgeSubnet)
		}
		trusted = append(trusted, netip.PrefixFrom(alt, 32).String())
	}
	tunnel := slices.Clone(trusted)
	if o.DirectProxy.IsValid() {
		_, pub, err := ProxyAddresses(o.EdgeSubnet)
		if err != nil {
			return nil, err
		}
		if o.DirectProxy != pub {
			return nil, fmt.Errorf("ingress: the direct proxy %s is not sg-caddypublic's address %s", o.DirectProxy, pub)
		}
		trusted = append(trusted, netip.PrefixFrom(pub, 32).String())
	}
	trust := edgeTrust{proxies: trusted, inside: o.DirectProxy.IsValid()}
	if o.Verifier != "" && !hostPort(o.Verifier) {
		return nil, fmt.Errorf("ingress: the verifier %q is not address:port", o.Verifier)
	}
	seen := map[string]bool{}
	loud := map[string]any{}
	verifies := false
	caddyRoutes := []any{map[string]any{
		"match": []any{map[string]any{"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": trusted}}}}},
		"handle": []any{map[string]any{"handler": "headers", "request": map[string]any{
			"delete": append([]string{"CF-Connecting-IP"}, cloudflareHeaders...),
		}}},
	}}
	if trust.inside {
		inside, err := boxRanges(o.EdgeSubnet, o.BoxRanges)
		if err != nil {
			return nil, err
		}
		caddyRoutes = append(caddyRoutes, map[string]any{
			"match":  []any{map[string]any{"client_ip": map[string]any{"ranges": inside}}},
			"handle": []any{map[string]any{"handler": "vars", insideVar: "1"}},
		})
	}
	for _, r := range routes {
		if r.Domain == "" {
			return nil, fmt.Errorf("ingress: route to %s has no domain", r.Upstream)
		}
		// Caddy routes are terminal and the first match wins, so a route
		// whose host matches more than its own name (a wildcard, a
		// placeholder) could take another route's traffic.
		if !hostname.Valid(r.Domain) {
			return nil, fmt.Errorf("ingress: route to %s: %q is not a plain host name", r.Upstream, r.Domain)
		}
		if seen[r.Domain] {
			return nil, fmt.Errorf("ingress: domain %s is routed twice", r.Domain)
		}
		seen[r.Domain] = true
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
		if r.Allow != nil {
			// A list that can't be written closes its own route, never the
			// config: one app's list stops no other app's route.
			if r.Allow.buildable(r.Domain, o.Verifier) != nil {
				caddyRoutes = append(caddyRoutes, closedRoute(r.Domain))
				continue
			}
			verifies = verifies || r.Allow.NeedsVerifier()
		}
		if r.LogPaths {
			loud[r.Domain] = pathsLog
		}
		if r.HTTPSOnly {
			// Only cloudflared reports a visitor's plain http.
			caddyRoutes = append(caddyRoutes, httpsRedirect(r.Domain, tunnel))
			r.HTTPSOnly = false
		}
		caddyRoutes = append(caddyRoutes, routeGroup(r, trust, o.Verifier)...)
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

	cfg := map[string]any{
		"admin":   map[string]any{"listen": adminListen},
		"logging": map[string]any{"logs": logs},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{serverName: map[string]any{
			"listen":              []string{":80"},
			"automatic_https":     map[string]any{"disable": true},
			"trusted_proxies":     map[string]any{"source": "static", "ranges": trusted},
			"read_header_timeout": "1m",
			"idle_timeout":        "5m",
			"client_ip_headers":   []string{"CF-Connecting-IP"},
			"logs":                serverLogs,
			"routes":              caddyRoutes,
		}}}},
	}
	if verifies {
		srv := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
		srv["errors"] = map[string]any{"routes": errorRoutes()}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "request>uri" readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("ingress: caddy config: %w", err)
	}
	return buf.Bytes(), nil
}

// routeGroup is the routes of r, in order: its redirect to https
// (HTTPSOnly), then its proxy, or with a list the list's routes
// (listRoutes). A Closed route is the fixed 403 alone, whatever else it
// holds. trust is what its list trusts (edgeTrust), verifier the
// verifier's address.
func routeGroup(r Route, trust edgeTrust, verifier string) []any {
	if r.Closed {
		return []any{closedRoute(r.Domain)}
	}
	var out []any
	if r.HTTPSOnly {
		out = append(out, httpsRedirect(r.Domain, trust.proxies))
	}
	proxy := appProxy(r)
	if r.Allow != nil {
		return append(out, listRoutes(r, proxy, trust, verifier)...)
	}
	return append(out, map[string]any{
		"match":    []any{map[string]any{"host": []string{r.Domain}}},
		"handle":   []any{proxy},
		"terminal": true,
	})
}

// httpsRedirect is domain's 308 to https for a request the peer, one of
// from, reports as plain http. Behind the tunnel the visitor may have used
// http (Cloudflare terminates TLS, and "Always Use HTTPS" may be off).
func httpsRedirect(domain string, from []string) map[string]any {
	ranges := map[string]any{"ranges": from}
	return map[string]any{
		"match": []any{
			map[string]any{"host": []string{domain}, "remote_ip": ranges,
				"header": map[string][]string{"X-Forwarded-Proto": {"http"}}},
			map[string]any{"host": []string{domain}, "remote_ip": ranges,
				"header_regexp": map[string]any{"CF-Visitor": map[string]any{"pattern": `"scheme":\s*"http"`}}},
		},
		"handle": []any{map[string]any{
			"handler": "static_response", "status_code": 308,
			"headers": map[string]any{"Location": []string{"https://" + domain + "{http.request.uri}"}},
		}},
		"terminal": true,
	}
}

// appProxy is r's reverse_proxy to its app.
func appProxy(r Route) map[string]any {
	proxy := map[string]any{
		"handler":        "reverse_proxy",
		"upstreams":      []any{map[string]any{"dial": r.Upstream}},
		"flush_interval": -1,
		"headers": map[string]any{"request": map[string]any{
			"set": map[string]any{
				"X-Forwarded-For": []string{"{http.vars.client_ip}"},
				"X-Real-IP":       []string{"{http.vars.client_ip}"},
			},
			"delete": append(append(slices.Clone(untrustedClientIPHeaders), underscoreHeaders...), tokenHeaderDeletes(r.Allow)...),
		}},
	}
	if r.Fallback != "" {
		// Across a live rename: the first upstream that answers. A dial
		// failure (the name nothing runs under yet, or no longer) counts
		// as a failure of that upstream for a moment (passive health
		// checks), so the retry within try_duration dials the other one;
		// without it the first policy would pick the failed one again.
		proxy["upstreams"] = []any{map[string]any{"dial": r.Upstream}, map[string]any{"dial": r.Fallback}}
		proxy["load_balancing"] = map[string]any{
			"selection_policy": map[string]any{"policy": "first"},
			"try_duration":     "5s",
		}
		proxy["health_checks"] = map[string]any{"passive": map[string]any{
			"fail_duration": fallbackFailDuration,
			"max_fails":     1,
		}}
	}
	return proxy
}

// boxRanges are the client ranges on the box itself in direct mode: the
// sg-edge subnet edge, Docker's default pools and pinned, the app
// networks' pinned ranges, each once.
func boxRanges(edge string, pinned []netip.Prefix) ([]string, error) {
	e, err := netip.ParsePrefix(edge)
	if err != nil {
		return nil, fmt.Errorf("ingress: edge subnet %q: %w", edge, err)
	}
	out := append([]string{e.Masked().String()}, dockerPools...)
	for _, p := range pinned {
		if !p.IsValid() || p.Bits() == 0 {
			return nil, fmt.Errorf("ingress: %s is not an app network's range", p)
		}
		if s := p.Masked().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// hostPort reports whether s is container:port, the port 1 to 65535.
func hostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	p, perr := strconv.Atoi(port)
	return err == nil && host != "" && perr == nil && p >= 1 && p <= 65535
}

// quietFields are what an access log that keeps no paths deletes: the
// request's URI (its path and query), every request header (headersField),
// and the answer's Location, which carries a redirect's query (an OAuth
// code, or the URI the http-to-https redirect puts back).
func quietFields() map[string]any {
	return map[string]any{
		"request>uri":           map[string]any{"filter": "delete"},
		headersField:            map[string]any{"filter": "delete"},
		"resp_headers>Location": map[string]any{"filter": "delete"},
	}
}

// headersField is a request's headers in an access log entry. No log
// keeps them: Authorization, Cookie, Cf-Access-Jwt-Assertion and an app's
// own key headers carry credentials, Referer a page's address. What a log
// keeps of a request is its own fields: the host, the method, the client's
// address as SheerGlass took it (remote_ip and client_ip). A filter that
// deletes a field works on every Caddy 2 an operator may name.
const headersField = "request>headers"

// pathsEncoder is the paths log's encoder: request URIs kept, request
// headers not.
func pathsEncoder() map[string]any {
	return map[string]any{
		"format": "filter",
		"wrap":   map[string]any{"format": "json"},
		"fields": map[string]any{headersField: map[string]any{"filter": "delete"}},
	}
}
