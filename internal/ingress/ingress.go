// Package ingress is public ingress: SheerGlass's own Caddy (sg-caddy),
// which routes by domain to each app's exposed service, and cloudflared
// (sg-cloudflared), which carries the Cloudflare tunnel to it. Both run on
// the one node that holds public ingress, on the sg-edge network; Caddy
// also joins each routed app's network. Cloudflare's tunnel routes and DNS
// records are managed through its API (cloudflare.go), only on records
// SheerGlass tagged.
package ingress

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// Platform object names. PlatformApp is the app label (and vault app) of
// platform objects; the spec's name rules cannot produce it.
const (
	PlatformApp     = "_platform"
	CaddyName       = "sg-caddy"
	CloudflaredName = "sg-cloudflared"
	EdgeNetwork     = "sg-edge"
	// TunnelTokenSecret is the vault name (app PlatformApp) of the tunnel token.
	TunnelTokenSecret = "TUNNEL_TOKEN"
	// CaddyService is the tunnel's origin: Caddy on sg-edge.
	CaddyService = "http://" + CaddyName + ":80"
	// CaddyConfigPath is where Caddy reads its watched config.
	CaddyConfigPath = "/etc/sheerglass/caddy.json"
	// ConnectorMetricsPort is where a rolling node's cloudflared serves its
	// metrics and /ready, on sg-edge only (no host port is published).
	ConnectorMetricsPort = 20241
	// connectorStopGrace is a rolling cloudflared's stop grace: beyond its
	// own 30 s --grace-period, so in-flight requests finish before it is
	// killed.
	connectorStopGrace = 35 * time.Second
)

// Route sends a domain to an upstream ("container:port"). LogPaths lets
// the access log keep request paths and query strings for that domain.
type Route struct {
	Domain   string
	Upstream string
	LogPaths bool
	// HTTPSOnly answers a request cloudflared reports as plain http with a
	// 308 to https before the proxy (the public hostname's route).
	HTTPSOnly bool
	// Fallback is a second upstream ("container:port"), dialled when
	// Upstream fails: the name a container has until its live rename to
	// Upstream's is confirmed. "" for none.
	Fallback string
	// Allow is the route's list: who may reach it. nil: everybody.
	Allow *Allow
	// Closed answers every request with the fixed 403 (ForbiddenBody) and
	// dials nothing: the route's list could not be built, so its app is
	// held back closed, and no other route with it.
	Closed bool
}

// PublicEntry is the public entry as the ingress node's platform sees it in
// tunnel mode: the hostname the tunnel carries, and the address of the
// public listener (the edge network's gateway and port) that serves it.
// A nil *PublicEntry is the public entry off. Direct mode is its own
// container and does not use it.
type PublicEntry struct {
	Hostname string
	Listen   string
}

// PublicRoute is the route from the public hostname to the public
// listener: Caddy forwards the original Host and the client's address (the
// one X-Forwarded-For entry every route sets), and never logs paths. A
// request that reached Cloudflare over plain http is redirected to https.
func PublicRoute(hostname, publicListen string) Route {
	return Route{Domain: hostname, Upstream: publicListen, HTTPSOnly: true}
}

// Exposed is an app service, or a route to a port of the ingress host
// (spec.App.Routes), published on a domain.
type Exposed struct {
	Service string
	// HostRoute is the route's name under routes; "" for a service.
	HostRoute string
	Route     Route
}

// List is e's list as a, the app it was read from, has it: the service's
// expose.allow, or the route's allow. nil: everybody.
func (e Exposed) List(a *spec.App) []spec.AllowEntry {
	if e.HostRoute != "" {
		return a.Routes[e.HostRoute].Allow
	}
	if x := a.Services[e.Service].Expose; x != nil {
		return x.Allow
	}
	return nil
}

// DialableGateway reports whether a may be dialled as sg-edge's gateway: a
// valid address that is not loopback (Caddy's own namespace), unspecified,
// link-local or multicast.
func DialableGateway(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() &&
		!a.IsMulticast() && !a.IsLinkLocalMulticast() && !a.IsInterfaceLocalMulticast()
}

// HostRoutes lists a's routes to a port of the ingress host, sorted by
// domain, each to "<gateway>:<port>" (gateway being sg-edge's, as the
// ingress node reported it) with its list. Without a gateway (invalid, or
// one DialableGateway refuses), with a port outside 1 to 65535 or with a
// list Validate would refuse, a route is Closed: the fixed 403, dialling
// nothing, never open.
func HostRoutes(a *spec.App, gateway netip.Addr) []Exposed {
	var out []Exposed
	for _, e := range ExposedDomains(a) {
		if e.HostRoute == "" {
			continue
		}
		r := a.Routes[e.HostRoute]
		allow, err := NewAllow(e.Route.Domain, r.Allow)
		if err != nil || !DialableGateway(gateway) || r.Port < 1 || r.Port > 65535 {
			e.Route.Closed = true
		} else {
			e.Route.Allow = allow
			e.Route.Upstream = netip.AddrPortFrom(gateway.Unmap(), uint16(r.Port)).String()
		}
		out = append(out, e)
	}
	return out
}

// Exposures lists a's services that expose a domain, sorted by domain,
// each route with its list (Allow). container names a service's container
// (from the app's recorded names or its stored fragment): the route's
// upstream is that name and the service's port. A list Validate would
// refuse is an error: a's spec was validated, so it is never served
// without it.
func Exposures(a *spec.App, container func(service string) string) ([]Exposed, error) {
	out := slices.DeleteFunc(ExposedDomains(a), func(e Exposed) bool { return e.HostRoute != "" })
	for i := range out {
		e := a.Services[out[i].Service].Expose
		allow, err := NewAllow(out[i].Route.Domain, e.Allow)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", out[i].Service, err)
		}
		out[i].Route.Allow = allow
		if container != nil {
			out[i].Route.Upstream = container(out[i].Service) + ":" + strconv.Itoa(e.Port)
		}
	}
	return out, nil
}

// ExposedDomains lists a's services that expose a domain and its routes to
// the ingress host (HostRoute set), sorted by domain, for callers that want
// the domains alone: a route has no upstream and no list, so it routes
// nothing. A route's domain is an exposed domain for every check.
func ExposedDomains(a *spec.App) []Exposed {
	var out []Exposed
	for _, sn := range slices.Sorted(maps.Keys(a.Services)) {
		e := a.Services[sn].Expose
		if e == nil || e.Domain == "" {
			continue
		}
		// Every route carries its host in one form (hostname.Canonical):
		// the routes, Caddy's sites and the records compare equal.
		out = append(out, Exposed{Service: sn, Route: Route{Domain: hostname.Canonical(e.Domain), LogPaths: e.LogPaths}})
	}
	for _, rn := range slices.Sorted(maps.Keys(a.Routes)) {
		if d := a.Routes[rn].Domain; d != "" {
			out = append(out, Exposed{HostRoute: rn, Route: Route{Domain: hostname.Canonical(d)}})
		}
	}
	slices.SortFunc(out, func(x, y Exposed) int {
		switch {
		case x.Route.Domain < y.Route.Domain:
			return -1
		case x.Route.Domain > y.Route.Domain:
			return 1
		}
		return 0
	})
	return out
}

// EdgeAddresses splits the sg-edge subnet: cloudflared is pinned at its
// second host address (.2 in a /24; the gateway takes the first, or on an
// sg-edge made before 0.11.1 the first address of the upper half), and
// Docker allocates other containers' addresses only from the upper half,
// so nothing else can take cloudflared's address. The subnet must be IPv4
// and /29 or larger.
func EdgeAddresses(edgeSubnet string) (cloudflared netip.Addr, dynamic netip.Prefix, err error) {
	p, err := netip.ParsePrefix(edgeSubnet)
	if err != nil || !p.Addr().Is4() || p.Bits() > 29 {
		return netip.Addr{}, netip.Prefix{}, fmt.Errorf("ingress: edge subnet %q must be an IPv4 subnet of /29 or larger", edgeSubnet)
	}
	p = p.Masked()
	cloudflared = p.Addr().Next().Next()
	b := p.Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= 1 << (31 - p.Bits())
	half := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	return cloudflared, netip.PrefixFrom(half, p.Bits()+1), nil
}

// ConnectorAddresses are cloudflared's two pinned slots on the sg-edge
// subnet, between which it rolls start-first: a is its EdgeAddresses
// address and b the fifth host address, after the gateway, a and the two
// proxies (ProxyAddresses), in the lower half Docker never allocates from.
// two is false when b does not fit there (below a /28): cloudflared then
// keeps its one slot.
func ConnectorAddresses(edgeSubnet string) (a, b netip.Addr, two bool, err error) {
	a, dynamic, err := EdgeAddresses(edgeSubnet)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false, err
	}
	// EdgeAddresses allows a /29 or larger, so b always lies in the subnet.
	b = a.Next().Next().Next()
	if dynamic.Contains(b) {
		return a, netip.Addr{}, false, nil
	}
	return a, b, true, nil
}

// PlatformOptions are what sg-caddy's config needs of the ingress node
// besides its routes (Platform).
type PlatformOptions struct {
	// Verifier is the verifier's address, "" for none.
	Verifier string
	// Direct: sg-caddypublic runs (direct mode) and may hand app domains
	// to sg-caddy, which then trusts it. Trusted whether it hands any or
	// not, so that the names it serves change no trust.
	Direct bool
	// BoxRanges are the pinned ranges of the app networks on the node
	// (CaddyOptions.BoxRanges), used with Direct.
	BoxRanges []netip.Prefix
}

// TunnelName is the Cloudflare tunnel of the ingress node.
func TunnelName(node string) string { return "sheerglass-" + node }

// Platform returns the ingress node's platform containers and the sg-edge
// network: sg-caddy routing routes (joining sg-edge and appNets, the routed
// services' networks) and, when tunnelToken is set, sg-cloudflared at its
// pinned address (EdgeAddresses), the only peer Caddy trusts. The
// token reaches only cloudflared's env. Caddy's config is a Reload file, so
// a route change rewrites it without restarting Caddy. With public set
// (tunnel mode) Caddy also routes the public hostname to the public
// listener and is pinned at its ProxyAddresses address, the one that
// listener accepts; with nil nothing about the containers differs from
// before the public entry existed.
//
// With rolling (the node's agent can roll a container) and an edge of /28
// or larger, cloudflared has a second slot (ConnectorAddresses) to roll
// start-first into, its readiness (/ready on ConnectorMetricsPort, on
// sg-edge only) as its health check and a stop grace beyond its own. It is
// Unaddressed, so a roll keeps it on sg-edge throughout. Caddy trusts both
// slots. Without rolling the output is what it was before.
//
// o.Verifier is the verifier's address (CaddyOptions.Verifier), "" when
// the node has none: a list with a token is then the fixed 403. With
// o.Direct (direct mode: sg-caddypublic may hand app domains to sg-caddy)
// Caddy trusts sg-caddypublic's pinned address (CaddyOptions.DirectProxy)
// and marks a client on the box (o.BoxRanges). Both are in Caddy's Reload file alone, so
// they change no container.
func Platform(cfg config.IngressConf, org, deployment string, routes []Route, appNets []string, tunnelToken string, public *PublicEntry, rolling bool, o PlatformOptions) ([]model.Container, []model.NetworkSpec, error) {
	var caddyIP netip.Addr
	if public != nil {
		if public.Hostname == "" || public.Listen == "" {
			return nil, nil, fmt.Errorf("ingress: the public entry needs a hostname and a listen address")
		}
		var err error
		if caddyIP, _, err = ProxyAddresses(cfg.EdgeSubnet); err != nil {
			return nil, nil, err
		}
		// The public entry's route comes first: Caddy's first matching
		// route wins, so no app route can stand before the sign-in host.
		routes = append([]Route{PublicRoute(hostname.Canonical(public.Hostname), public.Listen)}, routes...)
	}
	var cfdAlt netip.Addr
	twoSlots := false
	if rolling {
		var err error
		if _, cfdAlt, twoSlots, err = ConnectorAddresses(cfg.EdgeSubnet); err != nil {
			return nil, nil, err
		}
	}
	co := CaddyOptions{EdgeSubnet: cfg.EdgeSubnet, TwoSlots: twoSlots, Verifier: o.Verifier}
	if o.Direct {
		var err error
		if _, co.DirectProxy, err = ProxyAddresses(cfg.EdgeSubnet); err != nil {
			return nil, nil, err
		}
		co.BoxRanges = o.BoxRanges
	}
	caddyJSON, err := CaddyConfig(routes, co)
	if err != nil {
		return nil, nil, err
	}
	cfdIP, dynamic, err := EdgeAddresses(cfg.EdgeSubnet)
	if err != nil {
		return nil, nil, err
	}
	labels := func(kindKey, kindVal string) map[string]string {
		return map[string]string{
			resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: PlatformApp,
			resolve.LabelDeployment: deployment, kindKey: kindVal,
		}
	}
	nets := slices.Clone(appNets)
	slices.Sort(nets)
	nets = slices.Compact(nets)
	caddy := model.Container{
		Name:     CaddyName,
		Image:    cfg.CaddyImage,
		Cmd:      []string{"caddy", "run", "--config", CaddyConfigPath, "--watch"},
		Env:      map[string]string{},
		Networks: append([]string{EdgeNetwork}, nets...),
		Labels:   labels(resolve.LabelService, "caddy"),
		Ports:    []model.PortBinding{{HostIP: "127.0.0.1", HostPort: cfg.LocalPort, ContainerPort: 80}},
		Files:    []model.File{{Path: CaddyConfigPath, Content: caddyJSON, Mode: 0o644, Reload: true}},
	}
	if public != nil {
		caddy.IPv4 = map[string]string{EdgeNetwork: caddyIP.String()}
	}
	cs := []model.Container{caddy}
	if tunnelToken != "" {
		cfd := model.Container{
			Name:      CloudflaredName,
			Image:     cfg.CloudflaredImage,
			Cmd:       []string{"tunnel", "--no-autoupdate", "run"},
			Env:       map[string]string{"TUNNEL_TOKEN": tunnelToken},
			SecretEnv: []string{"TUNNEL_TOKEN"},
			Networks:  []string{EdgeNetwork},
			IPv4:      map[string]string{EdgeNetwork: cfdIP.String()},
			Labels:    labels(resolve.LabelService, "cloudflared"),
			DependsOn: []string{CaddyName},
		}
		if twoSlots {
			cfd.Cmd = []string{"tunnel", "--no-autoupdate", "--metrics", "0.0.0.0:" + strconv.Itoa(ConnectorMetricsPort), "run"}
			cfd.Health = &model.Health{HTTPPath: "/ready", Port: ConnectorMetricsPort}
			cfd.IPv4Alt = map[string]string{EdgeNetwork: cfdAlt.String()}
			cfd.StopGrace = connectorStopGrace
			// Nothing calls the connector by name (it calls Caddy), so a roll
			// never takes its only network away to move aliases.
			cfd.Unaddressed = true
		}
		cs = append(cs, cfd)
	}
	for i := range cs {
		if err := resolve.SetConfigHash(&cs[i]); err != nil {
			return nil, nil, fmt.Errorf("ingress: %w", err)
		}
	}
	edge := model.NetworkSpec{Name: EdgeNetwork, IPv4Subnet: cfg.EdgeSubnet, IPv4Range: dynamic.String(),
		Labels: labels(resolve.LabelNetwork, "edge")}
	return cs, []model.NetworkSpec{edge}, nil
}

// ProxyAddresses are the pinned addresses of the two ingress proxies on the
// sg-edge subnet: sg-caddy at its third host address and sg-caddypublic at
// its fourth (after the gateway and cloudflared), both in the lower half
// Docker never allocates from. The public listener accepts only these
// peers. The subnet must be an IPv4 /28 or larger, so both fit in the lower
// half.
func ProxyAddresses(edgeSubnet string) (caddy, caddyPublic netip.Addr, err error) {
	cfd, dynamic, err := EdgeAddresses(edgeSubnet)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	caddy = cfd.Next()
	caddyPublic = caddy.Next()
	if dynamic.Contains(caddy) || dynamic.Contains(caddyPublic) {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("ingress: edge subnet %q is too small to pin the proxies; use a /28 or larger", edgeSubnet)
	}
	return caddy, caddyPublic, nil
}
