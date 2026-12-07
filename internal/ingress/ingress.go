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

	"github.com/TheSphynxoid/sheerglass/internal/config"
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
)

// Route sends a domain to an upstream ("container:port"). LogPaths lets
// the access log keep request paths and query strings for that domain.
type Route struct {
	Domain   string
	Upstream string
	LogPaths bool
}

// Exposed is an app service published on a domain.
type Exposed struct {
	Service string
	Route   Route
}

// ContainerName is the container of an app's service.
func ContainerName(app, service string) string { return "sg-" + app + "-" + service }

// Exposures lists a's services that expose a domain, sorted by domain.
func Exposures(a *spec.App) []Exposed {
	var out []Exposed
	for _, sn := range slices.Sorted(maps.Keys(a.Services)) {
		e := a.Services[sn].Expose
		if e == nil || e.Domain == "" {
			continue
		}
		out = append(out, Exposed{Service: sn, Route: Route{
			Domain:   e.Domain,
			Upstream: ContainerName(a.Name, sn) + ":" + strconv.Itoa(e.Port),
			LogPaths: e.LogPaths,
		}})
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
// second host address (.2 in a /24; Docker's gateway takes the first), and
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

// TunnelName is the Cloudflare tunnel of the ingress node.
func TunnelName(node string) string { return "sheerglass-" + node }

// Platform returns the ingress node's platform containers and the sg-edge
// network: sg-caddy routing routes (joining sg-edge and appNets, the routed
// services' networks) and, when tunnelToken is set, sg-cloudflared at its
// pinned address (EdgeAddresses), the only peer Caddy trusts. The
// token reaches only cloudflared's env. Caddy's config is a Reload file, so
// a route change rewrites it without restarting Caddy.
func Platform(cfg config.IngressConf, org, deployment string, routes []Route, appNets []string, tunnelToken string) ([]model.Container, []model.NetworkSpec, error) {
	caddyJSON, err := CaddyConfig(routes, cfg.EdgeSubnet)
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
	cs := []model.Container{caddy}
	if tunnelToken != "" {
		cs = append(cs, model.Container{
			Name:      CloudflaredName,
			Image:     cfg.CloudflaredImage,
			Cmd:       []string{"tunnel", "--no-autoupdate", "run"},
			Env:       map[string]string{"TUNNEL_TOKEN": tunnelToken},
			SecretEnv: []string{"TUNNEL_TOKEN"},
			Networks:  []string{EdgeNetwork},
			IPv4:      map[string]string{EdgeNetwork: cfdIP.String()},
			Labels:    labels(resolve.LabelService, "cloudflared"),
			DependsOn: []string{CaddyName},
		})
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
