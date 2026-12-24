package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A pinned subnet becomes a bridge on the node, and the node routes the
// whole range into it: an address, a link or a route of the node's in that
// range would go to the app's containers instead. So, before it makes a
// network with a pinned subnet, the driver reads what the node uses, live,
// and refuses a pin that overlaps any of it: an address of the node or the
// range of its link, a route other than the default one (of every routing
// table: a VPN's routes may stand in a table of their own), the gateway of
// any route (the default one's too), another Docker network of the node,
// SheerGlass's or not, the control plane's address, and what the node
// reaches through a gateway (reached.go): its DNS resolvers, its backup
// targets' hosts and its registries'.
//
// Every network the driver makes carries labelPinned, the subnets it pins
// (none, for most). A network whose pin is taken away from it is made again
// (pinsDropped), so that Docker gives it a range of its own choosing, and
// the node gets its route back. A network made before the label, which
// never says whether it was pinned, is never made again by itself: that
// would stop its containers with no deploy that said so. Once its range
// overlaps an address of the node's own links, the control plane's address
// or what the node reaches (takesNodeLink), it is a conflict, reported, and
// the send guard keeps every secret out of its range; a deploy that pins
// the app's network (a range that is free) makes it again, labelled.

// labelPinned is the label a network made with a pinned subnet carries: its
// pinned subnets, IPv4 then IPv6, "," between them, each "" when not pinned.
const labelPinned = "sheerglass.pinned-subnets"

// HostNet is a range the node uses: one of its addresses (the range of its
// link and the address alone), a route's destination or a route's gateway
// (the address alone), and the interface it is on ("" when not known). Addr
// says it is an address's, Gateway a gateway's.
type HostNet struct {
	Prefix  netip.Prefix
	Iface   string
	Addr    bool
	Gateway bool
}

// pinnedLabel is the labelPinned value of spec.
func pinnedLabel(spec model.NetworkSpec) string {
	norm := func(s string) string {
		if s == "" {
			return ""
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return s
		}
		return p.Masked().String()
	}
	return norm(spec.IPv4Subnet) + "," + norm(spec.IPv6Subnet)
}

// pinsDropped reports whether n was made with a pin that spec no longer
// asks for: its labelPinned names a subnet of a family spec pins none of.
// A network without the label (made before it) says nothing: takesNodeLink.
func pinsDropped(spec model.NetworkSpec, n network.Network) bool {
	v4, v6, ok := strings.Cut(n.Labels[labelPinned], ",")
	if !ok {
		return false
	}
	return (v4 != "" && spec.IPv4Subnet == "") || (v6 != "" && spec.IPv6Subnet == "")
}

// subnets are the subnets of n's IPAM config.
func subnets(n network.Network) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range n.IPAM.Config {
		if c.Subnet.IsValid() {
			out = append(out, c.Subnet.Masked())
		}
	}
	return out
}

// dockerBridges are the host interfaces of nets' bridges: what the node
// holds of them (their gateways and routes) is checked as the network itself.
func dockerBridges(nets []network.Summary) map[string]bool {
	out := map[string]bool{}
	for _, n := range nets {
		if name := n.Options["com.docker.network.bridge.name"]; name != "" {
			out[name] = true
		} else if n.Driver == "bridge" && len(n.ID) >= 12 {
			out["br-"+n.ID[:12]] = true
		}
	}
	return out
}

// nodeUses is what the node uses that a pin may not overlap: its own
// ranges (bridges of Docker left out: their networks are listed), the
// control plane's addresses, and what it reaches (reached.go).
type nodeUses struct {
	host    []HostNet
	plane   []netip.Addr
	reached []reachedAddr
	// unknown is, by organisation, why what it reaches can't be told: the
	// pins of that organisation's networks are not known clear.
	unknown map[string]error
}

// unknownFor is why what the node reaches can't be told for spec's pins, nil
// when it can: its organisation's unknowns, or, for a network that names
// none, any.
func (u *nodeUses) unknownFor(spec model.NetworkSpec) error {
	org, ok := spec.Labels[resolve.LabelOrg]
	if ok {
		return u.unknown[org]
	}
	for _, o := range slices.Sorted(maps.Keys(u.unknown)) {
		return u.unknown[o]
	}
	return nil
}

// readNodeUses reads what the node uses, live, for a, the assignment being
// applied (nil: what it reaches for the assignment is not read). A part that
// can't be read is an error: a pin is never made on what is not known.
func (d *Driver) readNodeUses(ctx context.Context, nets []network.Summary, a *model.Assignment) (*nodeUses, error) {
	u := &nodeUses{}
	if d.HostNets != nil {
		host, err := d.HostNets(ctx)
		if err != nil {
			return nil, fmt.Errorf("the node's addresses and routes can't be read: %w", err)
		}
		bridges := dockerBridges(nets)
		for _, h := range host {
			if h.Prefix.IsValid() && !bridges[h.Iface] {
				u.host = append(u.host, HostNet{Prefix: h.Prefix.Masked(), Iface: h.Iface, Addr: h.Addr, Gateway: h.Gateway})
			}
		}
	}
	if d.ControlPlane != nil {
		plane, err := d.ControlPlane(ctx)
		if err != nil {
			return nil, fmt.Errorf("the control plane's address can't be found: %w", err)
		}
		u.plane = plane
	}
	reached, unknown, err := d.readReached(ctx, a)
	if err != nil {
		return nil, err
	}
	u.reached, u.unknown = reached, unknown
	return u, nil
}

// checkPin returns why spec's pinned subnets may not be made on the node,
// nil when they may: a pin that overlaps what the node uses, or another of
// its Docker networks (other than spec's own, which is made again).
func checkPin(spec model.NetworkSpec, nets []network.Summary, u *nodeUses) error {
	_, err := pinOverlap(spec, nets, u)
	return err
}

// pinOverlap is checkPin, and the pinned range that overlaps (invalid when
// none does, or a subnet doesn't parse).
func pinOverlap(spec model.NetworkSpec, nets []network.Summary, u *nodeUses) (netip.Prefix, error) {
	for _, s := range []string{spec.IPv4Subnet, spec.IPv6Subnet} {
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("network %s: subnet %q: %w", spec.Name, s, err)
		}
		p = p.Masked()
		for _, a := range u.plane {
			if p.Contains(a.Unmap()) {
				return p, fmt.Errorf("network %s: pinned range %s overlaps what the node uses: the control plane's address %s", spec.Name, p, a.Unmap())
			}
		}
		for _, h := range u.host {
			if h.Gateway && p.Overlaps(h.Prefix) {
				return p, fmt.Errorf("network %s: pinned range %s overlaps what the node uses: the gateway %s on %s", spec.Name, p, h.Prefix.Addr(), ifaceName(h.Iface))
			}
			if p.Overlaps(h.Prefix) {
				return p, fmt.Errorf("network %s: pinned range %s overlaps what the node uses: %s on %s", spec.Name, p, h.Prefix, ifaceName(h.Iface))
			}
		}
		for _, r := range u.reached {
			if p.Contains(r.addr) {
				return p, fmt.Errorf("network %s: pinned range %s overlaps what the node uses: %s, %s", spec.Name, p, r.what, r.addr)
			}
		}
		for _, n := range nets {
			if n.Name == spec.Name {
				continue
			}
			for _, sub := range subnets(n.Network) {
				if p.Overlaps(sub) {
					return p, fmt.Errorf("network %s: pinned range %s overlaps what the node uses: another network's range %s", spec.Name, p, sub)
				}
			}
		}
	}
	return netip.Prefix{}, nil
}

func ifaceName(s string) string {
	if s == "" {
		return "the node"
	}
	return s
}

// takesNodeLink is the range of n, a network made before labelPinned,
// over an address of the node's own links, the control plane's, or one the
// node reaches (reached.go), invalid when none is. Only a pin can take the
// first two (Docker never chooses a range a link of the node holds); a
// range Docker chose may hold a host the node reaches (a store on its
// gateway). A route alone does not count: one added after Docker chose the
// range (a VPN's) would report a network nobody pinned.
func takesNodeLink(n network.Network, u *nodeUses) netip.Prefix {
	for _, sub := range subnets(n) {
		for _, a := range u.plane {
			if sub.Contains(a.Unmap()) {
				return sub
			}
		}
		for _, h := range u.host {
			if h.Addr && h.Prefix.Overlaps(sub) {
				return sub
			}
		}
		for _, r := range u.reached {
			if sub.Contains(r.addr) {
				return sub
			}
		}
	}
	return netip.Prefix{}
}

// ReadHostNets reads what the node uses: each interface's addresses (the
// range of its link and the address alone) and every route of every table
// but the default ones, IPv4 and IPv6. Off Linux there are no routes to read.
func ReadHostNets(ctx context.Context) ([]HostNet, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var out []HostNet
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", i.Name, err)
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ones, _ := ipn.Mask.Size()
			out = append(out, HostNet{Prefix: netip.PrefixFrom(ip, ones).Masked(), Iface: i.Name, Addr: true},
				HostNet{Prefix: netip.PrefixFrom(ip, ip.BitLen()), Iface: i.Name, Addr: true})
		}
	}
	if goruntime.GOOS != "linux" {
		return out, nil
	}
	routes, err := ipRoutes(ctx)
	if err != nil {
		routes, err = procRoutes()
	}
	if err != nil {
		return nil, err
	}
	return append(out, routes...), nil
}

// ipRoute is one route of `ip -json route show table all`: its gateway is
// "gateway", or each of its next hops' (a multipath route).
type ipRoute struct {
	Dst      string `json:"dst"`
	Dev      string `json:"dev"`
	Gateway  string `json:"gateway"`
	Nexthops []struct {
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
	} `json:"nexthops"`
}

// ipRoutes reads every table's routes with iproute2, both families.
func ipRoutes(ctx context.Context) ([]HostNet, error) {
	var out []HostNet
	for _, fam := range []string{"-4", "-6"} {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		b, err := exec.CommandContext(ctx, "ip", "-json", fam, "route", "show", "table", "all").Output()
		cancel()
		if err != nil {
			return nil, fmt.Errorf("ip %s route: %w", fam, err)
		}
		rs, err := parseIPRoutes(b)
		if err != nil {
			return nil, fmt.Errorf("ip %s route: %w", fam, err)
		}
		out = append(out, rs...)
	}
	return out, nil
}

// parseIPRoutes reads `ip -json route` output. A default route's
// destination is left out, its gateway not; a destination without a length
// is one address.
func parseIPRoutes(b []byte) ([]HostNet, error) {
	var rs []ipRoute
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, err
	}
	var out []HostNet
	gateway := func(g, dev string) error {
		if g == "" {
			return nil
		}
		a, err := netip.ParseAddr(g)
		if err != nil {
			return fmt.Errorf("route gateway %q: %w", g, err)
		}
		a = a.Unmap()
		out = append(out, HostNet{Prefix: netip.PrefixFrom(a, a.BitLen()), Iface: dev, Gateway: true})
		return nil
	}
	for _, r := range rs {
		if err := gateway(r.Gateway, r.Dev); err != nil {
			return nil, err
		}
		for _, h := range r.Nexthops {
			if err := gateway(h.Gateway, cmpOr(h.Dev, r.Dev)); err != nil {
				return nil, err
			}
		}
		if r.Dst == "" || r.Dst == "default" {
			continue
		}
		p, err := netip.ParsePrefix(r.Dst)
		if err != nil {
			a, aerr := netip.ParseAddr(r.Dst)
			if aerr != nil {
				return nil, fmt.Errorf("route destination %q: %w", r.Dst, err)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p.Bits() == 0 {
			continue
		}
		out = append(out, HostNet{Prefix: p.Masked(), Iface: r.Dev})
	}
	return out, nil
}

// procRoutes reads the main table's routes from /proc, both families: what
// is left when iproute2 is not there.
func procRoutes() ([]HostNet, error) {
	v4, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("read routes: %w", err)
	}
	out, err := parseProcRoute(v4)
	if err != nil {
		return nil, err
	}
	v6, err := os.ReadFile("/proc/net/ipv6_route")
	if errors.Is(err, fs.ErrNotExist) { // IPv6 off
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read IPv6 routes: %w", err)
	}
	more, err := parseProcIPv6Route(v6)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

// cmpOr is the first of a and b that is not "".
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// parseProcRoute reads /proc/net/route: destination, gateway and mask in
// hex, in the host's byte order (little-endian on every platform SheerGlass
// runs on). A gateway is kept, the default route's too.
func parseProcRoute(b []byte) ([]HostNet, error) {
	var out []HostNet
	sc := bufio.NewScanner(bytes.NewReader(b))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		mask, err2 := strconv.ParseUint(f[7], 16, 32)
		gw, err3 := strconv.ParseUint(f[2], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, fmt.Errorf("route line %q", sc.Text())
		}
		v4 := func(d uint32) netip.Addr {
			return netip.AddrFrom4([4]byte{byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)})
		}
		if gw != 0 {
			out = append(out, HostNet{Prefix: netip.PrefixFrom(v4(uint32(gw)), 32), Iface: f[0], Gateway: true})
		}
		ones := bits.OnesCount32(uint32(mask))
		if ones == 0 {
			continue
		}
		out = append(out, HostNet{Prefix: netip.PrefixFrom(v4(uint32(dst)), ones).Masked(), Iface: f[0]})
	}
	return out, sc.Err()
}

// parseProcIPv6Route reads /proc/net/ipv6_route: destination (32 hex
// digits), its length (hex), source and its length, next hop (32 hex
// digits, kept when it is not ::), ..., the interface last.
func parseProcIPv6Route(b []byte) ([]HostNet, error) {
	var out []HostNet
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		ones, err2 := strconv.ParseUint(f[1], 16, 8)
		if err != nil || err2 != nil || len(raw) != 16 || ones > 128 {
			return nil, fmt.Errorf("IPv6 route line %q", sc.Text())
		}
		hop, err := hex.DecodeString(f[4])
		if err != nil || len(hop) != 16 {
			return nil, fmt.Errorf("IPv6 route line %q", sc.Text())
		}
		if h := netip.AddrFrom16([16]byte(hop)); !h.IsUnspecified() {
			out = append(out, HostNet{Prefix: netip.PrefixFrom(h, 128), Iface: f[len(f)-1], Gateway: true})
		}
		if ones == 0 {
			continue
		}
		a := netip.AddrFrom16([16]byte(raw))
		out = append(out, HostNet{Prefix: netip.PrefixFrom(a, int(ones)).Masked(), Iface: f[len(f)-1]})
	}
	return out, sc.Err()
}

// LookupControlPlane returns a ControlPlane for the control plane at
// serverURL: its host's addresses, resolved at each call.
func LookupControlPlane(serverURL string) func(ctx context.Context) ([]netip.Addr, error) {
	return func(ctx context.Context) ([]netip.Addr, error) {
		host := serverURL
		if i := strings.Index(host, "://"); i >= 0 {
			host = host[i+3:]
		}
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if i := strings.LastIndex(host, "@"); i >= 0 {
			host = host[i+1:]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		if host == "" {
			return nil, errors.New("the server address has no host")
		}
		if a, err := netip.ParseAddr(host); err == nil {
			return []netip.Addr{a.Unmap()}, nil
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		as, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for i := range as {
			as[i] = as[i].Unmap()
		}
		return as, nil
	}
}
