package spec

import (
	"errors"
	"fmt"
	"net/netip"
	"net/textproto"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TheSphynxoid/sheerglass/internal/hostname"
)

const (
	AllowVersion     = 2  // the first spec version with expose.allow and routes
	MaxAllowPrefixes = 64 // per service or route, over all its entries
	MaxAllowTokens   = 8  // token conditions per service or route
	MinTokenBytes    = 32 // checked at deploy against the secret's value
	// MaxGateHeaderHyphens caps the hyphens of a token's header: the edge
	// deletes every spelling of it (each - written - or _) before the app,
	// 2^hyphens names.
	MaxGateHeaderHyphens = 4
)

// headerRe is the form of the header a token comes in.
var headerRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// reservedGateHeaders are headers the edge sets, reads or routes by
// itself, in canonical form: a token sent in one would be read, changed or
// dropped on the way. reservedGatePrefixes are families of them.
var (
	reservedGateHeaders = []string{"Host", "Cookie", "Content-Length", "Content-Type", "Connection", "Transfer-Encoding",
		"Upgrade", "Te", "Trailer", "Forwarded", "X-Real-Ip", "True-Client-Ip", "X-Client-Ip"}
	reservedGatePrefixes = []string{"Proxy-", "X-Forwarded-", "Cf-", "Sg-"}
)

// CanonicalHeader is h in the form HTTP compares headers in (X-Gate for
// x-gate); "" stays "", which means Authorization: Bearer.
func CanonicalHeader(h string) string {
	if h == "" {
		return ""
	}
	return textproto.CanonicalMIMEHeaderKey(h)
}

// Kinds names the conditions e holds, in a fixed order.
func (e AllowEntry) Kinds() []string {
	var k []string
	if len(e.IPs) > 0 {
		k = append(k, "ips")
	}
	if e.Token != "" {
		k = append(k, "token")
	}
	return k
}

// String writes e as the CLI and the UI take it (ParseAllowEntry):
// ips=P+P,token=NAME,header=H, each part only when set. A token is named,
// never its value.
func (e AllowEntry) String() string {
	var parts []string
	if len(e.IPs) > 0 {
		parts = append(parts, "ips="+strings.Join(e.IPs, "+"))
	}
	if e.Token != "" {
		parts = append(parts, "token="+e.Token)
	}
	if e.Header != "" {
		parts = append(parts, "header="+e.Header)
	}
	return strings.Join(parts, ",")
}

// ParseAllowEntry reads one entry as String writes it, in any order of its
// parts, and checks it by the rules Validate checks an entry by.
func ParseAllowEntry(s string) (AllowEntry, error) {
	var e AllowEntry
	var errs []string
	add := func(format string, args ...any) {
		if len(errs) < maxProblems {
			for i, v := range args {
				if v, ok := v.(string); ok {
					args[i] = cutText(v, maxQuoted)
				}
			}
			errs = append(errs, fmt.Sprintf(format, args...))
		}
	}
	// A part that is no condition is named by its place, never quoted: it
	// may be a token's value.
	seen := map[string]bool{}
	if strings.TrimSpace(s) != "" {
		for i, part := range strings.Split(s, ",") {
			k, v, ok := strings.Cut(part, "=")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch {
			case !ok:
				add("part %d is not condition=value: write ips=203.0.113.0/24+2001:db8::/48, token=NAME or header=NAME, joined by commas", i+1)
				continue
			case k != "ips" && k != "token" && k != "header":
				add("part %d names an unknown condition: give ips=, token= or header=", i+1)
				continue
			case seen[k]:
				add("%s is given twice", k)
				continue
			case v == "":
				add("%s= names nothing", k)
				continue
			}
			seen[k] = true
			switch k {
			case "ips":
				for _, p := range strings.Split(v, "+") {
					e.IPs = append(e.IPs, strings.TrimSpace(p))
				}
			case "token":
				e.Token = v
			case "header":
				e.Header = v
			}
		}
	}
	if len(errs) == 0 {
		checkEntry("", e, add)
		if n := len(e.IPs); n > MaxAllowPrefixes {
			add("the entry holds %d address ranges; at most %d", n, MaxAllowPrefixes)
		}
	}
	if len(errs) > 0 {
		return AllowEntry{}, errors.New("allow entry: " + strings.Join(errs, "; "))
	}
	return e, nil
}

// validateAllow checks the list l found at where (services.web.expose.allow,
// routes.back.allow).
func validateAllow(where string, l []AllowEntry, add func(string, ...any)) {
	if l == nil {
		return
	}
	if len(l) == 0 {
		add("%s is empty: leave allow out for everybody", where)
		return
	}
	prefixes, tokens := 0, 0
	for i, e := range l {
		checkEntry(fmt.Sprintf("%s[%d]", where, i), e, add)
		prefixes += len(e.IPs)
		if e.Token != "" {
			tokens++
		}
	}
	if prefixes > MaxAllowPrefixes {
		add("%s holds %d address ranges; at most %d", where, prefixes, MaxAllowPrefixes)
	}
	if tokens > MaxAllowTokens {
		add("%s holds %d token conditions; at most %d", where, tokens, MaxAllowTokens)
	}
}

// checkEntry checks one entry at place (services.web.expose.allow[0]; ""
// for one given alone, as the CLI gives it).
func checkEntry(place string, e AllowEntry, add func(string, ...any)) {
	field := func(f string) string {
		if place == "" {
			return f
		}
		return place + "." + f
	}
	if len(e.IPs) == 0 && e.Token == "" && e.Header == "" {
		whole := place
		if whole == "" {
			whole = "the entry"
		}
		add("%s holds no condition: give it ips or token", whole)
	}
	seen := make(map[string]bool, len(e.IPs))
	for _, s := range e.IPs {
		if why := prefixRefused(s); why != "" {
			add("%s: %s", field("ips"), why)
		} else if seen[s] {
			add("%s: %s is given twice", field("ips"), s)
		}
		seen[s] = true
	}
	// What was written is not repeated: it may be a token's value pasted
	// in place of its name, and the error reaches output and the audit log.
	if e.Token != "" && !secretNameRe.MatchString(e.Token) {
		add("%s is not a secret's name: a name like ADMIN_GATE matches %s; the token's value is set with `sheerglass secret set`, never written here", field("token"), secretNameRe)
	}
	if e.Header != "" {
		if e.Token == "" {
			add("%s needs a token: header names where the token comes", field("header"))
		}
		if !headerRe.MatchString(e.Header) {
			add("%s must be letters, digits and hyphens, 1 to 64 of them, the name of a header like X-Gate", field("header"))
		} else if n := strings.Count(e.Header, "-"); n > MaxGateHeaderHyphens {
			add("%s has %d hyphens; at most %d hyphens: the edge removes the header in every spelling (each - or _) before the request reaches the service", field("header"), n, MaxGateHeaderHyphens)
		} else if CanonicalHeader(e.Header) == "Authorization" {
			add("%s: leave header out for Authorization: Bearer; a header named here carries the token as its whole value", field("header"))
		} else if reservedGateHeader(e.Header) {
			add("%s %q is a header the edge sets or reads itself: name another, like X-Gate", field("header"), e.Header)
		}
	}
}

func reservedGateHeader(h string) bool {
	c := CanonicalHeader(h)
	if slices.Contains(reservedGateHeaders, c) {
		return true
	}
	for _, p := range reservedGatePrefixes {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// prefixRefused is why s is not an address range a list may hold, "" when
// it is: a CIDR prefix, written as netip writes it, without host bits. An
// IPv4 range written as IPv6 (::ffff:a.b.c.d) is refused: a client may
// reach the edge in either form, and a range must match one of them only.
func prefixRefused(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Sprintf("%q is not an address range like 203.0.113.0/24 or 2001:db8::/48", cutText(s, maxQuoted))
	}
	switch {
	case p.Addr().Is4In6():
		v4 := ""
		if p.Bits() > 96 {
			v4 = ", " + netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked().String()
		}
		return fmt.Sprintf("%s is an IPv4 range written as IPv6: write the IPv4 range%s", s, v4)
	case p.Bits() == 0:
		return fmt.Sprintf("%s is every address: leave allow out for everybody", s)
	case p != p.Masked():
		return fmt.Sprintf("%s has host bits set: write %s", s, p.Masked())
	case p.String() != s:
		return fmt.Sprintf("%s is not written as SheerGlass writes it: write %s", s, p)
	}
	return ""
}

// validateRoutes checks a's routes; domains holds the services' exposed
// domains, canonical, each with its service.
func (a *App) validateRoutes(domains map[string]string, add func(string, ...any)) {
	routeDomains := map[string]string{}
	for _, rn := range sortedKeys(a.Routes) {
		r := a.Routes[rn]
		if !nameRe.MatchString(rn) {
			add("routes: name %q must match %s", rn, nameRe)
		} else if IsPlatformName(rn) {
			add("routes: name %q: a name beginning with %q is SheerGlass's own", rn, PlatformPrefix)
		}
		d := hostname.Canonical(r.Domain)
		switch {
		case r.Domain == "":
			add("routes.%s needs a domain", rn)
		case !hostname.Valid(d):
			add("routes.%s.domain %q is not a host name: use a name like app.example.com, without * or { }", rn, r.Domain)
		case domains[d] != "":
			add("routes.%s.domain %q is the domain of service %q already", rn, r.Domain, domains[d])
		case routeDomains[d] != "":
			add("routes.%s.domain %q is the domain of route %q already", rn, r.Domain, routeDomains[d])
		default:
			routeDomains[d] = rn
		}
		if r.Port < 1 || r.Port > 65535 {
			add("routes.%s.port %d is not a port: a port of the ingress node's host, 1 to 65535", rn, r.Port)
		}
		validateAllow("routes."+rn+".allow", r.Allow, add)
	}
}

// GateSecrets maps the name of each secret a list asks for to where it is
// asked for: "<service>.expose.allow" or "routes.<name>.allow", sorted.
func (a *App) GateSecrets() map[string][]string {
	out := map[string][]string{}
	use := func(l []AllowEntry, where string) {
		for _, e := range l {
			if e.Token != "" && !slices.Contains(out[e.Token], where) {
				out[e.Token] = append(out[e.Token], where)
			}
		}
	}
	for _, sn := range sortedKeys(a.Services) {
		if e := a.Services[sn].Expose; e != nil {
			use(e.Allow, sn+".expose.allow")
		}
	}
	for _, rn := range sortedKeys(a.Routes) {
		use(a.Routes[rn].Allow, "routes."+rn+".allow")
	}
	for _, uses := range out {
		sort.Strings(uses)
	}
	return out
}

// readAllowNodes reads what YAML decodes away from each allow list of the
// file, through aliases and merge keys, as the decode does. YAML decodes
// allow:, allow: ~, ips:, token: and a null item as nothing, which would let
// in more than the file says:
//
//   - a list without an entry is given an empty list, which Validate
//     refuses ("leave allow out for everybody");
//   - an empty entry (a null item), an empty condition (ips, token or header
//     given with no value) and an empty range are refused here, at their
//     place in the file: an entry holds only the conditions it names, so an
//     empty one would admit more.
//
// It returns at most maxProblems problems, then how many more there are.
func readAllowNodes(b []byte, a *App) []string {
	var root yaml.Node
	if yaml.Unmarshal(b, &root) != nil {
		return nil
	}
	var errs []string
	more := 0
	add := func(format string, args ...any) {
		if len(errs) == maxProblems {
			more++
			return
		}
		for i, v := range args {
			if v, ok := v.(string); ok {
				args[i] = cutText(v, maxQuoted)
			}
		}
		errs = append(errs, fmt.Sprintf(format, args...))
	}
	// list reads the allow node l found at where; it reports whether the
	// file gives the key without an entry.
	list := func(where string, l *yaml.Node) (empty bool) {
		l = resolveNode(l)
		if l.Kind != yaml.SequenceNode {
			return nullNode(l)
		}
		for i, item := range l.Content {
			item = resolveNode(item)
			if nullNode(item) {
				add("%s[%d] is empty: write its conditions or remove it", where, i)
				continue
			}
			entry := mappingOf(item)
			for _, k := range []string{"ips", "token", "header"} {
				v, ok := entry[k]
				if !ok {
					continue
				}
				v = resolveNode(v)
				place := fmt.Sprintf("%s[%d].%s", where, i, k)
				switch {
				case nullNode(v) || v.Kind == yaml.ScalarNode && v.Value == "" || v.Kind == yaml.SequenceNode && len(v.Content) == 0:
					add("%s is empty: an entry holds only the conditions it names, so an empty one would let in more; write it or remove %s", place, k)
				case v.Kind == yaml.SequenceNode:
					for _, c := range v.Content {
						if nullNode(resolveNode(c)) {
							add("%s holds an empty range: write the range or remove the item", place)
						}
					}
				}
			}
		}
		return len(l.Content) == 0
	}
	top := mappingOf(&root)
	services := mappingOf(top["services"])
	for _, sn := range sortedKeys(services) {
		l, ok := mappingOf(mappingOf(services[sn])["expose"])["allow"]
		if !ok {
			continue
		}
		empty := list("services."+sn+".expose.allow", l)
		if s, ok := a.Services[sn]; ok && empty && s.Expose != nil && s.Expose.Allow == nil {
			s.Expose.Allow = []AllowEntry{}
		}
	}
	routes := mappingOf(top["routes"])
	for _, rn := range sortedKeys(routes) {
		l, ok := mappingOf(routes[rn])["allow"]
		if !ok {
			continue
		}
		empty := list("routes."+rn+".allow", l)
		if r, ok := a.Routes[rn]; ok && empty && r.Allow == nil {
			r.Allow = []AllowEntry{}
			a.Routes[rn] = r
		}
	}
	if more > 0 {
		errs = append(errs, fmt.Sprintf("and %d more", more))
	}
	return errs
}

// resolveNode is n past aliases and a document.
func resolveNode(n *yaml.Node) *yaml.Node {
	for n != nil && (n.Kind == yaml.AliasNode && n.Alias != nil || n.Kind == yaml.DocumentNode && len(n.Content) == 1) {
		if n.Kind == yaml.AliasNode {
			n = n.Alias
		} else {
			n = n.Content[0]
		}
	}
	return n
}

// nullNode reports whether n is YAML's null (nothing, ~ or null).
func nullNode(n *yaml.Node) bool {
	return n == nil || n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

// mappingOf is the keys of the mapping n is, through a document, aliases
// and merge keys (<<) as yaml.v3 decodes them: a key of the mapping itself
// before one it merges. It is nil for any other node.
func mappingOf(n *yaml.Node) map[string]*yaml.Node {
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node, out map[string]*yaml.Node)
	walk = func(n *yaml.Node, out map[string]*yaml.Node) {
		n = resolveNode(n)
		if n == nil || n.Kind != yaml.MappingNode || seen[n] {
			return
		}
		seen[n] = true
		var merges []*yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Tag == "!!merge" {
				merges = append(merges, v)
				continue
			}
			if _, ok := out[k.Value]; !ok {
				out[k.Value] = v
			}
		}
		for _, m := range merges {
			if m.Kind == yaml.SequenceNode {
				for _, c := range m.Content {
					walk(c, out)
				}
			} else {
				walk(m, out)
			}
		}
	}
	out := map[string]*yaml.Node{}
	walk(n, out)
	if len(out) == 0 {
		return nil
	}
	return out
}
