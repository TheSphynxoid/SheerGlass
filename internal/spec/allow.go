package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	MaxGateHeaderHyphens = 6
	MaxTailnetTags       = 16 // tailnet_tags per entry
)

// headerRe is the form of the header a token comes in.
var headerRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// tailnetTagRe is a Tailscale ACL tag as the tailnet's policy names one
// (tag: and a letter, then letters, digits and hyphens), at most 64 bytes.
var tailnetTagRe = regexp.MustCompile(`^tag:[A-Za-z][A-Za-z0-9-]{0,59}$`)

// TailnetTag reports whether s is a tag as tailnet_tags takes one.
func TailnetTag(s string) bool { return tailnetTagRe.MatchString(s) }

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
	if e.Tailnet {
		k = append(k, "tailnet") // its tags are part of it
	}
	return k
}

// String writes e as the CLI and the UI take it (ParseAllowEntry):
// ips=P+P,token=NAME,header=H,tailnet,tailnet_tags=T+T, each part only when
// set. A token is named, never its value.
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
	if e.Tailnet {
		parts = append(parts, "tailnet")
	}
	if len(e.TailnetTags) > 0 {
		parts = append(parts, "tailnet_tags="+strings.Join(e.TailnetTags, "+"))
	}
	return strings.Join(parts, ",")
}

// UsesTailnet reports whether some list of a has an entry with tailnet: a
// list only the default organisation's apps may have.
func (a *App) UsesTailnet() bool {
	has := func(l []AllowEntry) bool { return slices.ContainsFunc(l, func(e AllowEntry) bool { return e.Tailnet }) }
	for _, s := range a.Services {
		if s.Expose != nil && has(s.Expose.Allow) {
			return true
		}
	}
	for _, r := range a.Routes {
		if has(r.Allow) {
			return true
		}
	}
	return false
}

// TailnetDNSRefusal is why service's expose e may not have its tailnet_dns
// with the list l it is served with (an override's, or the file's), ""
// when it may: tailnet_dns is public or left out, and public only for a
// list every entry of which holds tailnet. A list with another entry
// would send its other clients to a tailnet address they can't reach.
func TailnetDNSRefusal(service string, e *Expose, l []AllowEntry) string {
	switch {
	case e == nil || e.TailnetDNS == "":
		return ""
	case e.TailnetDNS != TailnetDNSPublic:
		return fmt.Sprintf("services.%s.expose.tailnet_dns %q must be %s, or left out for split DNS", service, cutText(e.TailnetDNS, maxQuoted), TailnetDNSPublic)
	case len(l) == 0 || slices.ContainsFunc(l, func(e AllowEntry) bool { return !e.Tailnet }):
		return fmt.Sprintf("services.%s.expose.tailnet_dns: public needs every entry of allow to hold tailnet: "+
			"the public record names the tailnet address, which nobody off the tailnet reaches; leave tailnet_dns out for split DNS", service)
	}
	return ""
}

// ParseAllowEntry reads one entry as String writes it, in any order of its
// parts, and checks it by the rules Validate checks an entry by.
func ParseAllowEntry(s string) (AllowEntry, error) {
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
	e := parseAllowParts(s, add)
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

// ParseAllowList reads a list given as entries in String's form, one each
// (the CLI's --entry), and checks it as CheckAllow checks an override's
// list, places named under "allow": a list the server would refuse is
// refused here in the server's own words. What only this form can get
// wrong (a part that is no condition=value) is named by its entry's place.
func ParseAllowList(entries []string) ([]AllowEntry, error) {
	var errs []string
	l := make([]AllowEntry, 0, len(entries))
	for i, s := range entries {
		place := fmt.Sprintf("allow[%d]: ", i)
		l = append(l, parseAllowParts(s, func(format string, args ...any) {
			if len(errs) < maxProblems {
				errs = append(errs, place+fmt.Sprintf(format, args...))
			}
		}))
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	if err := CheckAllow("allow", l); err != nil {
		return nil, err
	}
	return l, nil
}

// parseAllowParts reads the parts of one entry as String writes them,
// adding what is no condition=value; it checks nothing else.
func parseAllowParts(s string, add func(string, ...any)) AllowEntry {
	var e AllowEntry
	// A part that is no condition is named by its place, never quoted: it
	// may be a token's value.
	seen := map[string]bool{}
	if strings.TrimSpace(s) == "" {
		return e
	}
	for i, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "tailnet" && ok:
			add("tailnet takes no value: write tailnet alone")
			continue
		case k == "tailnet" && seen[k]:
			add("tailnet is given twice")
			continue
		case k == "tailnet":
			seen[k], e.Tailnet = true, true
			continue
		case !ok:
			add("part %d is not condition=value: write ips=203.0.113.0/24+2001:db8::/48, token=NAME, header=NAME, tailnet or tailnet_tags=tag:NAME, joined by commas", i+1)
			continue
		case k != "ips" && k != "token" && k != "header" && k != "tailnet_tags":
			add("part %d names an unknown condition: give ips=, token=, header=, tailnet or tailnet_tags=", i+1)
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
		case "tailnet_tags":
			for _, p := range strings.Split(v, "+") {
				e.TailnetTags = append(e.TailnetTags, strings.TrimSpace(p))
			}
		}
	}
	return e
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
	if len(e.IPs) == 0 && e.Token == "" && e.Header == "" && !e.Tailnet && len(e.TailnetTags) == 0 {
		whole := place
		if whole == "" {
			whole = "the entry"
		}
		add("%s holds no condition: give it ips, token or tailnet", whole)
	}
	if len(e.TailnetTags) > 0 {
		if !e.Tailnet {
			add("%s needs tailnet: tailnet_tags names the tagged devices of the tailnet that it lets in alone", field("tailnet_tags"))
		}
		if n := len(e.TailnetTags); n > MaxTailnetTags {
			add("%s holds %d tags; at most %d", field("tailnet_tags"), n, MaxTailnetTags)
		}
		// A tag is named by its place: what was written may be anything.
		tags := make(map[string]bool, len(e.TailnetTags))
		for i, tag := range e.TailnetTags {
			if !tailnetTagRe.MatchString(tag) {
				add("%s: item %d is not a tag like tag:ci (tag: and a letter, then letters, digits and hyphens, at most 64 in all)", field("tailnet_tags"), i+1)
			} else if tags[tag] {
				add("%s: item %d is given twice", field("tailnet_tags"), i+1)
			}
			tags[tag] = true
		}
	}
	seen := make(map[string]bool, len(e.IPs))
	for _, s := range e.IPs {
		if why := prefixRefused(s); why != "" {
			// Whole: prefixRefused cuts what it quotes itself, and a
			// suggestion cut short could name the wider range alone.
			add("%s: "+strings.ReplaceAll(why, "%", "%%"), field("ips"))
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
		// One address: its own range, never a wider one.
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && !a.Is4In6() {
			return fmt.Sprintf("%q is not an address range: write %s for that one address", s, netip.PrefixFrom(a, a.BitLen()))
		}
		return fmt.Sprintf("%q is not an address range like 203.0.113.0/24 or 2001:db8::/48", cutText(s, maxQuoted))
	}
	switch {
	case p.Addr().Is4In6():
		v4 := ""
		if p.Bits() > 96 {
			u := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			if u != u.Masked() {
				// Host bits too: never only the wider range, as below.
				return fmt.Sprintf("%s is an IPv4 range written as IPv6, with host bits set: write %s for that one address, or %s for the whole range (SheerGlass doesn't guess which)",
					s, netip.PrefixFrom(u.Addr(), u.Addr().BitLen()), u.Masked())
			}
			v4 = ", " + u.String()
		}
		return fmt.Sprintf("%s is an IPv4 range written as IPv6: write the IPv4 range%s", s, v4)
	case p.Bits() == 0:
		return fmt.Sprintf("%s is every address: leave allow out for everybody", s)
	case p != p.Masked():
		// Never only the wider range: who meant one address would open it
		// to the whole range.
		return fmt.Sprintf("%s has host bits set: write %s for that one address, or %s for the whole range (SheerGlass doesn't guess which)",
			s, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()), p.Masked())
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
			for _, k := range []string{"ips", "token", "header", "tailnet", "tailnet_tags"} {
				v, ok := entry[k]
				if !ok {
					continue
				}
				v = resolveNode(v)
				place := fmt.Sprintf("%s[%d].%s", where, i, k)
				switch {
				case nullNode(v) || v.Kind == yaml.ScalarNode && v.Value == "" || v.Kind == yaml.SequenceNode && len(v.Content) == 0:
					add("%s is empty: an entry holds only the conditions it names, so an empty one would let in more; write it or remove %s", place, k)
				case k == "tailnet" && v.Kind == yaml.ScalarNode && v.ShortTag() == "!!bool" && !isTrue(v):
					add("%s is false: leave tailnet out; an entry holds only the conditions it names", place)
				case k == "tailnet" && (v.Kind != yaml.ScalarNode || v.ShortTag() != "!!bool"):
					// yes, no, on, off, y and n are strings to YAML 1.2 (and to
					// the schema) and booleans to the decoder: only true is
					// read as tailnet, never a word that may mean false.
					add("%s is not true or false: write true, or leave tailnet out", place)
				case v.Kind == yaml.SequenceNode:
					what := "range"
					if k == "tailnet_tags" {
						what = "tag"
					}
					for _, c := range v.Content {
						if nullNode(resolveNode(c)) {
							add("%s holds an empty %s: write the %s or remove the item", place, what, what)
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

// isTrue reports whether n, a !!bool scalar, decodes as true.
func isTrue(n *yaml.Node) bool {
	var b bool
	return n.Decode(&b) == nil && b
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

// CheckAllow checks the list l, found at where (as an override's list is
// named, "allow"), by the rules Validate checks a file's list by. A nil l
// is everybody, and passes.
func CheckAllow(where string, l []AllowEntry) error {
	var errs []string
	more := 0
	validateAllow(where, l, func(format string, args ...any) {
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
	})
	if more > 0 {
		errs = append(errs, fmt.Sprintf("and %d more", more))
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ParseAllowJSON reads a list given as JSON (an override's, the API's) and
// checks it as CheckAllow does, places named under "allow". JSON says
// nothing in the forms YAML does (null, "", [] and a null item), which a
// decode reads as no condition, so an entry would admit more than it says:
// each is refused at its place, as readAllowNodes refuses them in a file.
// Keys are taken in their own case alone, and none but ips, token, header,
// tailnet (true alone) and tailnet_tags. null and [] are an empty list,
// refused. No error repeats a value given: one may be a token's.
func ParseAllowJSON(b []byte) ([]AllowEntry, error) {
	const where = "allow"
	var items []json.RawMessage
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("%s is not a JSON list of entries", where)
	}
	if items == nil {
		items = []json.RawMessage{}
	}
	var errs []string
	add := func(format string, args ...any) {
		if len(errs) < maxProblems {
			errs = append(errs, fmt.Sprintf(format, args...))
		}
	}
	l := make([]AllowEntry, 0, len(items))
	for i, raw := range items {
		place := fmt.Sprintf("%s[%d]", where, i)
		if jsonNull(raw) {
			add("%s is empty: write its conditions or remove it", place)
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			add("%s is not an entry: give an object of ips, token, header, tailnet and tailnet_tags", place)
			continue
		}
		var e AllowEntry
		ok := true
		for _, k := range slices.Sorted(maps.Keys(fields)) {
			v := fields[k]
			switch k {
			case "ips", "token", "header", "tailnet", "tailnet_tags":
			default:
				// Named by its place: the key may be a value pasted there.
				add("%s names an unknown condition: give ips, token, header, tailnet or tailnet_tags, written in lowercase", place)
				ok = false
				continue
			}
			fp := place + "." + k
			if jsonNull(v) || string(bytes.TrimSpace(v)) == `""` || string(bytes.TrimSpace(v)) == "[]" {
				add("%s is empty: an entry holds only the conditions it names, so an empty one would let in more; write it or remove %s", fp, k)
				ok = false
				continue
			}
			switch k {
			case "tailnet":
				var b bool
				switch {
				case json.Unmarshal(v, &b) != nil:
					add("%s is not true or false: write true, or leave tailnet out", fp)
					ok = false
				case !b:
					add("%s is false: leave tailnet out; an entry holds only the conditions it names", fp)
					ok = false
				default:
					e.Tailnet = true
				}
				continue
			case "tailnet_tags":
				var ts []json.RawMessage
				if json.Unmarshal(v, &ts) != nil {
					add("%s is not a list of tags", fp)
					ok = false
					continue
				}
				for _, t := range ts {
					var s string
					if jsonNull(t) || json.Unmarshal(t, &s) != nil || s == "" {
						add("%s holds an empty tag: write the tag or remove the item", fp)
						ok = false
						break
					}
					e.TailnetTags = append(e.TailnetTags, s)
				}
				continue
			}
			if k == "ips" {
				var rs []json.RawMessage
				if json.Unmarshal(v, &rs) != nil {
					add("%s is not a list of address ranges", fp)
					ok = false
					continue
				}
				for _, r := range rs {
					var s string
					if jsonNull(r) || json.Unmarshal(r, &s) != nil || s == "" {
						add("%s holds an empty range: write the range or remove the item", fp)
						ok = false
						break
					}
					e.IPs = append(e.IPs, s)
				}
				continue
			}
			var s string
			if json.Unmarshal(v, &s) != nil {
				add("%s is not a string", fp)
				ok = false
				continue
			}
			if k == "token" {
				e.Token = s
			} else {
				e.Header = s
			}
		}
		if ok {
			l = append(l, e)
		}
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	if err := CheckAllow(where, l); err != nil {
		return nil, err
	}
	return l, nil
}

func jsonNull(b []byte) bool { return string(bytes.TrimSpace(b)) == "null" }

// AllowDiff says what going from the list from to the list to (nil is
// everybody) opens and closes, a line for each, every range, token and
// header between backticks:
//   - a first list closes the service to everybody not in it, live users
//     included, and the last one taken away opens it to everybody;
//   - otherwise entries are compared by what they ask beside an address
//     (no token, or a token in its header): the ranges such entries add
//     open, the ranges they take away close, and a token that comes or goes
//     opens or closes with its ranges, or from any address.
//
// An entry is named by its kinds, its ranges and its token's name, never a
// value. Equal lists say nothing.
func AllowDiff(from, to []AllowEntry) (opens, closes []string) {
	switch {
	case from == nil && to == nil:
		return nil, nil
	case from == nil:
		return nil, []string{"everybody not in this list is cut off, live users included: it admits only " + describeAllow(to)}
	case to == nil:
		return []string{"opens it to everybody: anyone may reach it, not only " + describeAllow(from)}, nil
	}
	was, now := allowGroups(from), allowGroups(to)
	keys := slices.Collect(maps.Keys(was))
	for k := range now {
		if _, ok := was[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(x, y allowKey) int { return strings.Compare(x.sortKey(), y.sortKey()) })
	for _, k := range keys {
		w, inW := was[k]
		n, inN := now[k]
		switch {
		case !inW:
			opens = append(opens, "admits "+k.describe(n))
		case !inN:
			closes = append(closes, "no longer admits "+k.describe(w))
		case w.any && n.any:
		case w.any:
			closes = append(closes, "no longer admits "+k.describe(allowGroup{any: true})+", only "+k.describe(n))
		case n.any:
			opens = append(opens, "admits "+k.describe(n)+", not only "+k.describe(w))
		default:
			if gone := rangesNotIn(w.ranges, n.ranges); len(gone) > 0 {
				closes = append(closes, "no longer admits "+k.describe(allowGroup{ranges: gone}))
			}
			if added := rangesNotIn(n.ranges, w.ranges); len(added) > 0 {
				opens = append(opens, "admits "+k.describe(allowGroup{ranges: added}))
			}
		}
	}
	return opens, closes
}

// allowKey is what an entry asks beside an address: a token in its header
// (canonical; "" is Authorization: Bearer), or nothing; and the tailnet,
// with its tags (sorted, joined by a space), or not. On the tailnet an
// address is the device's tailnet address.
type allowKey struct {
	token, header string
	tailnet       bool
	tags          string
}

// sortKey orders keys: the ones off the tailnet first.
func (k allowKey) sortKey() string {
	return fmt.Sprintf("%t\x00%s\x00%s\x00%s", k.tailnet, k.token, k.header, k.tags)
}

// allowGroup is what the entries of one key admit: from any address, or
// from these ranges.
type allowGroup struct {
	any    bool
	ranges []string
}

// allowGroups merges l's entries by key: entries that ask the same beside
// an address admit together what any of their ranges does.
func allowGroups(l []AllowEntry) map[allowKey]allowGroup {
	out := map[allowKey]allowGroup{}
	for _, e := range l {
		k := allowKey{token: e.Token, tailnet: e.Tailnet}
		if e.Token != "" {
			k.header = CanonicalHeader(e.Header)
		}
		if e.Tailnet {
			k.tags = strings.Join(slices.Sorted(slices.Values(e.TailnetTags)), " ")
		}
		g := out[k]
		if len(e.IPs) == 0 {
			g.any = true
		}
		for _, r := range e.IPs {
			if !slices.Contains(g.ranges, r) {
				g.ranges = append(g.ranges, r)
			}
		}
		out[k] = g
	}
	for k, g := range out {
		if g.any {
			g.ranges = nil
		}
		slices.Sort(g.ranges)
		out[k] = g
	}
	return out
}

func rangesNotIn(rs, other []string) []string {
	var out []string
	for _, r := range rs {
		if !slices.Contains(other, r) {
			out = append(out, r)
		}
	}
	return out
}

// describe names what g admits under k: "requests from `a`, `b`", "the
// token `T` in `X-Gate` from any address", "requests from the tailnet at
// `a`".
func (k allowKey) describe(g allowGroup) string {
	from := "from any address"
	if !g.any {
		var rs []string
		for _, r := range g.ranges {
			rs = append(rs, tick(r))
		}
		from = "from " + strings.Join(rs, ", ")
	}
	if k.tailnet {
		var ranges []string
		if !g.any {
			ranges = g.ranges
		}
		from = tailnetFrom(ranges, strings.Fields(k.tags))
	}
	if k.token == "" {
		return "requests " + from
	}
	in := "as a Bearer token"
	if k.header != "" {
		in = "in " + tick(k.header)
	}
	return "the token " + tick(k.token) + " " + in + " " + from
}

// tailnetFrom names where a tailnet entry admits a request from: "from the
// tailnet", at its ranges, and its tagged devices that hold one of tags.
func tailnetFrom(ranges, tags []string) string {
	from := "from the tailnet"
	if len(ranges) > 0 {
		var rs []string
		for _, r := range ranges {
			rs = append(rs, tick(r))
		}
		from += " at " + strings.Join(rs, ", ")
	}
	if len(tags) > 0 {
		var ts []string
		for _, t := range tags {
			ts = append(ts, tick(t))
		}
		from += ", and its devices tagged " + strings.Join(ts, ", ")
	}
	return from
}

// DescribeAllow names who l admits: each entry as AllowDiff names it,
// joined by "or", every range, token and header between backticks; nil is
// everybody.
func DescribeAllow(l []AllowEntry) string {
	if l == nil {
		return "everybody"
	}
	return describeAllow(l)
}

// describeAllow names each entry of l, joined by "or".
func describeAllow(l []AllowEntry) string {
	var parts []string
	for _, e := range l {
		var conds []string
		switch {
		case e.Tailnet:
			conds = append(conds, tailnetFrom(e.IPs, e.TailnetTags))
		case len(e.IPs) > 0:
			var rs []string
			for _, r := range e.IPs {
				rs = append(rs, tick(r))
			}
			conds = append(conds, "from "+strings.Join(rs, ", "))
		}
		if e.Token != "" {
			in := "as a Bearer token"
			if e.Header != "" {
				in = "in " + tick(CanonicalHeader(e.Header))
			}
			conds = append(conds, "with the token "+tick(e.Token)+" "+in)
		}
		parts = append(parts, "requests "+strings.Join(conds, " "))
	}
	return strings.Join(parts, "; or ")
}

// tick sets s off as code, with no backtick or line of its own: a range, a
// token's name or a header, each checked to hold neither before it is
// listed.
func tick(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '`':
			return '\''
		case r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029:
			return ' '
		}
		return r
	}, s)
	return "`" + cutText(s, 64) + "`"
}
