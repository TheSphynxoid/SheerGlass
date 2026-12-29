package ingress

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

const (
	// ForbiddenBody is the body of every refusal of a list: it names no
	// rule, entry or reason.
	ForbiddenBody = "Forbidden\n"
	// VerifierPath is the one path the verifier answers on.
	VerifierPath = "/v1/check"
)

// The verifier's subrequest (Decision 1): a dial that fails is tried again
// every verifyTryInterval for verifyTryDuration, which covers an agent's
// restart; an answer must begin within verifyHeaderTimeout.
const (
	verifyDialTimeout   = "1s"
	verifyHeaderTimeout = "2s"
	verifyTryDuration   = "5s"
	verifyTryInterval   = "250ms"
)

// Variables in Caddy's config. verifyVar is "1" from the moment a request
// is sent to the verifier until it answered 200, so that an error meanwhile
// (no verifier, a slow one) is the list's 403 and not a 502. viaVar is
// "entry" when the peer is an entry proxy, else "other" (Sg-Via). allowVar
// holds a token list's entries as the verifier checks them, so that
// StoredRoutes reads the list back whole.
const (
	verifyVar = "sg_verify"
	viaVar    = "sg_via"
	allowVar  = "sg_allow"
)

// tokenHeaderRe is a header a token may come in: the placeholder that reads
// it ({http.request.header.<H>}) holds nothing else.
var tokenHeaderRe = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)

// RouteID is the route id of domain (canonical) served by the app whose id
// is appID: what Sg-Route says, the node's verifier table keys and each
// token's MAC is over (model.VerifyMAC). The app's id keeps a domain that
// goes to another app from matching the old one's: a Caddy config older
// than the verifier's table asks with the old app's id, which the new
// table does not hold. An app's id outlives a rename and a move, so
// neither changes a route's id. Without an app (a list built from a spec
// alone, for a check), the domain.
func RouteID(domain, appID string) string {
	if appID == "" {
		return domain
	}
	return domain + "@" + appID
}

// routeAppRe is the app part of a route id: an app's id.
var routeAppRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// routeDomainOf is RouteDomain's domain of id, "" when id is none.
func routeDomainOf(id string) string {
	d, _ := RouteDomain(id)
	return d
}

// RouteDomain is the domain of route id id, and whether id is one RouteID
// makes (its app part, when it has one, an app's id).
func RouteDomain(id string) (string, bool) {
	d, app, ok := strings.Cut(id, "@")
	if ok && !routeAppRe.MatchString(app) {
		return "", false
	}
	return d, true
}

// Allow is a route's list as the edge checks it. A nil *Allow is
// everybody: the route as it was before lists.
type Allow struct {
	RouteID      string      // what Sg-Route says: RouteID of the domain and its app
	Entries      []AllowRule // the spec's order
	TokenHeaders []string    // distinct canonical headers, Authorization first when used; header H goes to the verifier as Sg-Token-H
	// StripHeaders are the headers of the list's tailnet entries' tokens
	// that are no token header here (none of them is checked on the public
	// edge), canonical, in the list's order: removed before the app all the
	// same, as every token header is (Decision 3).
	StripHeaders []string
}

// AllowRule is one entry of a list: it admits a request when each of its
// conditions holds. Prefixes hold only for a request that came through an
// entry proxy (cloudflared), whose client address is in one of them.
type AllowRule struct {
	Prefixes []netip.Prefix
	Slot     int // -1: no token; else the index of its header in TokenHeaders
	// Token is the name of its token's secret, as the spec names it: the
	// server's, to give the verifier the hashes of that token alone. It is
	// never written into Caddy's config, so a rule read back from it
	// (StoredRoutes) has none.
	Token string
	// Tailnet: the request must come from a device of the box's tailnet,
	// as the verifier tells by WhoIs on sg-tailnet (Sg-Peer). Only a list
	// of the tailnet edge (NewTailnetAllow, sg-caddytailnet) holds one.
	// Tags are its tailnet_tags: a tagged device passes only with one of
	// them. Like Token, they are the server's, for the verifier's table,
	// and never written into Caddy's config.
	Tailnet bool
	Tags    []string
}

// NewAllow is the list l of the route routeID as the public edge (sg-caddy,
// through cloudflared or sg-caddypublic) checks it; nil for no list. l was
// validated with the spec; a list Validate refuses is an error here, never
// a list that admits more.
//
// A tailnet entry never holds for a request through the public edge, so it
// is left out here, its ranges and its token with it: a list of tailnet
// entries alone is a list of no entry, which CaddyConfig closes (the fixed
// 403).
func NewAllow(routeID string, l []spec.AllowEntry) (*Allow, error) {
	return newAllow(routeID, l, false)
}

// NewTailnetAllow is the list l of the route routeID as the tailnet edge
// (sg-caddytailnet) checks it: a tailnet entry marked Tailnet (with its
// ranges and its token: the verifier decides it whole), and the public
// token entries, never an entry of public ranges alone. nil when
// l holds no tailnet entry: the route is not served on the tailnet.
func NewTailnetAllow(routeID string, l []spec.AllowEntry) (*Allow, error) {
	if !slices.ContainsFunc(l, func(e spec.AllowEntry) bool { return e.Tailnet }) {
		return nil, nil
	}
	return newAllow(routeID, l, true)
}

// newAllow is l as the public edge (tailnet false: its tailnet entries
// left out) or the tailnet edge (tailnet true: its tailnet entries and its
// token entries; an entry of public ranges alone is left out, as a tailnet
// address is not what a public range means) checks it.
func newAllow(routeID string, l []spec.AllowEntry, tailnet bool) (*Allow, error) {
	if l == nil {
		return nil, nil
	}
	if len(l) == 0 {
		return nil, fmt.Errorf("ingress: %s: the allow list is empty", routeID)
	}
	for i, e := range l {
		if _, err := spec.ParseAllowEntry(e.String()); err != nil {
			return nil, fmt.Errorf("ingress: %s: allow[%d]: %w", routeID, i, err)
		}
	}
	a := &Allow{RouteID: routeID}
	header := func(e spec.AllowEntry) string {
		if e.Header == "" {
			return "Authorization"
		}
		return spec.CanonicalHeader(e.Header)
	}
	if slices.ContainsFunc(l, func(e spec.AllowEntry) bool { return (tailnet || !e.Tailnet) && e.Token != "" && e.Header == "" }) {
		a.TokenHeaders = []string{"Authorization"}
	}
	prefixes, tokens := 0, 0
	for i, e := range l {
		// The spec's own rules for each entry were checked above, on what it
		// would print. A part is named by its place, never its value (a
		// token's value written as its name is not repeated).
		if e.Tailnet && !tailnet || tailnet && !e.Tailnet && e.Token == "" {
			continue
		}
		rule := AllowRule{Slot: -1, Tailnet: e.Tailnet, Tags: slices.Clone(e.TailnetTags)}
		for _, s := range e.IPs {
			p, err := netip.ParsePrefix(s)
			if err != nil || p.String() != s {
				return nil, fmt.Errorf("ingress: %s: allow[%d]: an address range is not written as SheerGlass writes one", routeID, i)
			}
			rule.Prefixes = append(rule.Prefixes, p)
		}
		prefixes += len(rule.Prefixes)
		if e.Token != "" {
			tokens++
			h := header(e)
			if !slices.Contains(a.TokenHeaders, h) {
				a.TokenHeaders = append(a.TokenHeaders, h)
			}
			rule.Slot = slices.Index(a.TokenHeaders, h)
			rule.Token = e.Token
		}
		a.Entries = append(a.Entries, rule)
	}
	for _, e := range l {
		if h := header(e); !tailnet && e.Tailnet && e.Token != "" && !slices.Contains(a.TokenHeaders, h) && !slices.Contains(a.StripHeaders, h) {
			a.StripHeaders = append(a.StripHeaders, h)
		}
	}
	if prefixes > spec.MaxAllowPrefixes {
		return nil, fmt.Errorf("ingress: %s: the allow list holds %d address ranges; at most %d", routeID, prefixes, spec.MaxAllowPrefixes)
	}
	if tokens > spec.MaxAllowTokens {
		return nil, fmt.Errorf("ingress: %s: the allow list holds %d token conditions; at most %d", routeID, tokens, spec.MaxAllowTokens)
	}
	return a, nil
}

// NeedsVerifier reports whether some entry of a is decided by the verifier:
// one with a token or tailnet.
func (a *Allow) NeedsVerifier() bool {
	return a != nil && slices.ContainsFunc(a.Entries, func(r AllowRule) bool { return r.Slot >= 0 || r.Tailnet })
}

// HasTailnet reports whether some entry of a is a tailnet entry: a is a
// list of the tailnet edge (NewTailnetAllow).
func (a *Allow) HasTailnet() bool {
	return a != nil && slices.ContainsFunc(a.Entries, func(r AllowRule) bool { return r.Tailnet })
}

// tokenFree reports whether some entry the verifier decides holds without
// a token (a tailnet entry without one): the verifier is then asked of a
// request that carries no token header too.
func (a *Allow) tokenFree() bool {
	return slices.ContainsFunc(a.Entries, func(r AllowRule) bool { return r.Tailnet && r.Slot < 0 })
}

// check reports why a is not a list CaddyConfig writes for domain, nil when
// it is one.
func (a *Allow) check(domain string) error {
	if d, ok := RouteDomain(a.RouteID); !ok || d != domain {
		return fmt.Errorf("its list is the list of %q", a.RouteID)
	}
	if len(a.Entries) == 0 {
		return errors.New("its list has no entry")
	}
	if len(a.TokenHeaders) > spec.MaxAllowTokens {
		return fmt.Errorf("its list has %d token headers; at most %d", len(a.TokenHeaders), spec.MaxAllowTokens)
	}
	used := make([]bool, len(a.TokenHeaders))
	for i, h := range a.TokenHeaders {
		if !tokenHeaderRe.MatchString(h) || spec.CanonicalHeader(h) != h || slices.Index(a.TokenHeaders, h) != i {
			return fmt.Errorf("its list's token header %d is not a distinct canonical header name", i)
		}
		if h == "Authorization" && i != 0 {
			return errors.New("its list's Authorization slot is not the first")
		}
		if strings.Count(h, "-") > spec.MaxGateHeaderHyphens {
			return fmt.Errorf("its list's token header %d has more than %d hyphens", i, spec.MaxGateHeaderHyphens)
		}
	}
	if len(a.StripHeaders) > spec.MaxAllowTokens {
		return fmt.Errorf("its list removes %d headers of tailnet tokens; at most %d", len(a.StripHeaders), spec.MaxAllowTokens)
	}
	for i, h := range a.StripHeaders {
		if !tokenHeaderRe.MatchString(h) || spec.CanonicalHeader(h) != h || slices.Index(a.StripHeaders, h) != i ||
			slices.Contains(a.TokenHeaders, h) || strings.Count(h, "-") > spec.MaxGateHeaderHyphens {
			return fmt.Errorf("its list's tailnet token header %d is not a distinct canonical header name of its own", i)
		}
	}
	prefixes := 0
	for i, r := range a.Entries {
		if len(r.Prefixes) == 0 && r.Slot < 0 && !r.Tailnet {
			return fmt.Errorf("entry %d of its list holds no condition", i)
		}
		if r.Slot < -1 || r.Slot >= len(a.TokenHeaders) {
			return fmt.Errorf("entry %d of its list names no token slot", i)
		}
		if r.Slot >= 0 {
			used[r.Slot] = true
		}
		for _, p := range r.Prefixes {
			if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
				return fmt.Errorf("entry %d of its list holds a range no list may hold", i)
			}
		}
		prefixes += len(r.Prefixes)
	}
	if prefixes > spec.MaxAllowPrefixes {
		return fmt.Errorf("its list holds %d address ranges; at most %d", prefixes, spec.MaxAllowPrefixes)
	}
	if slices.Contains(used, false) {
		return errors.New("its list has a token header no entry uses")
	}
	return nil
}

// allowDecl is a token list as allowVar holds it: every entry in the
// spec's order, and the token headers by slot.
type allowDecl struct {
	Entries []declEntry `json:"entries"`
	Headers []string    `json:"headers"`
}

type declEntry struct {
	IPs     []string `json:"ips,omitempty"`
	Slot    int      `json:"slot"`
	Tailnet bool     `json:"tailnet,omitempty"`
}

func (a *Allow) decl() allowDecl {
	d := allowDecl{Headers: slices.Clone(a.TokenHeaders)}
	for _, r := range a.Entries {
		e := declEntry{Slot: r.Slot, Tailnet: r.Tailnet}
		for _, p := range r.Prefixes {
			e.IPs = append(e.IPs, p.String())
		}
		d.Entries = append(d.Entries, e)
	}
	return d
}

// allow is the list d declares for routeID, as sg-caddy's stored config
// holds it: never a tailnet entry, which the public edge does not check.
func (d allowDecl) allow(routeID string) (*Allow, error) {
	a := &Allow{RouteID: routeID}
	if len(d.Headers) > 0 {
		a.TokenHeaders = slices.Clone(d.Headers)
	}
	for _, e := range d.Entries {
		if e.Tailnet {
			return nil, errors.New("its list has a tailnet entry, which the public edge never checks")
		}
		r := AllowRule{Slot: e.Slot}
		for _, s := range e.IPs {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			r.Prefixes = append(r.Prefixes, p)
		}
		a.Entries = append(a.Entries, r)
	}
	return a, a.check(routeDomainOf(routeID))
}

// tailnetAllow is the list d declares for routeID, as sg-caddytailnet's
// stored config holds it: its tailnet entries marked Tailnet, without their
// tags (never in the config).
func (d allowDecl) tailnetAllow(routeID string) (*Allow, error) {
	a := &Allow{RouteID: routeID}
	if len(d.Headers) > 0 {
		a.TokenHeaders = slices.Clone(d.Headers)
	}
	for _, e := range d.Entries {
		r := AllowRule{Slot: e.Slot, Tailnet: e.Tailnet}
		for _, s := range e.IPs {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			r.Prefixes = append(r.Prefixes, p)
		}
		a.Entries = append(a.Entries, r)
	}
	return a, a.check(routeDomainOf(routeID))
}

// forbidden is the fixed refusal.
func forbidden() map[string]any {
	return map[string]any{
		"handler": "static_response", "status_code": 403, "body": ForbiddenBody,
		"headers": map[string]any{"Content-Type": []string{"text/plain; charset=utf-8"}},
	}
}

// spellings are every name h comes in that an app server may read as h:
// each - written - or _, in the form Go's server keeps a name (X_api-Key
// for x_api-KEY). CGI-style servers read all of them as HTTP_X_API_KEY.
func spellings(h string) []string {
	parts := strings.Split(h, "-")
	var out []string
	for mask := range 1 << (len(parts) - 1) {
		var b strings.Builder
		for i, p := range parts {
			if i > 0 {
				if mask&(1<<(i-1)) != 0 {
					b.WriteByte('_')
				} else {
					b.WriteByte('-')
				}
			}
			b.WriteString(p)
		}
		if s := spec.CanonicalHeader(b.String()); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// tokenHeaderDeletes are the headers a route's proxy to its app deletes
// when its list has token conditions (Decision 3) or another the verifier
// decides (a tailnet entry): each token header, and each header of a
// tailnet entry's token (StripHeaders), in every spelling, and every Sg-
// header (and Sg_), whichever entry admitted the request. Caddy deletes a
// name as Go keeps it (http.Header.Del), which is the form spellings gives.
func tokenHeaderDeletes(a *Allow) []string {
	if a == nil || len(a.TokenHeaders) == 0 && len(a.StripHeaders) == 0 && !a.NeedsVerifier() {
		return nil
	}
	var out []string
	for _, h := range append(slices.Clone(a.TokenHeaders), a.StripHeaders...) {
		out = append(out, spellings(h)...)
	}
	return append(out, "Sg-*", "Sg_*")
}

// stripHeadersOf are the headers proxy, a stored route's proxy to its app
// whose list is a, deletes besides a's token headers and the ones every
// route deletes: what tokenHeaderDeletes wrote of a's StripHeaders (their
// first spelling, without _). The route written again from them must be
// what is stored (readGroup).
func stripHeadersOf(proxy map[string]any, a *Allow) []string {
	hs, _ := proxy["headers"].(map[string]any)
	req, _ := hs["request"].(map[string]any)
	del, _ := req["delete"].([]any)
	var out []string
	for _, d := range del {
		h, _ := d.(string)
		if strings.ContainsAny(h, "_*") || !tokenHeaderRe.MatchString(h) || slices.Contains(untrustedClientIPHeaders, h) ||
			slices.Contains(a.TokenHeaders, h) || slices.Contains(out, h) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// listRoutes are the routes of r, which has a list, after its redirect to
// https if any: one for each entry of addresses alone (the proxy, matched
// on the host, a peer that is an entry proxy and a client in its ranges),
// one that asks the verifier when an entry has a token, then the fixed 403
// for the host (closedRoute). An entry of addresses holds only when the
// client address is not an entry proxy's own. The entries of addresses alone come first, in the spec's
// order: the list admits a request when any entry does, and the verifier
// decides every token entry (its addresses with them) in one call.
func listRoutes(r Route, proxy map[string]any, trust edgeTrust, verifier string) []any {
	trusted := trust.proxies
	// A client on the box itself (insideVar) is no visitor: refused by
	// every ips matcher, and no entry's client for the verifier.
	onBox := map[string]any{"vars": map[string]any{insideVar: []string{"1"}}}
	a := r.Allow
	var out []any
	for _, e := range a.Entries {
		if e.Slot >= 0 {
			continue
		}
		ranges := make([]string, len(e.Prefixes))
		for i, p := range e.Prefixes {
			ranges[i] = p.String()
		}
		out = append(out, map[string]any{
			"match": []any{map[string]any{
				"host":      []string{r.Domain},
				"remote_ip": map[string]any{"ranges": trusted},
				"client_ip": map[string]any{"ranges": ranges},
				// An entry proxy that sent no client address (or one that
				// does not parse) leaves its own as the client's: a range
				// over the edge subnet would hold for it.
				"not": notInside(trust, map[string]any{"client_ip": map[string]any{"ranges": trusted}}, onBox),
			}},
			"handle":   []any{proxy},
			"terminal": true,
		})
	}
	if a.NeedsVerifier() {
		out = append(out, map[string]any{
			"match": []any{map[string]any{"host": []string{r.Domain}}},
			"handle": []any{map[string]any{"handler": "subroute", "routes": []any{
				map[string]any{"handle": []any{map[string]any{"handler": "vars", verifyVar: "1", viaVar: "other", allowVar: a.decl()}}},
				map[string]any{
					"match":  []any{viaEntry(trust, onBox)},
					"handle": []any{map[string]any{"handler": "vars", viaVar: "entry"}},
				},
				noTokenRoute(a),
				map[string]any{"handle": []any{verifierCheck(a, proxy, verifier, false)}},
			}}},
			"terminal": true,
		})
	}
	return append(out, closedRoute(r.Domain))
}

// verifierCheck is the subrequest that asks the verifier at verifier of
// a request to a's route, then proxies it to the app (proxy) on a 200 and
// answers anything else with the fixed 403. With peer (the tailnet edge)
// it tells the verifier the peer's address too (Sg-Peer), the address of
// the tailnet device that sent the request.
func verifierCheck(a *Allow, proxy map[string]any, verifier string, peer bool) map[string]any {
	set := map[string]any{
		"Sg-Route":  []string{a.RouteID},
		"Sg-Via":    []string{"{http.vars." + viaVar + "}"},
		"Sg-Client": []string{"{http.vars.client_ip}"},
		// Present and empty: Go's client then sends no User-Agent of
		// its own.
		"User-Agent": []string{""},
	}
	// By the header's name, not its place: the verifier reads a token
	// as the header it came in whichever config (an old one, during an
	// apply) sent it.
	for _, h := range a.TokenHeaders {
		set["Sg-Token-"+h] = []string{"{http.request.header." + h + "}"}
	}
	if peer {
		set["Sg-Peer"] = []string{"{http.request.remote.host}"}
	}
	return map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": []any{map[string]any{"dial": verifier}},
		// GET: Caddy sends no body upstream, and the app's proxy reads
		// it whole afterwards. The ? is an empty query: without one
		// Caddy keeps the client's (a token in it, say).
		"rewrite": map[string]any{"method": "GET", "uri": VerifierPath + "?"},
		// "*" is deleted before the set: every header of the client's
		// and Caddy's own X-Forwarded-* go, the listed ones come.
		"headers": map[string]any{"request": map[string]any{
			"delete": []string{"*"},
			"set":    set,
		}},
		"transport": map[string]any{
			"protocol":                "http",
			"dial_timeout":            verifyDialTimeout,
			"response_header_timeout": verifyHeaderTimeout,
			"compression":             false, // no Accept-Encoding either
		},
		"load_balancing": map[string]any{"try_duration": verifyTryDuration, "try_interval": verifyTryInterval},
		"handle_response": []any{
			map[string]any{
				"match":  map[string]any{"status_code": []int{200}},
				"routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "vars", verifyVar: "0"}, proxy}}},
			},
			map[string]any{"routes": []any{map[string]any{"handle": []any{forbidden()}}}},
		},
	}
}

// notInside is an ips matcher's not: a client address that is an entry
// proxy's own (own), and with trust.inside one on the box (onBox).
func notInside(trust edgeTrust, own, onBox map[string]any) []any {
	if trust.inside {
		return []any{own, onBox}
	}
	return []any{own}
}

// viaEntry is the matcher of a request that came through an entry proxy:
// its peer is one, and with trust.inside its client is not on the box.
func viaEntry(trust edgeTrust, onBox map[string]any) map[string]any {
	m := map[string]any{"remote_ip": map[string]any{"ranges": trust.proxies}}
	if trust.inside {
		m["not"] = []any{onBox}
	}
	return m
}

// noTokenRoute is the fixed 403, from Caddy, for a request that carries
// none of a's token headers: no entry the verifier decides can hold for it,
// and the verifier is not asked (a flood without a token never reaches
// it). A header that is present, even empty, is the verifier's to decide.
func noTokenRoute(a *Allow) map[string]any {
	present := make([]any, len(a.TokenHeaders))
	for i, h := range a.TokenHeaders {
		// An empty list: the header is there, whatever its value.
		present[i] = map[string]any{"header": map[string]any{h: []string{}}}
	}
	return map[string]any{
		"match":    []any{map[string]any{"not": present}},
		"handle":   []any{forbidden()},
		"terminal": true,
	}
}

// closedRoute is the fixed 403 for every request to domain: the end of a
// list's routes, and the whole of a Closed route.
func closedRoute(domain string) map[string]any {
	return map[string]any{
		"match":    []any{map[string]any{"host": []string{domain}}},
		"handle":   []any{forbidden()},
		"terminal": true,
	}
}

// buildable reports why r's list can't be written with the verifier at
// verifier ("" for none), nil when it can.
func (a *Allow) buildable(domain, verifier string) error {
	if err := a.check(domain); err != nil {
		return err
	}
	if a.HasTailnet() {
		return errors.New("its list has a tailnet entry, which only sg-caddytailnet checks")
	}
	if a.NeedsVerifier() && verifier == "" {
		return errors.New("its list has a token, and there is no verifier to check it")
	}
	return nil
}

// errorRoutes are the server's errors routes when a list needs the
// verifier: an error while a request waits for the verifier's answer (no
// verifier, a slow one, a dial that never succeeded) is the list's 403;
// any other error keeps its status, as without errors routes (an app that
// is down stays a 502).
func errorRoutes() []any {
	return []any{
		map[string]any{
			"match":    []any{map[string]any{"vars": map[string]any{verifyVar: []string{"1"}}}},
			"handle":   []any{forbidden()},
			"terminal": true,
		},
		map[string]any{
			"handle": []any{map[string]any{"handler": "static_response", "status_code": "{http.error.status_code}"}},
		},
	}
}
