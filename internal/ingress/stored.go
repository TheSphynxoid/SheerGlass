package ingress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// errNotOurs is a stored configuration's route SheerGlass did not write.
var errNotOurs = errors.New("ingress: a route of sg-caddy's configuration is not one SheerGlass writes")

// StoredRoutes reads back the routes that CaddyConfig wrote in c, a stored
// sg-caddy, each with its list. The public entry's route is among them,
// without its HTTPSOnly. A list is read back whole or not at all: its
// routes are written again from what was read and must be what c holds,
// so that a list SheerGlass did not write (a route of it missing, a range
// widened, a header no longer deleted) is an error, never a route with
// less of its list or none.
func StoredRoutes(c model.Container) ([]Route, error) {
	i := slices.IndexFunc(c.Files, func(f model.File) bool { return f.Path == CaddyConfigPath })
	if i < 0 {
		return nil, errors.New("ingress: sg-caddy has no configuration")
	}
	var cfg map[string]any
	if err := decodeNumbers(c.Files[i].Content, &cfg); err != nil {
		return nil, err
	}
	srv := server(cfg)
	if srv == nil {
		return nil, errors.New("ingress: sg-caddy's configuration has no server")
	}
	rs, _ := srv["routes"].([]any)
	loud, _ := serverLoggers(cfg)
	trusted, err := trustedOf(srv)
	if err != nil {
		return nil, err
	}
	var out []Route
	read := map[string]bool{}
	verifies := false
	for i := 0; i < len(rs); {
		d, ok := routeDomain(rs[i])
		if !ok {
			i++
			continue
		}
		j := i + 1
		for j < len(rs) {
			if e, ok := routeDomain(rs[j]); !ok || e != d {
				break
			}
			j++
		}
		// A domain's routes stand together: Caddy's first matching route
		// wins, so one apart from the others would change what they do.
		if read[d] {
			return nil, fmt.Errorf("ingress: sg-caddy's configuration routes %s in two places", d)
		}
		read[d] = true
		rt, _, ok, err := readGroup(d, rs[i:j], trusted, loud)
		if err != nil {
			return nil, err
		}
		i = j
		if !ok {
			continue
		}
		verifies = verifies || rt.Allow.NeedsVerifier()
		out = append(out, rt)
	}
	// What makes the verifier's absence the list's 403.
	if errs, ok := srv["errors"]; ok || verifies {
		if !jsonSame(errs, map[string]any{"routes": errorRoutes()}) {
			return nil, errors.New("ingress: sg-caddy's configuration has errors routes SheerGlass does not write")
		}
	}
	return out, nil
}

// trustedOf is what the lists of srv, a decoded server, trust: its trusted
// proxies' ranges, and whether it marks a client on the box (a route that
// sets insideVar, direct mode's). The mark only refuses: a list read back
// with it is written again by the next compose with the ranges of then.
func trustedOf(srv map[string]any) (edgeTrust, error) {
	var t edgeTrust
	tp, _ := srv["trusted_proxies"].(map[string]any)
	ranges, _ := tp["ranges"].([]any)
	for _, r := range ranges {
		s, ok := r.(string)
		if !ok {
			return edgeTrust{}, errNotOurs
		}
		t.proxies = append(t.proxies, s)
	}
	rs, _ := srv["routes"].([]any)
	for _, r := range rs {
		m, _ := r.(map[string]any)
		handle, _ := m["handle"].([]any)
		if len(handle) != 1 {
			continue
		}
		if h, _ := handle[0].(map[string]any); h["handler"] == "vars" && h[insideVar] == "1" {
			t.inside = true
		}
	}
	return t, nil
}

// readGroup reads domain d's routes rs, and the verifier's address they
// dial ("" for none); ok is false for a domain routed nowhere (a redirect
// alone).
func readGroup(d string, rs []any, trusted edgeTrust, loud map[string]any) (Route, string, bool, error) {
	body := rs
	// The redirect to https of the public route (HTTPSOnly): not read back.
	for len(body) > 0 && isRedirect(body[0]) {
		body = body[1:]
	}
	if len(body) == 0 {
		return Route{}, "", false, nil
	}
	_, logged := loud[d]
	if len(body) == 1 && jsonSame(body[0], closedRoute(d)) {
		return Route{Domain: d, Closed: true}, "", true, nil
	}
	if len(body) == 1 {
		if proxy, ok := plainProxy(body[0], d); ok {
			rt, err := fromProxy(d, proxy)
			rt.LogPaths = logged
			return rt, "", err == nil, err
		}
	}
	// A route with a list: its entries of addresses alone, the verifier's
	// route when an entry has a token, the 403.
	var proxy map[string]any
	var ipsRules []AllowRule
	var decl *allowDecl
	routeID, verifier := d, ""
	for k, r := range body[:len(body)-1] {
		m, _ := r.(map[string]any)
		handle, _ := m["handle"].([]any)
		if len(handle) != 1 {
			return Route{}, "", false, errNotOurs
		}
		h, _ := handle[0].(map[string]any)
		switch h["handler"] {
		case "reverse_proxy":
			match, _ := m["match"].([]any)
			if len(match) != 1 {
				return Route{}, "", false, errNotOurs
			}
			mm, _ := match[0].(map[string]any)
			ci, _ := mm["client_ip"].(map[string]any)
			ranges, _ := ci["ranges"].([]any)
			rule := AllowRule{Slot: -1}
			for _, s := range ranges {
				p, ok := s.(string)
				if !ok {
					return Route{}, "", false, errNotOurs
				}
				pp, err := netip.ParsePrefix(p)
				if err != nil {
					return Route{}, "", false, errNotOurs
				}
				rule.Prefixes = append(rule.Prefixes, pp)
			}
			ipsRules = append(ipsRules, rule)
			proxy = h
		case "subroute":
			if k != len(body)-2 {
				return Route{}, "", false, errNotOurs
			}
			var err error
			if decl, routeID, verifier, proxy, err = readVerify(h); err != nil {
				return Route{}, "", false, err
			}
		default:
			return Route{}, "", false, errNotOurs
		}
	}
	if proxy == nil {
		return Route{}, "", false, errNotOurs
	}
	rt, err := fromProxy(d, proxy)
	if err != nil {
		return Route{}, "", false, err
	}
	rt.LogPaths = logged
	if decl != nil {
		if rt.Allow, err = decl.allow(routeID); err != nil {
			return Route{}, "", false, errNotOurs
		}
	} else {
		rt.Allow = &Allow{RouteID: d, Entries: ipsRules}
	}
	rt.Allow.StripHeaders = stripHeadersOf(proxy, rt.Allow)
	if err := rt.Allow.check(d); err != nil {
		return Route{}, "", false, errNotOurs
	}
	// Written again from what was read, it must be what is stored.
	if !jsonSame(routeGroup(rt, trusted, verifier), body) {
		return Route{}, "", false, errNotOurs
	}
	return rt, verifier, true, nil
}

// readVerify reads the verifier's subroute h: the list it declares, the
// route id it sends, the verifier's address and the proxy to the app.
func readVerify(h map[string]any) (*allowDecl, string, string, map[string]any, error) {
	fail := func() (*allowDecl, string, string, map[string]any, error) { return nil, "", "", nil, errNotOurs }
	routes, _ := h["routes"].([]any)
	if len(routes) != 4 {
		return fail()
	}
	first, _ := routes[0].(map[string]any)
	fh, _ := first["handle"].([]any)
	if len(fh) != 1 {
		return fail()
	}
	vars, _ := fh[0].(map[string]any)
	raw, err := json.Marshal(vars[allowVar])
	if err != nil || vars[allowVar] == nil {
		return fail()
	}
	var decl allowDecl
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&decl) != nil {
		return fail()
	}
	last, _ := routes[3].(map[string]any)
	lh, _ := last["handle"].([]any)
	if len(lh) != 1 {
		return fail()
	}
	check, _ := lh[0].(map[string]any)
	ups, _ := check["upstreams"].([]any)
	if len(ups) != 1 {
		return fail()
	}
	up, _ := ups[0].(map[string]any)
	verifier, _ := up["dial"].(string)
	hdrs, _ := check["headers"].(map[string]any)
	req, _ := hdrs["request"].(map[string]any)
	set, _ := req["set"].(map[string]any)
	ids, _ := set["Sg-Route"].([]any)
	if len(ids) != 1 {
		return fail()
	}
	routeID, _ := ids[0].(string)
	hr, _ := check["handle_response"].([]any)
	if len(hr) == 0 {
		return fail()
	}
	ok, _ := hr[0].(map[string]any)
	okRoutes, _ := ok["routes"].([]any)
	if len(okRoutes) != 1 {
		return fail()
	}
	okRoute, _ := okRoutes[0].(map[string]any)
	okHandle, _ := okRoute["handle"].([]any)
	if len(okHandle) != 2 {
		return fail()
	}
	proxy, _ := okHandle[1].(map[string]any)
	if routeID == "" || verifier == "" || proxy == nil {
		return fail()
	}
	return &decl, routeID, verifier, proxy, nil
}

// plainProxy is the reverse_proxy of r when r is a route without a list: a
// match on host d alone and the proxy.
func plainProxy(r any, d string) (map[string]any, bool) {
	m, _ := r.(map[string]any)
	match, _ := m["match"].([]any)
	handle, _ := m["handle"].([]any)
	if len(match) != 1 || len(handle) != 1 {
		return nil, false
	}
	mm, _ := match[0].(map[string]any)
	hosts, _ := mm["host"].([]any)
	if len(mm) != 1 || len(hosts) != 1 || hosts[0] != d {
		return nil, false
	}
	h, _ := handle[0].(map[string]any)
	if h["handler"] != "reverse_proxy" || h["handle_response"] != nil {
		return nil, false
	}
	return h, true
}

// fromProxy is the route to domain d that proxy dials.
func fromProxy(d string, proxy map[string]any) (Route, error) {
	ups, _ := proxy["upstreams"].([]any)
	if len(ups) < 1 || len(ups) > 2 {
		return Route{}, errNotOurs
	}
	var dials []string
	for _, u := range ups {
		um, _ := u.(map[string]any)
		dial, _ := um["dial"].(string)
		if dial == "" {
			return Route{}, errNotOurs
		}
		dials = append(dials, dial)
	}
	rt := Route{Domain: d, Upstream: dials[0]}
	if len(dials) == 2 {
		rt.Fallback = dials[1]
	}
	return rt, nil
}

// isRedirect reports whether r is a domain's redirect to https.
func isRedirect(r any) bool {
	m, _ := r.(map[string]any)
	handle, _ := m["handle"].([]any)
	if len(handle) != 1 {
		return false
	}
	h, _ := handle[0].(map[string]any)
	return h["handler"] == "static_response" && fmt.Sprint(h["status_code"]) == "308"
}

// jsonSame reports whether a and b encode alike: a part of a config as
// CaddyConfig builds it, and as it was decoded from a stored one.
func jsonSame(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// Dials reports whether r sends requests to container.
func (r Route) Dials(container string) bool {
	for _, up := range []string{r.Upstream, r.Fallback} {
		if h, _, err := net.SplitHostPort(up); err == nil && h == container {
			return true
		}
	}
	return false
}

// StoredTailnetRoutes reads back the routes that CaddyTailnetConfig wrote
// in c, a stored sg-caddytailnet, each with its list as the config declares
// it: a tailnet entry's tags and a token's name are the server's, never in
// Caddy's config, so they are not read (the verifier's table the server
// composed holds what decides them). As StoredRoutes, a route is read back
// whole or not at all: written again from what was read, it must be what c
// holds.
func StoredTailnetRoutes(c model.Container) ([]Route, error) {
	i := slices.IndexFunc(c.Files, func(f model.File) bool { return f.Path == CaddyTailnetConfigPath })
	if i < 0 {
		return nil, errors.New("ingress: sg-caddytailnet has no configuration")
	}
	var cfg map[string]any
	if err := decodeNumbers(c.Files[i].Content, &cfg); err != nil {
		return nil, err
	}
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	srv, _ := servers[tailnetServer].(map[string]any)
	if srv == nil {
		return nil, errors.New("ingress: sg-caddytailnet's configuration has no server")
	}
	rs, _ := srv["routes"].([]any)
	logs, _ := srv["logs"].(map[string]any)
	loud, _ := logs["logger_names"].(map[string]any)
	var out []Route
	read := map[string]bool{}
	for i := 0; i < len(rs); {
		d, ok := routeDomain(rs[i])
		if !ok {
			i++
			continue
		}
		j := i + 1
		for j < len(rs) {
			if e, ok := routeDomain(rs[j]); !ok || e != d {
				break
			}
			j++
		}
		if read[d] {
			return nil, fmt.Errorf("ingress: sg-caddytailnet's configuration routes %s in two places", d)
		}
		read[d] = true
		rt, err := readTailnetGroup(d, rs[i:j], loud)
		if err != nil {
			return nil, err
		}
		out = append(out, rt)
		i = j
	}
	return out, nil
}

// readTailnetGroup reads domain d's routes body of sg-caddytailnet's
// configuration: the fixed 403 alone (a closed route), or the verifier's
// subroute and the 403 (tailnetListRoutes).
func readTailnetGroup(d string, body []any, loud map[string]any) (Route, error) {
	if len(body) == 1 && jsonSame(body[0], closedRoute(d)) {
		return Route{Domain: d, Closed: true, Allow: &Allow{RouteID: d, Entries: []AllowRule{{Slot: -1, Tailnet: true}}}}, nil
	}
	if len(body) != 2 || !jsonSame(body[1], closedRoute(d)) {
		return Route{}, errNotOurs
	}
	m, _ := body[0].(map[string]any)
	handle, _ := m["handle"].([]any)
	if len(handle) != 1 {
		return Route{}, errNotOurs
	}
	sub, _ := handle[0].(map[string]any)
	routes, _ := sub["routes"].([]any)
	if sub["handler"] != "subroute" || len(routes) < 2 {
		return Route{}, errNotOurs
	}
	first, _ := routes[0].(map[string]any)
	fh, _ := first["handle"].([]any)
	if len(fh) != 1 {
		return Route{}, errNotOurs
	}
	vars, _ := fh[0].(map[string]any)
	raw, err := json.Marshal(vars[allowVar])
	if err != nil || vars[allowVar] == nil {
		return Route{}, errNotOurs
	}
	var decl allowDecl
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&decl) != nil {
		return Route{}, errNotOurs
	}
	last, _ := routes[len(routes)-1].(map[string]any)
	lh, _ := last["handle"].([]any)
	if len(lh) != 1 {
		return Route{}, errNotOurs
	}
	check, _ := lh[0].(map[string]any)
	ups, _ := check["upstreams"].([]any)
	if len(ups) != 1 {
		return Route{}, errNotOurs
	}
	up, _ := ups[0].(map[string]any)
	verifier, _ := up["dial"].(string)
	hdrs, _ := check["headers"].(map[string]any)
	req, _ := hdrs["request"].(map[string]any)
	set, _ := req["set"].(map[string]any)
	ids, _ := set["Sg-Route"].([]any)
	if len(ids) != 1 {
		return Route{}, errNotOurs
	}
	routeID, _ := ids[0].(string)
	hr, _ := check["handle_response"].([]any)
	if len(hr) == 0 {
		return Route{}, errNotOurs
	}
	ok, _ := hr[0].(map[string]any)
	okRoutes, _ := ok["routes"].([]any)
	if len(okRoutes) != 1 {
		return Route{}, errNotOurs
	}
	okRoute, _ := okRoutes[0].(map[string]any)
	okHandle, _ := okRoute["handle"].([]any)
	if len(okHandle) != 2 {
		return Route{}, errNotOurs
	}
	proxy, _ := okHandle[1].(map[string]any)
	if routeID == "" || verifier == "" || proxy == nil {
		return Route{}, errNotOurs
	}
	rt, err := fromProxy(d, proxy)
	if err != nil {
		return Route{}, err
	}
	_, rt.LogPaths = loud[d]
	if rt.Allow, err = decl.tailnetAllow(routeID); err != nil {
		return Route{}, errNotOurs
	}
	rt.Allow.StripHeaders = stripHeadersOf(proxy, rt.Allow)
	if !rt.Allow.HasTailnet() || !rt.Allow.NeedsVerifier() {
		return Route{}, errNotOurs
	}
	// Written again from what was read, it must be what is stored.
	if !jsonSame(tailnetListRoutes(rt, appProxy(rt), verifier), body) {
		return Route{}, errNotOurs
	}
	return rt, nil
}
