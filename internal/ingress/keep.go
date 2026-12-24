package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
)

// KeepRoutes is Caddy's config conf (CaddyConfig's) with the routes of the
// apps a node holds back as they are live: a domain whose new route dials a
// held container keeps all it has in live, the config Caddy runs now (its
// route, its redirect to https, whether its paths are logged), and a
// domain of live routed to a held container that conf no longer has stays
// so. A held app is left as it was (runtime/docker), and so is the way to
// it: its old containers keep serving where they did. held reports whether
// a dialled host is a held app's container. The other routes are conf's.
func KeepRoutes(conf, live []byte, held func(host string) bool) ([]byte, error) {
	var cfg, old map[string]any
	if err := decodeNumbers(conf, &cfg); err != nil {
		return nil, fmt.Errorf("ingress: caddy config: %w", err)
	}
	if err := decodeNumbers(live, &old); err != nil {
		return nil, fmt.Errorf("ingress: live caddy config: %w", err)
	}
	routes, ok := serverRoutes(cfg)
	if !ok {
		return nil, fmt.Errorf("ingress: caddy config has no routes")
	}
	liveRoutes, _ := serverRoutes(old)
	isHeld := func(dials []string) bool {
		return slices.ContainsFunc(dials, func(dial string) bool {
			host, _, err := net.SplitHostPort(dial)
			return err == nil && held(host)
		})
	}
	// Each domain's routes in live, in order, and those to a held app.
	liveBy := map[string][]any{}
	var liveOrder []string
	liveHeld := map[string]bool{}
	for _, r := range liveRoutes {
		d, ok := routeDomain(r)
		if !ok {
			continue
		}
		if liveBy[d] == nil {
			liveOrder = append(liveOrder, d)
		}
		liveBy[d] = append(liveBy[d], r)
		if _, dials, ok := proxyRoute(r); ok && isHeld(dials) {
			liveHeld[d] = true
		}
	}
	// The domains of conf whose route dials a held app, kept as live has
	// them where live has them at all.
	inConf := map[string]bool{}
	keep := map[string]bool{}
	for _, r := range routes {
		d, ok := routeDomain(r)
		if !ok {
			continue
		}
		inConf[d] = true
		if _, dials, ok := proxyRoute(r); ok && isHeld(dials) && liveBy[d] != nil {
			keep[d] = true
		}
	}
	var added []string
	for _, d := range liveOrder {
		if !inConf[d] && liveHeld[d] {
			added = append(added, d)
		}
	}
	if len(keep) == 0 && len(added) == 0 {
		return conf, nil
	}
	out := make([]any, 0, len(routes))
	put := map[string]bool{}
	for _, r := range routes {
		d, ok := routeDomain(r)
		if ok && keep[d] {
			if !put[d] {
				out = append(out, liveBy[d]...)
				put[d] = true
			}
			continue
		}
		out = append(out, r)
	}
	var extra []any
	for _, d := range added {
		extra = append(extra, liveBy[d]...)
	}
	// Before the last route, the 404 for any other host.
	end := len(out)
	if end > 0 {
		if m, _ := out[end-1].(map[string]any); m != nil && m["match"] == nil {
			end--
		}
	}
	out = slices.Insert(out, end, extra...)
	setServerRoutes(cfg, out)
	// Whether each kept domain's paths are logged, as live has it.
	loud, _ := serverLoggers(cfg)
	liveLoud, _ := serverLoggers(old)
	for _, d := range append(slices.Sorted(maps.Keys(keep)), added...) {
		if v, ok := liveLoud[d]; ok {
			loud[d] = v
		} else {
			delete(loud, d)
		}
	}
	setServerLoggers(cfg, old, loud)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("ingress: caddy config: %w", err)
	}
	return buf.Bytes(), nil
}

// routeDomain is the one host every matcher of route r names, when it
// names one: a domain's route or its redirect to https.
func routeDomain(r any) (string, bool) {
	m, _ := r.(map[string]any)
	match, _ := m["match"].([]any)
	if len(match) == 0 {
		return "", false
	}
	var d string
	for _, x := range match {
		mm, _ := x.(map[string]any)
		hosts, _ := mm["host"].([]any)
		if len(hosts) != 1 {
			return "", false
		}
		h, _ := hosts[0].(string)
		if h == "" || d != "" && h != d {
			return "", false
		}
		d = h
	}
	return d, true
}

// serverLoggers is the server's logger_names of a decoded config: the
// domains whose paths are logged.
func serverLoggers(cfg map[string]any) (map[string]any, bool) {
	logs, _ := server(cfg)["logs"].(map[string]any)
	names, ok := logs["logger_names"].(map[string]any)
	if names == nil {
		names = map[string]any{}
	}
	return names, ok
}

// setServerLoggers sets the server's logger_names to loud, and, when some
// domain's paths are logged and cfg has no log for them, takes live's.
func setServerLoggers(cfg, live map[string]any, loud map[string]any) {
	s := server(cfg)
	logs, _ := s["logs"].(map[string]any)
	if logs == nil {
		logs = map[string]any{}
		s["logs"] = logs
	}
	if len(loud) == 0 {
		delete(logs, "logger_names")
		return
	}
	logs["logger_names"] = loud
	logging, _ := cfg["logging"].(map[string]any)
	sinks, _ := logging["logs"].(map[string]any)
	if sinks == nil || sinks[pathsLog] != nil {
		return
	}
	liveLogging, _ := live["logging"].(map[string]any)
	liveSinks, _ := liveLogging["logs"].(map[string]any)
	if liveSinks[pathsLog] == nil {
		return
	}
	sinks[pathsLog] = liveSinks[pathsLog]
	if def, _ := sinks["default"].(map[string]any); def != nil {
		if ldef, _ := liveSinks["default"].(map[string]any); ldef != nil && ldef["exclude"] != nil {
			def["exclude"] = ldef["exclude"]
		}
	}
}

func decodeNumbers(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

// server is the sheerglass server of a decoded config.
func server(cfg map[string]any) map[string]any {
	apps, _ := cfg["apps"].(map[string]any)
	http, _ := apps["http"].(map[string]any)
	servers, _ := http["servers"].(map[string]any)
	s, _ := servers[serverName].(map[string]any)
	return s
}

func serverRoutes(cfg map[string]any) ([]any, bool) {
	s := server(cfg)
	rs, ok := s["routes"].([]any)
	return rs, ok
}

func setServerRoutes(cfg map[string]any, routes []any) { server(cfg)["routes"] = routes }

// proxyRoute is r's domain and the upstreams it dials, when r is a domain's
// route to its upstreams.
func proxyRoute(r any) (domain string, dials []string, ok bool) {
	m, _ := r.(map[string]any)
	match, _ := m["match"].([]any)
	if len(match) != 1 {
		return "", nil, false
	}
	mm, _ := match[0].(map[string]any)
	hosts, _ := mm["host"].([]any)
	if len(mm) != 1 || len(hosts) != 1 {
		return "", nil, false
	}
	domain, _ = hosts[0].(string)
	handle, _ := m["handle"].([]any)
	if len(handle) != 1 {
		return "", nil, false
	}
	h, _ := handle[0].(map[string]any)
	if h["handler"] != "reverse_proxy" {
		return "", nil, false
	}
	ups, _ := h["upstreams"].([]any)
	for _, u := range ups {
		um, _ := u.(map[string]any)
		if d, _ := um["dial"].(string); d != "" {
			dials = append(dials, d)
		}
	}
	return domain, dials, domain != ""
}
