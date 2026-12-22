package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"slices"
)

// KeepRoutes is Caddy's config conf (CaddyConfig's) with the routes of the
// apps a node holds back as they are live: a domain whose new route dials a
// held container keeps its route of live, the config Caddy runs now, and a
// route of live to a held container that conf no longer has stays. A held
// app is left as it was (runtime/docker), and so is the way to it: its old
// containers keep serving where they did. held reports whether a dialled
// host is a held app's container. The other routes are conf's.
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
	liveByDomain := map[string]map[string]any{}
	var liveOrder []string
	for _, r := range liveRoutes {
		if d, _, ok := proxyRoute(r); ok {
			liveByDomain[d] = r.(map[string]any)
			liveOrder = append(liveOrder, d)
		}
	}
	isHeld := func(dials []string) bool {
		return slices.ContainsFunc(dials, func(dial string) bool {
			host, _, err := net.SplitHostPort(dial)
			return err == nil && held(host)
		})
	}
	seen := map[string]bool{}
	for _, r := range routes {
		d, dials, ok := proxyRoute(r)
		if !ok {
			continue
		}
		seen[d] = true
		if lr, ok := liveByDomain[d]; ok && isHeld(dials) {
			r.(map[string]any)["handle"] = lr["handle"]
		}
	}
	var add []any
	for _, d := range liveOrder {
		if _, dials, _ := proxyRoute(liveByDomain[d]); !seen[d] && isHeld(dials) {
			add = append(add, liveByDomain[d])
		}
	}
	if len(add) > 0 {
		// Before the last route, the 404 for any other host.
		end := len(routes)
		if end > 0 {
			if m, _ := routes[end-1].(map[string]any); m != nil && m["match"] == nil {
				end--
			}
		}
		routes = slices.Insert(routes, end, add...)
		setServerRoutes(cfg, routes)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("ingress: caddy config: %w", err)
	}
	return buf.Bytes(), nil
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
