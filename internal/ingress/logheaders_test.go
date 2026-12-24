package ingress

import (
	"encoding/json"
	"testing"
)

// headersKept reports whether log l (a logging.logs entry) can write a
// request header: true unless its encoder is a filter that deletes
// request>headers.
func headersKept(l any) bool {
	enc, _ := l.(map[string]any)["encoder"].(map[string]any)
	fields, _ := enc["fields"].(map[string]any)
	f, _ := fields["request>headers"].(map[string]any)
	return enc["format"] != "filter" || f["filter"] != "delete"
}

// userAgentAppended reports whether routes begin with a route for every
// request that adds the User-Agent to its access log entry, before any
// terminal one.
func userAgentAppended(routes []any) bool {
	for _, r := range routes {
		r := r.(map[string]any)
		if r["terminal"] == true {
			return false
		}
		if _, ok := r["match"]; ok {
			continue
		}
		for _, h := range r["handle"].([]any) {
			h := h.(map[string]any)
			if h["handler"] == "log_append" && h["key"] == "user_agent" && h["value"] == "{http.request.header.User-Agent}" {
				return true
			}
		}
	}
	return false
}

// No access log writes a request's headers (Authorization, Cookie,
// Cf-Access-Jwt-Assertion, an app's own key header), the paths log of
// expose.log_paths neither: each keeps the host, the client's address and
// the User-Agent alone, each a field of its own.
func TestAccessLogsKeepNoRequestHeaders(t *testing.T) {
	routes := []Route{
		{Domain: "quiet.example.test", Upstream: "sg-q-web:80"},
		{Domain: "loud.example.test", Upstream: "sg-l-web:80", LogPaths: true},
	}
	for _, rs := range [][]Route{routes, routes[:1]} {
		b, err := CaddyConfig(rs, edge, false)
		if err != nil {
			t.Fatal(err)
		}
		m := decode(t, b)
		for name, l := range m["logging"].(map[string]any)["logs"].(map[string]any) {
			if headersKept(l) {
				t.Errorf("log %q writes request headers: %v", name, l)
			}
		}
		srv := m["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)
		if !userAgentAppended(srv["routes"].([]any)) {
			raw, _ := json.Marshal(srv["routes"])
			t.Errorf("no route adds the User-Agent to the log of every request: %s", raw)
		}
	}
	for _, dns01 := range []bool{false, true} {
		c, _ := direct(t, dns01)
		cfg := decodeCfg(t, c.Files[0].Content)
		for name, l := range cfg["logging"].(map[string]any)["logs"].(map[string]any) {
			if headersKept(l) {
				t.Errorf("direct log %q writes request headers: %v", name, l)
			}
		}
		for name, s := range servers(t, cfg) {
			if !userAgentAppended(s["routes"].([]any)) {
				t.Errorf("direct server %s: no route adds the User-Agent to every request's log", name)
			}
		}
	}
}
