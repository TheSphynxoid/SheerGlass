package ingress

import "testing"

// headersKept reports whether log l (a logging.logs entry) can write a
// request header: true unless its encoder is a filter that deletes
// request>headers.
func headersKept(l any) bool {
	enc, _ := l.(map[string]any)["encoder"].(map[string]any)
	fields, _ := enc["fields"].(map[string]any)
	f, _ := fields["request>headers"].(map[string]any)
	return enc["format"] != "filter" || f["filter"] != "delete"
}

// No access log writes a request's headers (Authorization, Cookie,
// Cf-Access-Jwt-Assertion, an app's own key header), the paths log of
// expose.log_paths neither: each keeps the host and the client's address
// alone, as fields of their own.
func TestAccessLogsKeepNoRequestHeaders(t *testing.T) {
	routes := []Route{
		{Domain: "quiet.example.test", Upstream: "sg-q-web:80"},
		{Domain: "loud.example.test", Upstream: "sg-l-web:80", LogPaths: true},
	}
	for _, rs := range [][]Route{routes, routes[:1]} {
		b, err := CaddyConfig(rs, CaddyOptions{EdgeSubnet: edge})
		if err != nil {
			t.Fatal(err)
		}
		for name, l := range decode(t, b)["logging"].(map[string]any)["logs"].(map[string]any) {
			if headersKept(l) {
				t.Errorf("log %q writes request headers: %v", name, l)
			}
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
	}
}
