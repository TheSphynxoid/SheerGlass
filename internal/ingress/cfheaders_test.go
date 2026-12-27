package ingress

import (
	"net/http"
	"strings"
	"testing"
)

// caddyDelete deletes from h what a Caddy header operation's delete list
// names, as Caddy does: a name that ends in * is a prefix, one that begins
// with * a suffix, compared without regard to case; any other name is one
// field.
func caddyDelete(h http.Header, names []any) {
	for _, n := range names {
		name := strings.ToLower(n.(string))
		switch {
		case strings.HasSuffix(name, "*"):
			for k := range h {
				if strings.HasPrefix(strings.ToLower(k), name[:len(name)-1]) {
					delete(h, k)
				}
			}
		case strings.HasPrefix(name, "*"):
			for k := range h {
				if strings.HasSuffix(strings.ToLower(k), name[1:]) {
					delete(h, k)
				}
			}
		default:
			h.Del(name)
		}
	}
}

// sentHeaders is what a client sends: every header Cloudflare sets or may
// set, the same names written with _ (which some app servers read as the
// header with -), and one of the app's own.
func sentHeaders() http.Header {
	h := http.Header{}
	for _, k := range []string{"CF-Connecting-IP", "Cf-Access-Authenticated-User-Email", "Cf-Access-Jwt-Assertion",
		"Cf-Client-Cert-Sha256", "Cf-Client-Cert-Presented", "Cf-Bot-Score", "Cf-Ew-Via", "Cf-Some-Later-Header",
		"cf_access_authenticated_user_email", "CF_CONNECTING_IP", "x_forwarded_for", "X_Real_IP", "True_Client_IP",
		"x_forwarded_proto", "X-App-Header"} {
		h.Set(k, "forged")
	}
	return h
}

// underscored reports whether k is a header name written with _ in place of -.
func underscored(k string) bool { return strings.Contains(k, "_") }

// A request from a peer other than cloudflared reaches the upstream with
// no Cloudflare header at all, whatever its name after Cf-; one from
// cloudflared keeps them. No request keeps a Cloudflare or client-address
// header written with _ for -. The app's own headers pass.
func TestEveryCloudflareHeaderOnlyFromCloudflared(t *testing.T) {
	b, err := CaddyConfig([]Route{{Domain: "a.example.test", Upstream: "sg-a-web:80"}}, CaddyOptions{EdgeSubnet: edge})
	if err != nil {
		t.Fatal(err)
	}
	routes := decode(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)["routes"].([]any)
	stranger := routes[0].(map[string]any)["handle"].([]any)[0].(map[string]any)["request"].(map[string]any)["delete"].([]any)
	var proxy []any
	for _, r := range routes {
		for _, h := range r.(map[string]any)["handle"].([]any) {
			if h := h.(map[string]any); h["handler"] == "reverse_proxy" {
				proxy = h["headers"].(map[string]any)["request"].(map[string]any)["delete"].([]any)
			}
		}
	}
	if proxy == nil {
		t.Fatal("no proxy route")
	}

	h := sentHeaders()
	caddyDelete(h, stranger)
	caddyDelete(h, proxy)
	for k := range h {
		if k != "X-App-Header" {
			t.Errorf("from another peer, %s reaches the upstream", k)
		}
	}
	if h.Get("X-App-Header") == "" {
		t.Error("the app's own header was deleted")
	}

	h = sentHeaders()
	caddyDelete(h, proxy)
	for k := range sentHeaders() {
		_, kept := h[k]
		if underscored(k) && kept {
			t.Errorf("from cloudflared, %s reaches the upstream", k)
		}
		if !underscored(k) && !kept {
			t.Errorf("from cloudflared, %s was deleted", k)
		}
	}
}

// Direct mode has no Cloudflare in front: every Cloudflare header, by any
// name, and every client-address header written with _ is deleted.
func TestDirectDeletesEveryCloudflareHeader(t *testing.T) {
	c, _ := direct(t, false)
	cfg := decodeCfg(t, c.Files[0].Content)
	var proxy []any
	for _, r := range servers(t, cfg)["sheerglass-https"]["routes"].([]any) {
		for _, h := range r.(map[string]any)["handle"].([]any) {
			if h := h.(map[string]any); h["handler"] == "reverse_proxy" {
				proxy = h["headers"].(map[string]any)["request"].(map[string]any)["delete"].([]any)
			}
		}
	}
	h := sentHeaders()
	caddyDelete(h, proxy)
	for k := range h {
		if k != "X-App-Header" {
			t.Errorf("%s reaches the public listener", k)
		}
	}
}

// Through direct mode's hop a client's Cloudflare headers, by any name,
// never reach an app: sg-caddypublic deletes them all and sets only
// CF-Connecting-IP, from the TCP peer; sg-caddy, which trusts the hop as
// it trusts cloudflared, keeps that one and the app's own headers.
func TestDirectHopCarriesNoClientCloudflareHeader(t *testing.T) {
	c, _ := direct(t, false, directApps...)
	var del []any
	var set map[string]any
	for _, r := range servers(t, decodeCfg(t, c.Files[0].Content))["sheerglass-https"]["routes"].([]any)[1:2] {
		handle := r.(map[string]any)["handle"].([]any)
		del = handle[0].(map[string]any)["request"].(map[string]any)["delete"].([]any)
		set = handle[1].(map[string]any)["headers"].(map[string]any)["request"].(map[string]any)["set"].(map[string]any)
	}
	h := sentHeaders()
	caddyDelete(h, del)
	for k, v := range set {
		h.Set(k, v.([]any)[0].(string))
	}
	o := allowOptions()
	_, o.DirectProxy, _ = ProxyAddresses(o.EdgeSubnet)
	b, err := CaddyConfig([]Route{{Domain: directApps[0], Upstream: "sg-a-web:80"}}, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range decode(t, b)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[serverName].(map[string]any)["routes"].([]any) {
		for _, x := range r.(map[string]any)["handle"].([]any) {
			if x := x.(map[string]any); x["handler"] == "reverse_proxy" {
				caddyDelete(h, x["headers"].(map[string]any)["request"].(map[string]any)["delete"].([]any))
			}
		}
	}
	for k := range h {
		switch k {
		case "X-App-Header", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto":
		case "Cf-Connecting-Ip":
			if h.Get(k) != "{http.vars.client_ip}" {
				t.Errorf("CF-Connecting-IP = %q, want sg-caddypublic's client address", h.Get(k))
			}
		default:
			t.Errorf("%s reaches the app through the hop", k)
		}
	}
	if h.Get("X-App-Header") != "forged" || h.Get("Cf-Connecting-Ip") == "" {
		t.Errorf("headers = %v", h)
	}
}
