//go:build docker

// Integration tests of direct mode's app routes against a real Docker
// daemon, on the rigs of stream_test.go and allow_docker_test.go: a real
// sg-caddypublic (renamed, at its pinned address on the rig's sg-edge, no
// host port) serving the app domains over TLS from Caddy's internal issuer
// in place of ACME, handing them to the rig's sg-caddy, which trusts its
// address. A visitor on sg-edge at a pinned address no proxy has stands in
// for a client on the internet: sg-caddypublic sees it as the TCP peer, as
// it sees a client through the box's published ports.
package ingress_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// directPanel is the public hostname of the rig's sg-caddypublic.
const directPanel = "panel.example.test"

func (r *rig) publicName() string  { return "sg-t" + r.id + "-public" }
func (r *rig) visitorName() string { return "sg-t" + r.id + "-visitor" }

// publicAddr is sg-caddypublic's pinned address on the rig's sg-edge.
func (r *rig) publicAddr() netip.Addr {
	_, pub, err := ingress.ProxyAddresses(r.edgeSubnet)
	if err != nil {
		r.t.Fatal(err)
	}
	return pub
}

// visitorAddr is the visitor's pinned address: in the lower half of the
// rig's sg-edge, which Docker never allocates, and no proxy's.
func (r *rig) visitorAddr() netip.Addr {
	b := netip.MustParsePrefix(r.edgeSubnet).Addr().As4()
	b[3] = 101
	return netip.AddrFrom4(b)
}

// directAssignment is allowAssignment's with sg-caddy trusting
// sg-caddypublic, sg-caddypublic serving routes' domains (without apps:
// none) and the visitor. Only sg-caddypublic's Reload file depends on
// apps.
func (r *rig) directAssignment(routes []ingress.Route, apps bool) *model.Assignment {
	r.t.Helper()
	a := r.allowAssignment(routes)
	verifier := netip.AddrPortFrom(r.verifierAddr(), verifierPort).String()
	o := ingress.CaddyOptions{EdgeSubnet: r.edgeSubnet, Verifier: verifier}
	var domains []string
	if apps {
		o.DirectProxy = r.publicAddr()
		for _, rt := range routes {
			domains = append(domains, rt.Domain)
		}
		slices.Sort(domains)
	}
	conf, err := ingress.CaddyConfig(routes, o)
	if err != nil {
		r.t.Fatal(err)
	}
	for i := range a.Containers {
		if c := &a.Containers[i]; c.Name == r.caddy {
			c.Files[0].Content = conf
			if err := resolve.SetConfigHash(c); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	ic := config.IngressConf{EdgeSubnet: r.edgeSubnet, LocalPort: r.port, CaddyImage: "caddy:2"}
	pub, _, err := ingress.DirectPlatform(ic, "default", "dep1", ingress.DirectEntry{
		// The public listener's stand-in: sg-caddy, which answers the
		// hostname 404 (no route of its own).
		Hostname: directPanel, Listen: r.caddy + ":80", Apps: domains,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	pub.Name = r.publicName()
	pub.Networks = []string{r.edgeNet}
	pub.IPv4 = map[string]string{r.edgeNet: r.publicAddr().String()}
	pub.Ports = nil  // never the host's 80 and 443
	pub.Mounts = nil // its certificates in the container: Caddy writes them as root
	pub.Labels = r.labels("public")
	pub.Files[0].Content = r.testIssuer(pub.Files[0].Content)
	if err := resolve.SetConfigHash(&pub); err != nil {
		r.t.Fatal(err)
	}
	a.Containers = append(a.Containers, pub, model.Container{
		Name: r.visitorName(), Image: busybox, Cmd: []string{"sleep", "3600"},
		Mounts:   []model.Mount{{Volume: "bin", ContainerPath: binDir, ReadOnly: true}},
		Networks: []string{r.edgeNet}, IPv4: map[string]string{r.edgeNet: r.visitorAddr().String()},
		Labels: r.labels("visitor"), ConfigHash: "visitor1",
	})
	return a
}

// testIssuer is sg-caddypublic's config b for the rig: sg-caddy under the
// rig's name, and every certificate from Caddy's internal issuer (no ACME
// in a test), whose root it does not try to install.
func (r *rig) testIssuer(b []byte) []byte {
	r.t.Helper()
	b = bytes.ReplaceAll(b, []byte(`"dial": "`+ingress.CaddyName+`:80"`), []byte(`"dial": "`+r.caddy+`:80"`))
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		r.t.Fatal(err)
	}
	apps := cfg["apps"].(map[string]any)
	apps["tls"] = map[string]any{"automation": map[string]any{"policies": []any{
		map[string]any{"issuers": []any{map[string]any{"module": "internal"}}},
	}}}
	apps["pki"] = map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}}
	out, err := json.Marshal(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}

// startDirect applies routes, open.example.test first, served by
// sg-caddypublic, and waits until it serves open.example.test to the
// visitor and the fake verifier answers.
func (r *rig) startDirect(routes ...ingress.Route) []ingress.Route {
	r.t.Helper()
	routes = append([]ingress.Route{r.route("open.example.test")}, routes...)
	r.apply(r.directAssignment(routes, true))
	r.waitDirect("open.example.test")
	testwait.For(r.t, "the fake verifier answering", func() bool {
		return r.send(r.clientName, allowReq{URL: "http://" + netip.AddrPortFrom(r.verifierAddr(), verifierControl).String() + "/seen"}).Status == http.StatusOK
	})
	return routes
}

func (r *rig) waitDirect(host string) {
	r.t.Helper()
	testwait.For(r.t, host+" served by sg-caddypublic", func() bool {
		return r.send(r.visitorName(), r.direct(host)).Status == http.StatusOK
	})
}

// direct is a request to host through sg-caddypublic over TLS, with the
// headers given.
func (r *rig) direct(host string, headers ...[2]string) allowReq {
	return allowReq{URL: "https://" + r.publicAddr().String() + "/echo", Host: host, Headers: headers}
}

// saw is what the app echoed of an admitted request.
func saw(t *testing.T, resp allowResp) appSaw {
	t.Helper()
	var s appSaw
	if resp.Status != http.StatusOK || json.Unmarshal([]byte(resp.Body), &s) != nil {
		t.Fatalf("not admitted: %+v", resp)
	}
	return s
}

// An app domain is served by sg-caddypublic over TLS, with its own
// certificate, and handed to sg-caddy, which routes it to its app with the
// visitor's address and https; :80 redirects it to https; a host it does
// not serve gets no answer. Adding the app domains reloads both Caddys and
// recreates neither.
func TestDirectAppRouteReachesTheApp(t *testing.T) {
	r := newRig(t)
	const app = "app.example.test"
	routes := []ingress.Route{r.route("open.example.test"), r.route(app)}
	r.apply(r.directAssignment(routes, false))
	r.waitServed(app) // through sg-caddy from cloudflared's slot
	testwait.For(t, "sg-caddypublic serving its hostname", func() bool {
		return r.send(r.visitorName(), r.direct(directPanel)).Status == http.StatusNotFound
	})
	events := r.apply(r.directAssignment(routes, true))
	for _, ev := range events {
		if (strings.Contains(ev, r.publicName()) || strings.Contains(ev, r.caddy)) && !strings.Contains(ev, "wrote file") {
			t.Errorf("serving app domains touched a Caddy's container: %q", ev)
		}
	}
	r.waitDirect(app)
	// The two Caddys reload apart: until sg-caddy's own reload, it takes
	// sg-caddypublic for the client (and an ips entry admits nobody).
	testwait.For(t, "sg-caddy trusting sg-caddypublic", func() bool {
		var s appSaw
		resp := r.send(r.visitorName(), r.direct(app))
		return json.Unmarshal([]byte(resp.Body), &s) == nil && s.Headers.Get("Cf-Connecting-Ip") == r.visitorAddr().String()
	})

	resp := r.send(r.visitorName(), r.direct(app,
		[2]string{"CF-Connecting-IP", outside}, [2]string{"X-Forwarded-Proto", "http"}, [2]string{"Cf-Visitor", `{"scheme":"http"}`}))
	if !slices.Equal(resp.Names, []string{app}) {
		t.Errorf("certificate names %v, want %s alone", resp.Names, app)
	}
	s := saw(t, resp)
	v := r.visitorAddr().String()
	for h, want := range map[string]string{"Cf-Connecting-Ip": v, "X-Forwarded-For": v, "X-Real-Ip": v, "X-Forwarded-Proto": "https"} {
		if got := s.Headers.Values(h); len(got) != 1 || got[0] != want {
			t.Errorf("the app got %s %q, want %s", h, got, want)
		}
	}
	if got := s.Headers.Values("Cf-Visitor"); len(got) != 0 {
		t.Errorf("a visitor's Cf-Visitor reached the app: %q", got)
	}
	// The public hostname still goes to its own upstream, with its own
	// certificate.
	testwait.For(t, "the public hostname answered by its stand-in, with its own certificate", func() bool {
		resp := r.send(r.visitorName(), r.direct(directPanel))
		return resp.Status == http.StatusNotFound && slices.Equal(resp.Names, []string{directPanel})
	})
	plain := allowReq{URL: "http://" + r.publicAddr().String() + "/echo?x=1", Host: app, NoFollow: true}
	if resp := r.send(r.visitorName(), plain); resp.Status != http.StatusPermanentRedirect || resp.Location != "https://"+app+"/echo?x=1" {
		t.Errorf(":80: %+v, want a 308 to https", resp)
	}
	if resp := r.send(r.visitorName(), r.direct("nobody.example.test")); resp.Status == http.StatusOK {
		t.Errorf("a host sg-caddypublic does not serve: %+v", resp)
	}
	// Taken away again: a reload, and the domain is no longer served.
	events = r.apply(r.directAssignment(routes, false))
	for _, ev := range events {
		if (strings.Contains(ev, r.publicName()) || strings.Contains(ev, r.caddy)) && !strings.Contains(ev, "wrote file") {
			t.Errorf("taking app domains away touched a Caddy's container: %q", ev)
		}
	}
	testwait.For(t, app+" no longer served by sg-caddypublic", func() bool {
		return r.send(r.visitorName(), r.direct(app)).Status != http.StatusOK
	})
}

// Through the hop, an ips entry admits by the visitor's own address (the
// TCP peer sg-caddypublic saw), and so does the verifier's ips with a
// token; the same address from elsewhere passes nothing.
func TestDirectHopKeepsTheClientAddress(t *testing.T) {
	r := newRig(t)
	own := netip.PrefixFrom(r.visitorAddr(), 32).String()
	r.startDirect(
		r.gated("ips.example.test", spec.AllowEntry{IPs: []string{own}}),
		r.gated("and.example.test", spec.AllowEntry{IPs: []string{own}, Token: "GATE"}),
	)
	before := r.count()
	if resp := r.send(r.visitorName(), r.direct("ips.example.test")); resp.Status != http.StatusOK {
		t.Errorf("ips through the hop: %+v, want it admitted", resp)
	}
	if resp := r.send(r.visitorName(), r.direct("and.example.test", bearer(gate))); resp.Status != http.StatusOK {
		t.Errorf("ips and a token through the hop: %+v, want it admitted", resp)
	}
	refused := map[string]func() allowResp{
		"another address through the hop": func() allowResp { return r.send(r.stranger, r.direct("ips.example.test")) },
		"another address, with the token": func() allowResp { return r.send(r.stranger, r.direct("and.example.test", bearer(gate))) },
		"the visitor straight to sg-caddy": func() allowResp {
			return r.send(r.visitorName(), r.to("ips.example.test", r.visitorAddr().String()))
		},
	}
	for name, send := range refused {
		if resp := send(); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", name, resp)
		}
	}
	// A visitor that names the hop's own address is still its own address.
	s := saw(t, r.send(r.visitorName(), r.direct("ips.example.test", [2]string{"CF-Connecting-IP", r.publicAddr().String()})))
	if got := s.Headers.Values("Cf-Connecting-Ip"); len(got) != 1 || got[0] != r.visitorAddr().String() {
		t.Errorf("naming the hop's address: the app got CF-Connecting-IP %q, want the visitor's", got)
	}
	if n := r.count(); n != before+3 {
		t.Errorf("the app got %d requests, want 3", n-before)
	}
}

// Whatever client-address header a visitor sends sg-caddypublic, the
// address an ips entry is matched against is its TCP peer.
func TestForgedConnectingIPToDirectIgnored(t *testing.T) {
	r := newRig(t)
	r.startDirect(r.gated("ips.example.test", spec.AllowEntry{IPs: []string{insideRange}}))
	forged := [][2]string{
		{"CF-Connecting-IP", inside}, {"X-Forwarded-For", inside}, {"X-Real-IP", inside}, {"True-Client-IP", inside},
		{"Forwarded", "for=" + inside}, {"X-Client-IP", inside}, {"cf_connecting_ip", inside}, {"Cf-Connecting-Ip", inside},
	}
	before := r.count()
	if resp := r.send(r.visitorName(), r.direct("ips.example.test", forged...)); !isForbidden(resp) {
		t.Errorf("forged headers: %+v, want the fixed 403", resp)
	}
	for _, h := range forged {
		if resp := r.send(r.visitorName(), r.direct("ips.example.test", h)); !isForbidden(resp) {
			t.Errorf("forged %s: %+v, want the fixed 403", h[0], resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d forged requests", n-before)
	}
	s := saw(t, r.send(r.visitorName(), r.direct("open.example.test", forged...)))
	if got := s.Headers.Values("Cf-Connecting-Ip"); len(got) != 1 || got[0] != r.visitorAddr().String() {
		t.Errorf("the app got CF-Connecting-IP %q, want the visitor's %s", got, r.visitorAddr())
	}
	for _, h := range []string{"True-Client-Ip", "Forwarded", "X-Client-Ip"} {
		if got := s.Headers.Values(h); len(got) != 0 {
			t.Errorf("a forged %s reached the app: %q", h, got)
		}
	}
}

// What a list refuses through the hop never reaches the app, and is the
// fixed 403; a closed route too. What it admits does.
func TestDirectRefusedNeverReachesTheApp(t *testing.T) {
	r := newRig(t)
	own := netip.PrefixFrom(r.visitorAddr(), 32).String()
	r.startDirect(
		r.gated("ips.example.test", spec.AllowEntry{IPs: []string{insideRange}}),
		r.gated("token.example.test", spec.AllowEntry{Token: "GATE"}),
		r.gated("header.example.test", spec.AllowEntry{Token: "GATE", Header: "X-Gate"}),
		r.gated("and.example.test", spec.AllowEntry{IPs: []string{insideRange}, Token: "GATE"}),
		r.gated("mine.example.test", spec.AllowEntry{IPs: []string{own}}),
		ingress.Route{Domain: "closed.example.test", Closed: true},
	)
	refused := map[string]allowReq{
		"ips, outside":              r.direct("ips.example.test"),
		"token, none":               r.direct("token.example.test"),
		"token, wrong":              r.direct("token.example.test", bearer(gate+"x")),
		"token, in the query":       {URL: r.direct("").URL + "?token=" + gate, Host: "token.example.test"},
		"header, in Authorization":  r.direct("header.example.test", bearer(gate)),
		"and, token right, outside": r.direct("and.example.test", bearer(gate)),
		"closed":                    r.direct("closed.example.test", bearer(gate)),
	}
	before := r.count()
	for name, q := range refused {
		if resp := r.send(r.visitorName(), q); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", name, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d refused requests", n-before)
	}
	admitted := map[string]allowReq{
		"token":  r.direct("token.example.test", bearer(gate)),
		"header": r.direct("header.example.test", [2]string{"X-Gate", gate}),
		"mine":   r.direct("mine.example.test"),
	}
	for name, q := range admitted {
		if resp := r.send(r.visitorName(), q); resp.Status != http.StatusOK {
			t.Errorf("%s: %+v, want it admitted", name, resp)
		}
	}
	if n := r.count(); n != before+len(admitted) {
		t.Errorf("the app got %d requests, want %d", n-before, len(admitted))
	}
}
