//go:build docker

// Integration tests of direct mode's app routes against a real Docker
// daemon, on the rigs of stream_test.go and allow_docker_test.go: a real
// sg-caddypublic (renamed, at its pinned address on the rig's sg-edge, no
// host port) serving the app domains over TLS from Caddy's internal issuer
// in place of ACME, handing them to the rig's sg-caddy, which trusts its
// address. A visitor on a network of its own, whose range is neither
// sg-edge's nor Docker's pools nor an app network's, stands in for a
// client on the internet: sg-caddypublic, which joins that network too,
// sees it as the TCP peer, as it sees a client through the box's published
// ports. A client on the box itself (sg-edge's gateway, through a port
// published on the host's loopback) passes no ips entry.
package ingress_test

import (
	"bytes"
	"encoding/json"
	"fmt"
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
func (r *rig) outNet() string      { return "sg-t" + r.id + "-out" }

// outSubnet is the visitor's network's range: 10.251.x.0/24, beside the
// rig's sg-edge (10.253.x.0/24) and app network (10.252.x.0/24).
func (r *rig) outSubnet() string { return strings.Replace(r.edgeSubnet, "10.253.", "10.251.", 1) }

// outAddr is the address .n of the visitor's network.
func (r *rig) outAddr(n byte) netip.Addr {
	b := netip.MustParsePrefix(r.outSubnet()).Addr().As4()
	b[3] = n
	return netip.AddrFrom4(b)
}

// hostPort is the host loopback port sg-caddypublic's 443 is published on.
func (r *rig) hostPort() int { return r.port + 1 }

// edgeGateway is sg-edge's gateway in the rig: Docker's, the first
// address of the range.
func (r *rig) edgeGateway() netip.Addr {
	return netip.MustParsePrefix(r.edgeSubnet).Addr().Next()
}

// publicAddr is sg-caddypublic's pinned address on the rig's sg-edge.
func (r *rig) publicAddr() netip.Addr {
	_, pub, err := ingress.ProxyAddresses(r.edgeSubnet)
	if err != nil {
		r.t.Fatal(err)
	}
	return pub
}

// visitorAddr is the visitor's pinned address on its own network, and
// sgPublicOut sg-caddypublic's there.
func (r *rig) visitorAddr() netip.Addr { return r.outAddr(101) }
func (r *rig) sgPublicOut() netip.Addr { return r.outAddr(4) }

// directAssignment is allowAssignment's with sg-caddy trusting
// sg-caddypublic, sg-caddypublic serving routes' domains (without apps:
// none) and the visitor. Only sg-caddypublic's Reload file depends on
// apps.
func (r *rig) directAssignment(routes []ingress.Route, apps bool) *model.Assignment {
	r.t.Helper()
	a := r.allowAssignment(routes)
	verifier := netip.AddrPortFrom(r.verifierAddr(), verifierPort).String()
	o := ingress.CaddyOptions{EdgeSubnet: r.edgeSubnet, Verifier: verifier,
		BoxRanges: []netip.Prefix{netip.MustParsePrefix(r.appSubnet)}}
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
	pub.Networks = []string{r.edgeNet, r.outNet()}
	pub.IPv4 = map[string]string{r.edgeNet: r.publicAddr().String(), r.outNet(): r.sgPublicOut().String()}
	if r.edgeOnly {
		// As on a box: on sg-edge alone, so that a published port's
		// requests come from sg-edge's gateway.
		pub.Networks = []string{r.edgeNet}
		pub.IPv4 = map[string]string{r.edgeNet: r.publicAddr().String()}
	}
	// Never the host's 80 and 443: 443 on a loopback port of the host
	// alone, where a request comes from sg-edge's gateway.
	pub.Ports = []model.PortBinding{{HostIP: "127.0.0.1", HostPort: r.hostPort(), ContainerPort: 443}}
	pub.Mounts = nil // its certificates in the container: Caddy writes them as root
	pub.Labels = r.labels("public")
	pub.Files[0].Content = r.testIssuer(pub.Files[0].Content)
	if err := resolve.SetConfigHash(&pub); err != nil {
		r.t.Fatal(err)
	}
	a.Containers = append(a.Containers, pub, model.Container{
		Name: r.visitorName(), Image: busybox, Cmd: []string{"sleep", "3600"},
		Mounts:   []model.Mount{{Volume: "bin", ContainerPath: binDir, ReadOnly: true}},
		Networks: []string{r.outNet()}, IPv4: map[string]string{r.outNet(): r.visitorAddr().String()},
		Labels: r.labels("visitor"), ConfigHash: "visitor1",
	})
	a.Networks = append(a.Networks, model.NetworkSpec{Name: r.outNet(), IPv4Subnet: r.outSubnet(), Labels: r.labels("out")})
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
	return allowReq{URL: "https://" + r.sgPublicOut().String() + "/echo", Host: host, Headers: headers}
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
	before := r.running(r.publicName(), r.caddy, r.upstream)
	events := r.apply(r.directAssignment(routes, true))
	for _, ev := range events {
		if (strings.Contains(ev, r.publicName()) || strings.Contains(ev, r.caddy)) && !strings.Contains(ev, "wrote file") {
			t.Errorf("serving app domains touched a Caddy's container: %q", ev)
		}
	}
	r.keptRunning("serving the app domains", before)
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
	plain := allowReq{URL: "http://" + r.sgPublicOut().String() + "/echo?x=1", Host: app, NoFollow: true}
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
	r.keptRunning("taking the app domains away", before)
}

// A list turned on, changed and turned off on an app domain direct mode
// serves: both Caddys reload, and neither they nor the app are recreated
// or restarted. Each step is proven by a request the step before answered
// otherwise: the list on refuses the visitor, which the open route let in.
func TestDirectListOnChangeOffRecreatesNothing(t *testing.T) {
	r := newRig(t)
	const app = "app.example.test"
	own := netip.PrefixFrom(r.visitorAddr(), 32).String()
	other := netip.PrefixFrom(r.outAddr(102), 32).String()
	r.startDirect(r.route(app))
	r.waitDirect(app)
	before := r.running(r.publicName(), r.caddy, r.upstream)
	steps := []struct {
		name          string
		route         ingress.Route
		admit, refuse []allowReq
	}{
		{"on", r.gated(app, spec.AllowEntry{IPs: []string{other}}),
			nil, []allowReq{r.direct(app)}},
		{"widened to the visitor", r.gated(app, spec.AllowEntry{IPs: []string{own}}),
			[]allowReq{r.direct(app)}, nil},
		{"changed", r.gated(app, spec.AllowEntry{IPs: []string{insideRange}}, spec.AllowEntry{Token: "GATE"}),
			[]allowReq{r.direct(app, bearer(gate))}, []allowReq{r.direct(app)}},
		{"off", r.route(app), []allowReq{r.direct(app)}, nil},
	}
	for _, s := range steps {
		events := r.apply(r.directAssignment([]ingress.Route{r.route("open.example.test"), s.route}, true))
		for _, ev := range events {
			if (strings.Contains(ev, r.publicName()) || strings.Contains(ev, r.caddy) || strings.Contains(ev, r.upstream)) && !strings.Contains(ev, "wrote file") {
				t.Errorf("the list %s touched a container: %q", s.name, ev)
			}
		}
		testwait.For(t, "the list "+s.name+" through sg-caddypublic", func() bool {
			for _, q := range s.admit {
				if r.send(r.visitorName(), q).Status != http.StatusOK {
					return false
				}
			}
			for _, q := range s.refuse {
				if !isForbidden(r.send(r.visitorName(), q)) {
					return false
				}
			}
			return true
		})
		r.keptRunning("the list "+s.name, before)
	}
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
	// The stranger, on sg-edge, reaches sg-caddypublic at its address there.
	onEdge := func(q allowReq) allowReq {
		q.URL = "https://" + r.publicAddr().String() + "/echo"
		return q
	}
	refused := map[string]func() allowResp{
		"another address through the hop": func() allowResp { return r.send(r.stranger, onEdge(r.direct("ips.example.test"))) },
		"another address, with the token": func() allowResp {
			return r.send(r.stranger, onEdge(r.direct("and.example.test", bearer(gate))))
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

// A client on the box itself reaches sg-caddypublic through a published
// port from sg-edge's gateway, and sg-caddypublic hands sg-caddy that
// address: it passes no ips entry, not one naming sg-edge's range nor one
// naming half of every address (0.0.0.0/1), and is no entry's client for a
// token with ips; a token alone still holds, and an open route is still
// open. (TestDirectHopKeepsTheClientAddress admits a visitor from outside
// by the same kind of list.)
func TestDirectPeerOnTheBoxPassesNoIPs(t *testing.T) {
	r := newRig(t)
	r.edgeOnly = true
	r.apply(r.directAssignment([]ingress.Route{
		r.route("open.example.test"),
		r.gated("edge.example.test", spec.AllowEntry{IPs: []string{r.edgeSubnet}}),
		r.gated("all.example.test", spec.AllowEntry{IPs: []string{"0.0.0.0/1"}}),
		r.gated("and.example.test", spec.AllowEntry{IPs: []string{"0.0.0.0/1"}, Token: "GATE"}),
		r.gated("token.example.test", spec.AllowEntry{Token: "GATE"}),
	}, true))
	testwait.For(r.t, "the fake verifier answering", func() bool {
		return r.send(r.clientName, allowReq{URL: "http://" + netip.AddrPortFrom(r.verifierAddr(), verifierControl).String() + "/seen"}).Status == http.StatusOK
	})
	local := func(host string, headers ...[2]string) allowResp {
		return doAllowReq(allowReq{URL: fmt.Sprintf("https://127.0.0.1:%d/echo", r.hostPort()), Host: host, Headers: headers})
	}
	var s appSaw
	// Until sg-caddy's own reload it takes sg-caddypublic for the client.
	testwait.For(t, "sg-caddypublic answering on the host's loopback, sg-caddy trusting it", func() bool {
		resp := local("open.example.test")
		return resp.Status == http.StatusOK && json.Unmarshal([]byte(resp.Body), &s) == nil &&
			s.Headers.Get("Cf-Connecting-Ip") != r.publicAddr().String()
	})
	if got := s.Headers.Get("Cf-Connecting-Ip"); got != r.edgeGateway().String() {
		t.Fatalf("a request on the host's loopback came from %q, want sg-edge's gateway %s: this Docker does not stand in for the box", got, r.edgeGateway())
	}
	before := r.count()
	for host, headers := range map[string][][2]string{
		"edge.example.test": nil,
		"all.example.test":  nil,
		"and.example.test":  {bearer(gate)},
	} {
		if resp := local(host, headers...); !isForbidden(resp) {
			t.Errorf("%s from sg-edge's gateway: %+v, want the fixed 403", host, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d requests from the box itself", n-before)
	}
	if resp := local("token.example.test", bearer(gate)); resp.Status != http.StatusOK {
		t.Errorf("a token from the box itself: %+v, want it admitted", resp)
	}
}

// sg-caddypublic routes a request by its Host only as its TLS name: a Host
// that names another domain than the SNI reaches no app; one in upper case
// is the same domain, its list applied; one with a trailing dot reaches no
// app.
func TestDirectHostFormsAtTheHop(t *testing.T) {
	r := newRig(t)
	r.startDirect(
		r.route("app.example.test"),
		r.gated("ips.example.test", spec.AllowEntry{IPs: []string{insideRange}}),
	)
	before := r.count()
	q := r.direct("app.example.test")
	q.SNI = "open.example.test"
	if resp := r.send(r.visitorName(), q); resp.Status == http.StatusOK {
		t.Errorf("Host app, SNI open: %+v, want no app", resp)
	}
	q = r.direct("ips.example.test")
	q.SNI = "open.example.test"
	if resp := r.send(r.visitorName(), q); resp.Status == http.StatusOK {
		t.Errorf("Host ips, SNI open: %+v, want no app", resp)
	}
	q = r.direct("open.example.test")
	q.SNI = "ips.example.test"
	if resp := r.send(r.visitorName(), q); resp.Status == http.StatusOK {
		t.Errorf("Host open, SNI ips: %+v, want no app", resp)
	}
	for _, host := range []string{"app.example.test.", "ips.example.test."} {
		q := r.direct(host)
		q.SNI = strings.TrimSuffix(host, ".")
		if resp := r.send(r.visitorName(), q); resp.Status == http.StatusOK {
			t.Errorf("Host %s: %+v, want no app", host, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d misdirected requests", n-before)
	}
	q = r.direct("APP.EXAMPLE.TEST")
	q.SNI = "app.example.test"
	if resp := r.send(r.visitorName(), q); resp.Status != http.StatusOK {
		t.Errorf("Host in upper case: %+v, want app.example.test's app", resp)
	}
	q = r.direct("IPS.EXAMPLE.TEST")
	q.SNI = "ips.example.test"
	if resp := r.send(r.visitorName(), q); !isForbidden(resp) {
		t.Errorf("Host in upper case on a list: %+v, want the fixed 403", resp)
	}
	if n := r.count(); n != before+1 {
		t.Errorf("the app got %d requests, want 1", n-before)
	}
}
