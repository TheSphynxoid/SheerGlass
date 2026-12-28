//go:build docker

// Integration tests of a route to a port of the ingress host (spec.App.Routes)
// in sg-caddy against a real Docker daemon, on the rig of stream_test.go and
// allow_docker_test.go. What listens on the host is busybox's httpd in a
// container of the host's network namespace, bound to sg-edge's gateway
// alone: on a Docker of the host and on Docker Desktop alike, it is where the
// route dials, as the owner's backoffice would be.
package ingress_test

import (
	"fmt"
	"net/http"
	"net/netip"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// hostBody is what the program on the host answers.
const hostBody = "the-backoffice-on-the-host"

// inspectedGateway is the gateway of the rig's sg-edge, as Docker made it (what
// the ingress node's agent reports).
func (r *rig) inspectedGateway() netip.Addr {
	r.t.Helper()
	n, err := r.cli.NetworkInspect(r.ctx, r.edgeNet, client.NetworkInspectOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	for _, c := range n.Network.IPAM.Config {
		if c.Gateway.Is4() {
			return c.Gateway
		}
	}
	r.t.Fatalf("sg-edge %s has no IPv4 gateway", r.edgeNet)
	return netip.Addr{}
}

// listenOnHost starts busybox's httpd in the host's network namespace,
// bound to addr alone, answering hostBody; it carries the rig's label, so
// the rig's cleanup removes it.
func (r *rig) listenOnHost(addr netip.AddrPort) {
	r.t.Helper()
	cmd := fmt.Sprintf("mkdir -p /www && printf %%s %s > /www/index.html && exec httpd -f -p %s -h /www", hostBody, addr)
	c, err := r.cli.ContainerCreate(r.ctx, client.ContainerCreateOptions{Name: "sg-t" + r.id + "-host",
		Config:     &container.Config{Image: busybox, Cmd: []string{"sh", "-c", cmd}, Labels: map[string]string{testLabel: r.id}},
		HostConfig: &container.HostConfig{NetworkMode: "host"}})
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.cli.ContainerStart(r.ctx, c.ID, client.ContainerStartOptions{}); err != nil {
		r.t.Fatal(err)
	}
}

// hostRoute is the route of domain to port of the ingress host, through
// sg-edge's gateway, with list l, as ingress.HostRoutes makes it.
func (r *rig) hostRoute(domain string, port int, l ...spec.AllowEntry) ingress.Route {
	r.t.Helper()
	a := &spec.App{Routes: map[string]spec.HostRoute{"back": {Domain: domain, Port: port, Allow: l}}}
	rs := ingress.HostRoutes(a, r.inspectedGateway())
	if len(rs) != 1 || rs[0].Route.Closed {
		r.t.Fatalf("HostRoutes = %+v", rs)
	}
	return rs[0].Route
}

// atHost is a request to host through sg-caddy for the host program's
// page, with CF-Connecting-IP cf and the headers given.
func (r *rig) atHost(host, cf string, headers ...[2]string) allowReq {
	q := r.to(host, cf, headers...)
	q.URL = "http://" + r.caddy + "/"
	return q
}

// A route reaches what listens on the ingress host at sg-edge's gateway,
// and a route with no gateway known dials nothing: the fixed 403.
func TestRouteReachesTheHostPort(t *testing.T) {
	r := newRig(t)
	r.apply(r.assignment([]ingress.Route{r.route("open.example.test")}))
	r.waitRoute("open.example.test")
	port := r.port + 2
	r.listenOnHost(netip.AddrPortFrom(r.inspectedGateway(), uint16(port)))
	closed := ingress.HostRoutes(&spec.App{Routes: map[string]spec.HostRoute{"x": {Domain: "closed.example.test", Port: port}}}, netip.Addr{})
	before := r.running(r.caddy, r.upstream)
	r.apply(r.assignment([]ingress.Route{r.route("open.example.test"), r.hostRoute("back.example.test", port), closed[0].Route}))
	testwait.For(t, "the route to the host", func() bool {
		resp := r.send(r.clientName, r.atHost("back.example.test", inside))
		return resp.Status == http.StatusOK && resp.Body == hostBody
	})
	if resp := r.send(r.clientName, r.atHost("closed.example.test", inside)); !isForbidden(resp) {
		t.Errorf("a route without a gateway: %+v, want the fixed 403", resp)
	}
	r.keptRunning("routes added", before)
	// Taken away again: a reload, and the host is no longer reached.
	r.apply(r.assignment([]ingress.Route{r.route("open.example.test")}))
	testwait.For(t, "the route to the host taken away", func() bool {
		return r.send(r.clientName, r.atHost("back.example.test", inside)).Body != hostBody
	})
	r.keptRunning("routes removed", before)
}

// A route's list stands in front of the host as a service's does: a request
// no entry admits never reaches it.
func TestRouteAllowRefuses(t *testing.T) {
	r := newRig(t)
	r.apply(r.assignment([]ingress.Route{r.route("open.example.test")}))
	r.waitRoute("open.example.test")
	port := r.port + 2
	r.listenOnHost(netip.AddrPortFrom(r.inspectedGateway(), uint16(port)))
	r.startAllow(
		r.hostRoute("ips.example.test", port, spec.AllowEntry{IPs: []string{insideRange}}),
		r.hostRoute("token.example.test", port, spec.AllowEntry{Token: "GATE"}),
	)
	testwait.For(t, "the listed route to the host", func() bool {
		resp := r.send(r.clientName, r.atHost("ips.example.test", inside))
		return resp.Status == http.StatusOK && resp.Body == hostBody
	})
	refused := map[string]allowReq{
		"ips, outside":            r.atHost("ips.example.test", outside),
		"ips, not from the entry": r.atHost("ips.example.test", inside),
		"token, none":             r.atHost("token.example.test", inside),
		"token, wrong":            r.atHost("token.example.test", inside, bearer(gate+"x")),
	}
	for name, q := range refused {
		in := r.clientName
		if name == "ips, not from the entry" {
			in = r.stranger
		}
		if resp := r.send(in, q); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", name, resp)
		}
	}
	if resp := r.send(r.clientName, r.atHost("token.example.test", outside, bearer(gate))); resp.Status != http.StatusOK || resp.Body != hostBody {
		t.Errorf("token, right: %+v, want the host's answer", resp)
	}
}
