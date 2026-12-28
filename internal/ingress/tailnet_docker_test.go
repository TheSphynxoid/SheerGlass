//go:build docker

// Integration tests of sg-caddytailnet against a real Docker daemon, on the
// rigs of stream_test.go and allow_docker_test.go: a real sg-caddytailnet
// (renamed, on a /29 of its own at its pinned address, on the rig's sg-edge
// to reach the fake verifier and on the app network), with a sender in
// place of sg-tailnet at sg-tailnet's pinned address. The sender is the
// test binary: it writes the PROXY v2 header Serve writes, with the
// tailnet address of the device it plays, then speaks TLS. The real
// sg-tailnet (tailscale/tailscale) is Task 0's spike's and the release
// check's.
package ingress_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const (
	proxyReqArg = "sg-proxy-req" // a request through sg-caddytailnet (proxyReq) as JSON
	tailPeer    = "100.64.0.2"   // a device of the tailnet the fake verifier knows
	tailOther   = "100.64.0.3"   // a device it does not
	tailOutside = "100.64.1.9"   // outside the ips entry's range
	tailRange   = "100.64.0.0/24"
)

func init() {
	if len(os.Args) == 3 && os.Args[1] == proxyReqArg {
		os.Exit(runProxyReq(os.Args[2]))
	}
}

// proxyReq is one request to sg-caddytailnet at Dst: with Src, after a
// PROXY v2 header naming Src as the client; without, none.
type proxyReq struct {
	Src     string      `json:"src,omitempty"`
	Dst     string      `json:"dst"`
	Host    string      `json:"host"`
	Headers [][2]string `json:"headers,omitempty"`
}

func runProxyReq(arg string) int {
	var q proxyReq
	r := allowResp{}
	if err := json.Unmarshal([]byte(arg), &q); err != nil {
		r.Err = err.Error()
	} else {
		r = doProxyReq(q)
	}
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	return 0
}

func doProxyReq(q proxyReq) allowResp {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", q.Dst)
			if err != nil || q.Src == "" {
				return c, err
			}
			if _, err := c.Write(proxyV2(netip.MustParseAddrPort(q.Src), netip.MustParseAddrPort(q.Dst))); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		},
		TLSClientConfig:   &tls.Config{ServerName: q.Host, InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+q.Host+"/echo", nil)
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	for _, h := range q.Headers {
		req.Header[h[0]] = append(req.Header[h[0]], h[1])
	}
	resp, err := (&http.Client{Transport: tr, Timeout: time.Minute}).Do(req)
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return allowResp{Status: resp.StatusCode, Body: string(b)}
}

// proxyV2 is the PROXY protocol v2 header of a TCP over IPv4 connection
// from src to dst, as Serve writes it (ProxyProtocol: 2).
func proxyV2(src, dst netip.AddrPort) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	b = append(b, 0x21, 0x11) // v2 PROXY; TCP over IPv4
	b = binary.BigEndian.AppendUint16(b, 12)
	s, d := src.Addr().As4(), dst.Addr().As4()
	b = append(b, s[:]...)
	b = append(b, d[:]...)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, dst.Port())
}

func (r *rig) tailNet() string   { return "sg-t" + r.id + "-tailedge" }
func (r *rig) tailCaddy() string { return "sg-t" + r.id + "-caddytailnet" }

// sender stands in for sg-tailnet, at its pinned address; otherSender is
// another container on the pair's network, at an address Docker picks.
func (r *rig) sender() string      { return "sg-t" + r.id + "-sender" }
func (r *rig) otherSender() string { return "sg-t" + r.id + "-other" }

// tailSubnet is the pair's /29: 10.250.x.0/29, beside the rig's sg-edge.
func (r *rig) tailSubnet() string {
	return strings.Replace(strings.Replace(r.edgeSubnet, "10.253.", "10.250.", 1), "/24", "/29", 1)
}

func (r *rig) tailAddrs() (tailnet, caddy netip.Addr) {
	r.t.Helper()
	ts, c, err := ingress.TailnetAddresses(r.tailSubnet())
	if err != nil {
		r.t.Fatal(err)
	}
	return ts, c
}

// tailnetAssignment is allowAssignment's (open.example.test on sg-caddy)
// with sg-caddytailnet serving routes (built with NewTailnetAllow), the
// senders, and the fake verifier deciding by table.
func (r *rig) tailnetAssignment(routes []ingress.Route, table fakeVerifierConf) *model.Assignment {
	r.t.Helper()
	a := r.allowAssignment([]ingress.Route{r.route("open.example.test")})
	tb, _ := json.Marshal(table)
	for i := range a.Containers {
		if c := &a.Containers[i]; c.Name == r.verifierName() {
			c.Env = map[string]string{allowVerifierEnv: string(tb)}
			c.ConfigHash = fmt.Sprintf("verifier-tail-%x", len(tb))
		}
	}
	verifier := netip.AddrPortFrom(r.verifierAddr(), verifierPort).String()
	cs, nets, _, err := ingress.TailnetPlatform("default", "dep1", ingress.TailnetEntry{
		AuthKey: "tskey-auth-test", Hostname: "sheerglass-test", Image: busybox, Subnet: r.tailSubnet(), Verifier: verifier,
	}, routes, []string{r.appNet}, "caddy:2")
	if err != nil {
		r.t.Fatal(err)
	}
	tsIP, caddyIP := r.tailAddrs()
	ct := cs[1]
	if ct.Name != ingress.CaddyTailnetName || !slices.Equal(ct.Networks, []string{ingress.TailnetNetwork, ingress.EdgeNetwork, r.appNet}) {
		r.t.Fatalf("sg-caddytailnet is %s on %v", ct.Name, ct.Networks)
	}
	ct.Name = r.tailCaddy()
	ct.Networks = []string{r.tailNet(), r.edgeNet, r.appNet}
	ct.IPv4 = map[string]string{r.tailNet(): caddyIP.String()}
	ct.Mounts = nil // its CA in the container: Caddy writes it as root
	ct.Labels = r.labels("caddytailnet")
	if err := resolve.SetConfigHash(&ct); err != nil {
		r.t.Fatal(err)
	}
	pair := nets[0]
	pair.Name = r.tailNet()
	pair.Labels = r.labels("tailedge")
	binMount := []model.Mount{{Volume: "bin", ContainerPath: binDir, ReadOnly: true}}
	a.Containers = append(a.Containers, ct,
		model.Container{Name: r.sender(), Image: busybox, Cmd: []string{"sleep", "3600"}, Mounts: binMount,
			Networks: []string{r.tailNet()}, IPv4: map[string]string{r.tailNet(): tsIP.String()},
			Labels: r.labels("sender"), ConfigHash: "sender1"},
		model.Container{Name: r.otherSender(), Image: busybox, Cmd: []string{"sleep", "3600"}, Mounts: binMount,
			Networks: []string{r.tailNet()}, Labels: r.labels("other"), ConfigHash: "other1"},
	)
	a.Networks = append(a.Networks, pair)
	return a
}

// startTailnet applies the rig with its routes on the tailnet: tail.example.test for
// the tailnet alone, ips.example.test for the tailnet or a range of it.
// The fake verifier knows tailPeer as a device of the tailnet.
func (r *rig) startTailnet() {
	r.t.Helper()
	route := func(domain string, l ...spec.AllowEntry) ingress.Route {
		a, err := ingress.NewTailnetAllow(domain, l)
		if err != nil || a == nil {
			r.t.Fatalf("%s: %v", domain, err)
		}
		rt := r.route(domain)
		rt.Allow = a
		return rt
	}
	routes := []ingress.Route{
		route("tail.example.test", spec.AllowEntry{Tailnet: true}),
		route("ips.example.test", spec.AllowEntry{Tailnet: true}, spec.AllowEntry{IPs: []string{tailRange}}),
	}
	table := fakeVerifierConf{Routes: map[string][]fakeEntry{
		"tail.example.test": {{Tailnet: true, Peers: []string{tailPeer}}},
		// Its tailnet entry: a device the verifier does not know.
		"ips.example.test": {{Tailnet: true, Peers: []string{"100.64.200.200"}}},
	}}
	r.apply(r.tailnetAssignment(routes, table))
	r.waitServed("open.example.test")
	testwait.For(r.t, "sg-caddytailnet serving ips.example.test", func() bool {
		return r.viaTailnet(r.sender(), tailPeer, "ips.example.test").Status == http.StatusOK
	})
	testwait.For(r.t, "the fake verifier answering", func() bool {
		return r.send(r.clientName, allowReq{URL: fmt.Sprintf("http://%s:%d/seen", r.verifierAddr(), verifierControl)}).Status == http.StatusOK
	})
}

// viaTailnet sends a request for host from container in to
// sg-caddytailnet's pinned address, with a PROXY header naming src as the
// client ("" for none).
func (r *rig) viaTailnet(in, src, host string, headers ...[2]string) allowResp {
	r.t.Helper()
	_, caddyIP := r.tailAddrs()
	q := proxyReq{Dst: netip.AddrPortFrom(caddyIP, 8443).String(), Host: host, Headers: headers}
	if src != "" {
		q.Src = src + ":40000"
	}
	b, _ := json.Marshal(q)
	var out strings.Builder
	if err := r.d.Exec(r.ctx, in, []string{binDir + "/ingress.test", proxyReqArg, string(b)}, &out); err != nil {
		r.t.Fatalf("exec in %s: %v %q", in, err, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var resp allowResp
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &resp); err != nil {
		r.t.Fatalf("bad answer %q: %v", out.String(), err)
	}
	return resp
}

func (r *rig) verifierSeen() []verifierSaw {
	r.t.Helper()
	var seen []verifierSaw
	if err := json.Unmarshal([]byte(r.control("/seen").Body), &seen); err != nil {
		r.t.Fatal(err)
	}
	return seen
}

// A connection without a PROXY header keeps its own address, which is no
// tailnet device's: refused whoever sends it, sg-tailnet's own address
// included. And on any other network sg-caddytailnet joins nothing
// listens.
func TestCaddyTailnetRefusesWithoutProxyHeader(t *testing.T) {
	r := newRig(t)
	r.startTailnet()
	r.control("/reset")
	before := r.count()
	for _, host := range []string{"ips.example.test", "tail.example.test"} {
		if resp := r.viaTailnet(r.sender(), "", host); !isForbidden(resp) {
			t.Errorf("%s from sg-tailnet's address without a header: %+v, want the fixed 403", host, resp)
		}
	}
	// An app's container, at the name Docker gives sg-caddytailnet on the
	// app network: the listener is the pinned address alone.
	resp := r.send(r.upstream, allowReq{URL: "https://" + r.tailCaddy() + ":8443/echo", Host: "ips.example.test"})
	if resp.Err == "" || resp.Status != 0 {
		t.Errorf("from an app's network: %+v, want no connection", resp)
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d refused requests", n-before)
	}
	// The guard refused them: the verifier was never asked.
	if seen := r.verifierSeen(); len(seen) != 0 {
		t.Errorf("the verifier was asked of a request without a header: %+v", seen)
	}
}

// A PROXY header from anybody but sg-tailnet's pinned address closes the
// connection; without one, the sender's own address is refused.
func TestCaddyTailnetRefusesOtherSenders(t *testing.T) {
	r := newRig(t)
	r.startTailnet()
	r.control("/reset")
	before := r.count()
	for _, host := range []string{"ips.example.test", "tail.example.test"} {
		if resp := r.viaTailnet(r.otherSender(), tailPeer, host); resp.Err == "" || resp.Status != 0 {
			t.Errorf("%s with a header from another sender: %+v, want the connection refused", host, resp)
		}
		if resp := r.viaTailnet(r.otherSender(), "", host); !isForbidden(resp) {
			t.Errorf("%s from another sender without a header: %+v, want the fixed 403", host, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d refused requests", n-before)
	}
	// The wrapper and the guard refused them: the verifier was never asked.
	if seen := r.verifierSeen(); len(seen) != 0 {
		t.Errorf("the verifier was asked of another sender's request: %+v", seen)
	}
	if resp := r.viaTailnet(r.sender(), tailPeer, "tail.example.test"); resp.Status != http.StatusOK {
		t.Errorf("the same request through sg-tailnet: %+v, want it admitted", resp)
	}
}

// A tailnet entry is the verifier's: it hears the peer the header named
// (Sg-Peer), and that the request came through the entry, whatever the
// client sends; the app hears none of it, and the peer as the client.
func TestCaddyTailnetPeerReachesTheVerifier(t *testing.T) {
	r := newRig(t)
	r.startTailnet()
	r.control("/reset")
	before := r.count()
	forged := [][2]string{{"Sg-Peer", tailOther}, {"Sg-Via", "other"}, {"X-Forwarded-For", "203.0.113.9"}, {"CF-Connecting-IP", "203.0.113.9"}}
	resp := r.viaTailnet(r.sender(), tailPeer, "tail.example.test", forged...)
	app := saw(t, resp)
	for k := range app.Headers {
		if strings.HasPrefix(strings.ToLower(k), "sg-") || strings.HasPrefix(strings.ToLower(k), "cf-") {
			t.Errorf("the app got %s", k)
		}
	}
	if got := app.Headers.Values("X-Forwarded-For"); !slices.Equal(got, []string{tailPeer}) {
		t.Errorf("the app got X-Forwarded-For %q, want the peer", got)
	}
	seen := r.verifierSeen()
	if len(seen) != 1 {
		t.Fatalf("the verifier saw %d checks, want 1: %+v", len(seen), seen)
	}
	want := http.Header{"Sg-Route": {"tail.example.test"}, "Sg-Via": {"entry"}, "Sg-Client": {tailPeer}, "Sg-Peer": {tailPeer}}
	for k, v := range seen[0].Headers {
		if !slices.Equal(want[k], v) {
			t.Errorf("the verifier got %s: %q", k, v)
		}
	}
	for k, v := range want {
		if !slices.Equal(seen[0].Headers[k], v) {
			t.Errorf("the verifier got %s %q, want %q", k, seen[0].Headers[k], v)
		}
	}
	// A device the verifier does not know is refused, whatever it names.
	if resp := r.viaTailnet(r.sender(), tailOther, "tail.example.test", [2]string{"Sg-Peer", tailPeer}); !isForbidden(resp) {
		t.Errorf("another device: %+v, want the fixed 403", resp)
	}
	if n := r.count(); n != before+1 {
		t.Errorf("the app got %d requests, want 1", n-before)
	}
}

// An ips entry on the tailnet holds for the peer's tailnet address, in
// Caddy, without the verifier; a peer outside its range is the verifier's
// for the tailnet entry beside it, whatever address it claims in a header.
func TestIPsEntryOnTheTailnetMatchesThePeer(t *testing.T) {
	r := newRig(t)
	r.startTailnet()
	r.control("/reset")
	if resp := r.viaTailnet(r.sender(), tailPeer, "ips.example.test"); resp.Status != http.StatusOK {
		t.Fatalf("a peer in the range: %+v, want it admitted", resp)
	}
	if seen := r.verifierSeen(); len(seen) != 0 {
		t.Errorf("the verifier was asked of a peer in the range: %+v", seen)
	}
	before := r.count()
	resp := r.viaTailnet(r.sender(), tailOutside, "ips.example.test",
		[2]string{"X-Forwarded-For", tailPeer}, [2]string{"CF-Connecting-IP", tailPeer}, [2]string{"X-Real-IP", tailPeer})
	if !isForbidden(resp) {
		t.Errorf("a peer outside the range: %+v, want the fixed 403", resp)
	}
	seen := r.verifierSeen()
	if len(seen) != 1 || seen[0].Headers.Get("Sg-Client") != tailOutside || seen[0].Headers.Get("Sg-Peer") != tailOutside {
		t.Errorf("the verifier saw %+v, want one check of %s", seen, tailOutside)
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d refused requests", n-before)
	}
}
