//go:build docker

// Integration tests of sg-caddytailnet against a real Docker daemon, on the
// rigs of stream_test.go and allow_docker_test.go: a real sg-caddytailnet
// (renamed) in the network namespace of a busybox standing in for
// sg-tailnet, made as TailnetPlatform makes sg-tailnet (on the rig's
// sg-edge, its gateway, and the app network, forwarding off). Serve is the
// test binary run in that namespace: it dials 127.0.0.2:8443 from
// 127.0.0.1 and writes the PROXY v2 header Serve writes, with the tailnet
// address of the device it plays, then speaks TLS. The real sg-tailnet,
// with a tailnet of Headscale's, is tailnet_peer_docker_test.go's.
package ingress_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const (
	proxyReqArg = "sg-proxy-req" // a request through sg-caddytailnet (proxyReq) as JSON
	dialArg     = "sg-dial"      // TCP connections to the addresses given (dialReq) as JSON
	udpRecvArg  = "sg-udp-recv"  // print each datagram to the port given
	udpSendArg  = "sg-udp-send"  // send a datagram to an address
	udpProbeArg = "sg-udp-probe" // a datagram to each address (dialReq), and which answered
	tailPeer    = "100.64.0.2"   // a device of the tailnet the fake verifier knows
	tailOther   = "100.64.0.3"   // a device it does not
	tailOutside = "100.64.1.9"   // outside the ips entry's range
	tailRange   = "100.64.0.0/24"
)

func init() {
	if len(os.Args) == 3 && os.Args[1] == proxyReqArg {
		os.Exit(runProxyReq(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == dialArg {
		os.Exit(runDial(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == udpRecvArg {
		os.Exit(runUDPRecv(os.Args[2]))
	}
	if len(os.Args) == 4 && os.Args[1] == udpSendArg {
		os.Exit(runUDPSend(os.Args[2], os.Args[3]))
	}
	if len(os.Args) == 3 && os.Args[1] == udpProbeArg {
		os.Exit(runUDPProbe(os.Args[2]))
	}
}

// dialReq is a TCP connection to each of To, at once, from From (a local
// address, "" for the kernel's choice), each bounded by dialBound.
type dialReq struct {
	To   []string `json:"to"`
	From string   `json:"from,omitempty"`
}

// dialBound bounds a connection: one that is dropped on its way never
// answers. One that is made is made at once, well within it.
const dialBound = 5 * time.Second

// runDial prints, as JSON, each address of the request and whether a
// connection to it was made.
func runDial(arg string) int {
	var q dialReq
	if err := json.Unmarshal([]byte(arg), &q); err != nil {
		fmt.Println(err)
		return 1
	}
	out := make(map[string]bool, len(q.To))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, to := range q.To {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: dialBound}
			if q.From != "" {
				d.LocalAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort(q.From))
			}
			c, err := d.Dial("tcp", to)
			if err == nil {
				c.Close()
			}
			mu.Lock()
			out[to] = err == nil
			mu.Unlock()
		}()
	}
	wg.Wait()
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

func runUDPRecv(port string) int {
	c, err := net.ListenPacket("udp4", ":"+port)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	b := make([]byte, 512)
	for {
		n, _, err := c.ReadFrom(b)
		if err != nil {
			return 1
		}
		fmt.Println(string(b[:n]))
	}
}

// runUDPProbe prints, as JSON, each address of the request and whether
// anything answered a datagram sent there within dialBound.
func runUDPProbe(arg string) int {
	var q dialReq
	if err := json.Unmarshal([]byte(arg), &q); err != nil {
		fmt.Println(err)
		return 1
	}
	out := make(map[string]bool, len(q.To))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, to := range q.To {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answered := false
			if c, err := net.Dial("udp", to); err == nil {
				c.SetDeadline(time.Now().Add(dialBound))
				c.Write([]byte("sg-probe"))
				_, err := c.Read(make([]byte, 512))
				answered = err == nil
				c.Close()
			}
			mu.Lock()
			out[to] = answered
			mu.Unlock()
		}()
	}
	wg.Wait()
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

func runUDPSend(to, payload string) int {
	c, err := net.Dial("udp4", to)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	defer c.Close()
	if _, err := c.Write([]byte(payload)); err != nil {
		fmt.Println(err)
		return 1
	}
	return 0
}

// proxyReq is one request to sg-caddytailnet at Dst: with Src, after a
// PROXY v2 header naming Src as the client; without, none.
type proxyReq struct {
	Src     string      `json:"src,omitempty"`
	Dst     string      `json:"dst"`
	From    string      `json:"from,omitempty"` // the local address, "" for the kernel's choice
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
			if q.From != "" {
				d.LocalAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort(q.From))
			}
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

// tailListen is sg-caddytailnet's listener, in sg-tailnet's namespace.
const tailListen = "127.0.0.2:8443"

// tailHolder stands in for sg-tailnet: the namespace sg-caddytailnet shares.
func (r *rig) tailHolder() string { return "sg-t" + r.id + "-tailnet" }
func (r *rig) tailCaddy() string  { return "sg-t" + r.id + "-caddytailnet" }

// app2Net is a second app network, named to sort before the rig's sg-edge:
// without gw-priority, Docker gives the default route to the first network
// by name.
func (r *rig) app2Net() string    { return "sg-a" + r.id + "-app2" }
func (r *rig) app2Subnet() string { return strings.Replace(r.appSubnet, "10.252.", "10.250.", 1) }

// app2Subnet6 is app2Net's IPv6 subnet: it is dual-stack, as an app's
// network may be (ipv6_subnet).
func (r *rig) app2Subnet6() string {
	return "fd00:250:" + strings.Split(r.appSubnet, ".")[2] + "::/64"
}

// platformLabels are the rig's labels as the platform's (its app
// _platform): the runtime shares a namespace and sets sysctls only there.
func (r *rig) platformLabels(svc string) map[string]string {
	l := r.labels(svc)
	l[resolve.LabelApp] = ingress.PlatformApp
	return l
}

// tailnetRoutes are the rig's tailnet routes: tail.example.test for the
// tailnet alone, ips.example.test for the tailnet's devices in a range of
// it (a public range beside it would admit nobody on the tailnet edge).
func (r *rig) tailnetRoutes() []ingress.Route {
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
	return []ingress.Route{
		route("tail.example.test", spec.AllowEntry{Tailnet: true}),
		route("ips.example.test", spec.AllowEntry{Tailnet: true, IPs: []string{tailRange}}, spec.AllowEntry{IPs: []string{tailRange}}),
	}
}

// tailnetTable is the fake verifier's: it knows tailPeer as a device of
// the tailnet for both routes, in tailRange for ips.example.test.
var tailnetTable = fakeVerifierConf{Routes: map[string][]fakeEntry{
	"tail.example.test": {{Tailnet: true, Peers: []string{tailPeer}}},
	"ips.example.test":  {{Tailnet: true, Prefixes: []string{tailRange}, Peers: []string{tailPeer}}},
}}

// tailnetAssignment is allowAssignment's (open.example.test on sg-caddy)
// with the tailnet pair as TailnetPlatform makes it serving the tailnet
// routes, sg-tailnet a busybox (on the rig's sg-edge and the app network,
// and app2Net with app2), and the fake verifier deciding by tailnetTable.
func (r *rig) tailnetAssignment(app2 bool) *model.Assignment {
	r.t.Helper()
	a := r.allowAssignment([]ingress.Route{r.route("open.example.test")})
	tb, _ := json.Marshal(tailnetTable)
	for i := range a.Containers {
		if c := &a.Containers[i]; c.Name == r.verifierName() {
			c.Env = map[string]string{allowVerifierEnv: string(tb)}
			c.ConfigHash = fmt.Sprintf("verifier-tail-%x", len(tb))
		}
	}
	appNets := []string{r.appNet}
	if app2 {
		appNets = append(appNets, r.app2Net())
	}
	verifier := netip.AddrPortFrom(r.verifierAddr(), verifierPort).String()
	cs, vols, err := ingress.TailnetPlatform("default", "dep1", ingress.TailnetEntry{
		AuthKey: "tskey-auth-test", Hostname: "sheerglass-test", Image: busybox, Verifier: verifier,
	}, r.tailnetRoutes(), appNets, "caddy:2")
	if err != nil {
		r.t.Fatal(err)
	}
	ts, ct := cs[0], cs[1]
	if ts.Name != ingress.TailnetName || ts.GatewayNetwork != ingress.EdgeNetwork || ct.Name != ingress.CaddyTailnetName ||
		ct.NetworkOf != ingress.TailnetName || len(ct.Networks) != 0 || len(vols) != 3 {
		r.t.Fatalf("the pair: %s on %v (gateway %s), %s in %q on %v", ts.Name, ts.Networks, ts.GatewayNetwork, ct.Name, ct.NetworkOf, ct.Networks)
	}
	binMount := []model.Mount{{Volume: "bin", ContainerPath: binDir, ReadOnly: true}}
	holder := model.Container{Name: r.tailHolder(), Image: busybox, Cmd: []string{"sleep", "3600"}, Mounts: binMount,
		Networks: append([]string{r.edgeNet}, appNets...), GatewayNetwork: r.edgeNet, Sysctls: ts.Sysctls,
		Labels: r.platformLabels("tailnet"), ConfigHash: "tailnet1"}
	ct.Name, ct.NetworkOf, ct.DependsOn = r.tailCaddy(), r.tailHolder(), []string{r.tailHolder()}
	ct.Mounts = nil // its CA in the container: Caddy writes it as root
	ct.Labels = r.platformLabels("caddytailnet")
	if err := resolve.SetConfigHash(&ct); err != nil {
		r.t.Fatal(err)
	}
	a.Containers = append(a.Containers, holder, ct)
	if app2 {
		a.Networks = append(a.Networks, model.NetworkSpec{Name: r.app2Net(), IPv4Subnet: r.app2Subnet(), IPv6Subnet: r.app2Subnet6(), Labels: r.labels("net2")})
	}
	return a
}

// newTailnetRig is newRig for a test that runs sg-tailnet and
// sg-caddytailnet. The driver reads their routes from the host's
// /proc/<pid>, which for a root process in another network namespace only
// root may read, as the agent is: for another user it keeps the pair off
// (tailnet-route-unread), and the test skips. CI's docker job runs, as root,
// every test that calls this, and each must pass there.
func newTailnetRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	if r.d.RouteRead == nil && os.Geteuid() != 0 {
		t.Skip("reading the routes of a container's network namespace needs root, as the agent has")
	}
	return r
}

// startTailnet applies the rig with its tailnet routes and waits until
// both edges serve.
func (r *rig) startTailnet() {
	r.t.Helper()
	r.apply(r.tailnetAssignment(false))
	r.waitServed("open.example.test")
	testwait.For(r.t, "sg-caddytailnet serving ips.example.test", func() bool {
		return r.viaTailnet(tailPeer, "ips.example.test").Status == http.StatusOK
	})
	testwait.For(r.t, "the fake verifier answering", func() bool {
		return r.send(r.clientName, allowReq{URL: fmt.Sprintf("http://%s:%d/seen", r.verifierAddr(), verifierControl)}).Status == http.StatusOK
	})
}

// viaTailnet sends a request for host as Serve does: from sg-tailnet's
// namespace to 127.0.0.2:8443, with a PROXY header naming src as the
// client ("" for none).
func (r *rig) viaTailnet(src, host string, headers ...[2]string) allowResp {
	r.t.Helper()
	q := proxyReq{Dst: tailListen, Host: host, Headers: headers}
	if src != "" {
		q.Src = src + ":40000"
	}
	return r.proxyReq(q)
}

// proxyReq runs q in sg-tailnet's namespace.
func (r *rig) proxyReq(q proxyReq) allowResp {
	r.t.Helper()
	b, _ := json.Marshal(q)
	var out strings.Builder
	if err := r.d.Exec(r.ctx, r.tailHolder(), []string{binDir + "/ingress.test", proxyReqArg, string(b)}, &out); err != nil {
		r.t.Fatalf("exec in %s: %v %q", r.tailHolder(), err, out.String())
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

// rawExec runs cmd in container name, which the driver need not manage,
// and returns its exit code and output.
func (r *rig) rawExec(name string, cmd ...string) (int, string) {
	r.t.Helper()
	ex, err := r.cli.ExecCreate(r.ctx, name, client.ExecCreateOptions{Cmd: cmd, AttachStdout: true, AttachStderr: true})
	if err != nil {
		r.t.Fatal(err)
	}
	att, err := r.cli.ExecAttach(r.ctx, ex.ID, client.ExecAttachOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	var out bytes.Buffer
	_, _ = stdcopy.StdCopy(&out, &out, att.Reader)
	att.Close()
	st, err := r.cli.ExecInspect(r.ctx, ex.ID, client.ExecInspectOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	return st.ExitCode, out.String()
}

// outsider starts a busybox of the test's own, not the driver's (it
// carries the rig's label alone), with the test binary: on nets (the first
// its network mode, "host" for the host's namespace), with the sysctls and
// capabilities given.
func (r *rig) outsider(name string, nets []string, sysctls map[string]string, caps ...string) string {
	r.t.Helper()
	name = "sg-t" + r.id + "-" + name
	hc := &container.HostConfig{NetworkMode: container.NetworkMode(nets[0]), CapAdd: caps, Sysctls: sysctls,
		Mounts: []mount.Mount{{Type: mount.TypeBind, Source: filepath.Join(r.d.DataRoot, "volumes", "bin"), Target: binDir, ReadOnly: true}}}
	var nc *network.NetworkingConfig
	if nets[0] != "host" && !strings.HasPrefix(nets[0], "container:") {
		nc = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{nets[0]: {}}}
	}
	c, err := r.cli.ContainerCreate(r.ctx, client.ContainerCreateOptions{Name: name,
		Config:     &container.Config{Image: busybox, Cmd: []string{"sleep", "3600"}, Labels: map[string]string{testLabel: r.id}},
		HostConfig: hc, NetworkingConfig: nc})
	if err != nil {
		r.t.Fatal(err)
	}
	for _, n := range nets[1:] {
		if _, err := r.cli.NetworkConnect(r.ctx, n, client.NetworkConnectOptions{Container: c.ID}); err != nil {
			r.t.Fatal(err)
		}
	}
	if _, err := r.cli.ContainerStart(r.ctx, c.ID, client.ContainerStartOptions{}); err != nil {
		r.t.Fatal(err)
	}
	return name
}

// dial runs a dialReq in container in (raw: one the driver does not
// manage) and returns which connections were made.
func (r *rig) dial(in string, raw bool, q dialReq) map[string]bool {
	r.t.Helper()
	b, _ := json.Marshal(q)
	cmd := []string{binDir + "/ingress.test", dialArg, string(b)}
	var out string
	if raw {
		_, out = r.rawExec(in, cmd...)
	} else {
		var sb strings.Builder
		if err := r.d.Exec(r.ctx, in, cmd, &sb); err != nil {
			r.t.Fatalf("exec in %s: %v %q", in, err, sb.String())
		}
		out = sb.String()
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	got := map[string]bool{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil || len(got) != len(q.To) {
		r.t.Fatalf("dial from %s: %q", in, out)
	}
	return got
}

// noneMade fails for each connection that was made.
func noneMade(t *testing.T, from string, got map[string]bool) {
	t.Helper()
	for to, made := range got {
		if made {
			t.Errorf("from %s, a connection to %s was made", from, to)
		}
	}
}

// addrOn is container name's address on network n.
func (r *rig) addrOn(name, n string) netip.Addr {
	r.t.Helper()
	c, err := r.cli.ContainerInspect(r.ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	ep := c.Container.NetworkSettings.Networks[n]
	if ep == nil || !ep.IPAddress.IsValid() {
		r.t.Fatalf("%s has no address on %s", name, n)
	}
	return ep.IPAddress
}

// gatewayOf is network n's IPv4 gateway.
func (r *rig) gatewayOf(n string) netip.Addr {
	r.t.Helper()
	nw, err := r.cli.NetworkInspect(r.ctx, n, client.NetworkInspectOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	for _, c := range nw.Network.IPAM.Config {
		if c.Gateway.Is4() {
			return c.Gateway
		}
	}
	r.t.Fatalf("%s has no IPv4 gateway", n)
	return netip.Addr{}
}

// listeners are the TCP sockets that listen in container in's network
// namespace (/proc/net/tcp and tcp6).
func (r *rig) listeners(in string, raw bool) []netip.AddrPort {
	r.t.Helper()
	cmd := []string{"cat", "/proc/net/tcp", "/proc/net/tcp6"}
	var out string
	if raw {
		_, out = r.rawExec(in, cmd...)
	} else {
		var sb strings.Builder
		if err := r.d.Exec(r.ctx, in, cmd, &sb); err != nil {
			r.t.Fatalf("exec in %s: %v", in, err)
		}
		out = sb.String()
	}
	var ls []netip.AddrPort
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" { // TCP_LISTEN
			continue
		}
		ls = append(ls, procAddrPort(r.t, f[1]))
	}
	return ls
}

// procAddrPort is an address of /proc/net/{tcp,udp}{,6} ("0100007F:1F90"),
// each 32-bit word in host order.
func procAddrPort(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	host, port, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(host)
	p, perr := strconv.ParseUint(port, 16, 16)
	if !ok || err != nil || perr != nil || (len(b) != 4 && len(b) != 16) {
		t.Fatalf("an address of /proc/net: %q", s)
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(p))
}

// dockerDNS is where Docker's embedded resolver listens in a container's
// namespace.
var dockerDNS = netip.MustParseAddr("127.0.0.11")

// A connection without a PROXY header keeps its own address, 127.0.0.1,
// which is no tailnet device's: refused. A header from any other address of
// the namespace's loopback closes the connection.
func TestCaddyTailnetRefusesWithoutProxyHeader(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	r.control("/reset")
	before := r.count()
	for _, host := range []string{"ips.example.test", "tail.example.test"} {
		if resp := r.viaTailnet("", host); !isForbidden(resp) {
			t.Errorf("%s from Serve's address without a header: %+v, want the fixed 403", host, resp)
		}
		resp := r.proxyReq(proxyReq{Src: tailPeer + ":40000", Dst: tailListen, From: "127.0.0.3:0", Host: host})
		if resp.Err == "" || resp.Status != 0 {
			t.Errorf("%s with a header from 127.0.0.3: %+v, want the connection closed", host, resp)
		}
		if resp := r.proxyReq(proxyReq{Dst: tailListen, From: "127.0.0.3:0", Host: host}); !isForbidden(resp) {
			t.Errorf("%s from 127.0.0.3 without a header: %+v, want the fixed 403", host, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d refused requests", n-before)
	}
	// The wrapper and the guard refused them: the verifier was never asked.
	if seen := r.verifierSeen(); len(seen) != 0 {
		t.Errorf("the verifier was asked of a request without a header: %+v", seen)
	}
	if resp := r.viaTailnet(tailPeer, "tail.example.test"); resp.Status != http.StatusOK {
		t.Errorf("the same request as Serve sends it: %+v, want it admitted", resp)
	}
}

// Only the namespace's own loopback reaches sg-caddytailnet. Nothing else
// listens there: Caddy's listener is 127.0.0.2:8443 alone, and a tailnet
// peer, whose connection netstack hands to 127.0.0.1:<port>, gets nothing
// on any port. The host, an app's container, and a container on a joined
// network with NET_ADMIN and NET_RAW (a route to 127.0.0.2 through
// sg-tailnet, route_localnet, a tailnet address of its own as the source)
// reach nothing: the kernel drops a loopback destination from a wire.
func TestCaddyTailnetOnlyFromItsNamespace(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	r.control("/reset")
	before := r.count()
	listen := netip.MustParseAddrPort(tailListen)
	ls := r.listeners(r.tailHolder(), false)
	if !slices.Contains(ls, listen) {
		t.Errorf("listeners %v: no %s", ls, listen)
	}
	for _, l := range ls {
		if l != listen && l.Addr() != dockerDNS {
			t.Errorf("%s listens in sg-tailnet's namespace", l)
		}
	}
	peer := []string{"127.0.0.1:2019", "127.0.0.1:80", "127.0.0.1:443", "127.0.0.1:8443", "127.0.0.1:9002", "[::1]:2019", "[::1]:8443"}
	noneMade(t, "the namespace's 127.0.0.1, where a peer lands", r.dial(r.tailHolder(), false, dialReq{To: peer}))
	if got := r.dial(r.tailHolder(), false, dialReq{To: []string{tailListen}}); !got[tailListen] {
		t.Fatalf("Serve's own connection to %s was not made: the rig says nothing", tailListen)
	}

	app, edge := r.addrOn(r.tailHolder(), r.appNet), r.addrOn(r.tailHolder(), r.edgeNet)
	var outside []string
	for _, a := range []netip.Addr{app, edge} {
		for _, p := range []uint16{8443, 2019, 443, 80} {
			outside = append(outside, netip.AddrPortFrom(a, p).String())
		}
	}
	// An app's container (the test's own: an exec in the rig's app runs
	// the app again, its env inherited).
	appC := r.outsider("appc", []string{r.appNet}, nil)
	noneMade(t, "an app's container", r.dial(appC, true, dialReq{To: append(slices.Clone(outside), r.tailCaddy()+":8443")}))
	noneMade(t, "the client on sg-edge", r.dial(r.clientName, false, dialReq{To: outside}))
	host := r.outsider("host", []string{"host"}, nil)
	noneMade(t, "the host", r.dial(host, true, dialReq{To: append(slices.Clone(outside), tailListen)}))

	atk := r.outsider("atk", []string{r.appNet},
		map[string]string{"net.ipv4.conf.all.route_localnet": "1", "net.ipv4.conf.default.route_localnet": "1"}, "NET_ADMIN", "NET_RAW")
	setup := fmt.Sprintf("ip addr add %s/32 dev eth0 && ip route del local 127.0.0.0/8 dev lo table local && "+
		"ip route add 127.0.0.2/32 via %s dev eth0 src %s && ip route get 127.0.0.2", tailPeer, app, tailPeer)
	code, out := r.rawExec(atk, "sh", "-c", setup)
	if code != 0 || !strings.Contains(out, "via "+app.String()) {
		t.Fatalf("the attacker's route to 127.0.0.2 through sg-tailnet: %d %q", code, out)
	}
	noneMade(t, "a container with NET_ADMIN routing 127.0.0.2 through sg-tailnet",
		r.dial(atk, true, dialReq{To: []string{tailListen}}))
	noneMade(t, "the same, from a tailnet address",
		r.dial(atk, true, dialReq{To: append(slices.Clone(outside), tailListen), From: tailPeer + ":0"}))

	if n := r.count(); n != before {
		t.Errorf("the app got %d requests", n-before)
	}
	if seen := r.verifierSeen(); len(seen) != 0 {
		t.Errorf("the verifier was asked: %+v", seen)
	}
}

// sg-tailnet routes nothing between the networks it joins: a container on
// the app network that sends to sg-edge through it gets nothing there,
// though the same datagram through another container on both networks,
// forwarding as Docker leaves it, arrives.
func TestTailnetForwardsNothing(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	for f, want := range map[string]string{"/proc/sys/net/ipv4/ip_forward": "0", "/proc/sys/net/ipv6/conf/all/forwarding": "0"} {
		var out strings.Builder
		if err := r.d.Exec(r.ctx, r.tailHolder(), []string{"cat", f}, &out); err != nil || strings.TrimSpace(out.String()) != want {
			t.Errorf("sg-tailnet's %s = %q (%v), want %s", f, out.String(), err, want)
		}
	}
	// The datagrams go to an address of sg-edge that Docker gave no
	// container: from Docker 28 the host itself drops what comes in on
	// another network's bridge for a container's own address, whoever
	// routes it, and neither datagram could then arrive.
	sink := r.outsider("sink", []string{r.edgeNet}, nil, "NET_ADMIN")
	a4 := r.addrOn(sink, r.edgeNet).As4()
	a4[3] = 250
	to := netip.AddrPortFrom(netip.AddrFrom4(a4), 9999)
	if code, out := r.rawExec(sink, "sh", "-c", fmt.Sprintf("ip addr add %s/32 dev eth0 && { %s/ingress.test %s %d > /tmp/got 2>&1 & }",
		to.Addr(), binDir, udpRecvArg, to.Port())); code != 0 {
		t.Fatalf("the receiver: %d %q", code, out)
	}
	// Bound before anything is sent: a datagram is not sent again.
	testwait.For(t, "the receiver to listen", func() bool {
		_, out := r.rawExec(sink, "cat", "/proc/net/udp")
		return strings.Contains(out, fmt.Sprintf(":%04X ", to.Port()))
	})
	router := r.outsider("router", []string{r.appNet, r.edgeNet}, nil)
	atk := r.outsider("fwd", []string{r.appNet}, nil, "NET_ADMIN")
	send := func(via netip.Addr, payload string) {
		t.Helper()
		if code, out := r.rawExec(atk, "sh", "-c", fmt.Sprintf("ip route replace %s/32 via %s dev eth0 && %s/ingress.test %s %s %s",
			to.Addr(), via, binDir, udpSendArg, to, payload)); code != 0 {
			t.Fatalf("send through %s: %d %q", via, code, out)
		}
	}
	got := func() string {
		_, out := r.rawExec(sink, "cat", "/tmp/got")
		return out
	}
	send(r.addrOn(r.tailHolder(), r.appNet), "through-sg-tailnet")
	send(r.addrOn(router, r.appNet), "through-the-router")
	testwait.For(t, "the datagram through the other container", func() bool { return strings.Contains(got(), "through-the-router") })
	if strings.Contains(got(), "through-sg-tailnet") {
		t.Error("sg-tailnet forwarded a datagram from the app network to sg-edge")
	}
}

// defaultRoutes are the default routes in container name's namespace,
// IPv4 and IPv6, as `ip route` words them.
func (r *rig) defaultRoutes(name string, raw bool) (v4, v6 []string) {
	r.t.Helper()
	for _, fam := range []string{"-4", "-6"} {
		cmd := []string{"ip", fam, "route"}
		var out string
		if raw {
			_, out = r.rawExec(name, cmd...)
		} else {
			var sb strings.Builder
			if err := r.d.Exec(r.ctx, name, cmd, &sb); err != nil {
				r.t.Fatalf("routes of %s: %v", name, err)
			}
			out = sb.String()
		}
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "default") {
				if fam == "-4" {
					v4 = append(v4, l)
				} else {
					v6 = append(v6, l)
				}
			}
		}
	}
	return v4, v6
}

// sg-tailnet keeps its default route on sg-edge when it joins a network
// Docker would otherwise give it to (gw-priority), and takes none for
// IPv6 from a dual-stack app network (IPv6 off in its namespace): live,
// without a restart of either container of the pair. A container of the
// test's own, joined the same way without either, shows both would move.
func TestTailnetKeepsItsGatewayOnSgEdge(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	edgeGW := "default via " + r.gatewayOf(r.edgeNet).String() + " "
	onEdge := func(v4 []string) bool { return len(v4) == 1 && strings.HasPrefix(v4[0]+" ", edgeGW) }
	if v4, v6 := r.defaultRoutes(r.tailHolder(), false); !onEdge(v4) || len(v6) != 0 {
		t.Fatalf("sg-tailnet's default routes %q %q, want %s alone", v4, v6, edgeGW)
	}
	pair := r.running(r.tailHolder(), r.tailCaddy())
	r.apply(r.tailnetAssignment(true))
	r.keptRunning("sg-tailnet joining a network", pair)
	r.addrOn(r.tailHolder(), r.app2Net())
	if v4, v6 := r.defaultRoutes(r.tailHolder(), false); !onEdge(v4) || len(v6) != 0 {
		t.Errorf("after joining %s, sg-tailnet's default routes %q %q, want %s alone", r.app2Net(), v4, v6, edgeGW)
	}
	testwait.For(t, "sg-caddytailnet serving after the join", func() bool {
		return r.viaTailnet(tailPeer, "ips.example.test").Status == http.StatusOK
	})
	ctl := r.outsider("gw", []string{r.edgeNet}, nil)
	if _, err := r.cli.NetworkConnect(r.ctx, r.app2Net(), client.NetworkConnectOptions{Container: ctl}); err != nil {
		t.Fatal(err)
	}
	v4, v6 := r.defaultRoutes(ctl, true)
	if onEdge(v4) || len(v6) == 0 {
		t.Skipf("this Docker gives a container joined without gw-priority and with IPv6 the routes %q %q: the checks above can't fail here", v4, v6)
	}
}

// applyHeld applies a, waiting for images as apply does, and returns the
// report, held containers and all.
func (r *rig) applyHeld(a *model.Assignment) runtime.Report {
	r.t.Helper()
	for {
		rep, err := r.d.Apply(r.ctx, a)
		if err != nil {
			r.t.Fatalf("apply: %v (events %v)", err, rep.Events)
		}
		if !slices.ContainsFunc(slices.Collect(maps.Values(rep.Held)), runtime.Waits) {
			return rep
		}
		select {
		case <-r.d.Wake():
		case <-r.ctx.Done():
			r.t.Fatalf("apply: waited for an image: %v", r.ctx.Err())
		}
	}
}

// A namespace whose default route goes through an app network is not
// served: here the kernel says it has no IPv6 (a ProcRoot without it), so
// sg-tailnet starts without the IPv6 sysctls (it still starts), and takes
// its IPv6 default route from the dual-stack app network. The apply reads
// it, stops the pair and says so; the next apply does not start it again;
// nothing else is touched. Once its networks change it serves again.
func TestTailnetStoppedWhenItsRouteLeaves(t *testing.T) {
	r := newTailnetRig(t)
	r.d.ProcRoot = t.TempDir()
	r.d.RouteRoot = "/proc" // the routes, as the kernel has them
	if err := os.MkdirAll(filepath.Join(r.d.ProcRoot, "sys", "net", "ipv4"), 0o755); err != nil {
		t.Fatal(err)
	}
	rep := r.applyHeld(r.tailnetAssignment(true))
	for _, n := range []string{r.tailHolder(), r.tailCaddy()} {
		if !strings.HasPrefix(rep.Held[n], "tailnet-route-unsafe:") {
			t.Errorf("%s held as %q", n, rep.Held[n])
		}
	}
	c, err := r.cli.ContainerInspect(r.ctx, r.tailHolder(), client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Container.HostConfig.Sysctls; len(got) != 1 || got["net.ipv4.ip_forward"] != "0" {
		t.Errorf("without IPv6, sg-tailnet's sysctls %v, want ip_forward alone", got)
	}
	if c.Container.State.Running {
		t.Error("sg-tailnet runs with a default route through an app network")
	}
	r.waitServed("open.example.test")
	others := r.running(r.caddy, r.upstream, r.verifierName())
	rep = r.applyHeld(r.tailnetAssignment(true))
	if !strings.HasPrefix(rep.Held[r.tailHolder()], "tailnet-route-unsafe:") {
		t.Errorf("applied again: held %v", rep.Held)
	}
	for _, n := range []string{r.tailHolder(), r.tailCaddy()} {
		if c, err := r.cli.ContainerInspect(r.ctx, n, client.ContainerInspectOptions{}); err == nil && c.Container.State.Running {
			t.Errorf("applied again: %s runs", n)
		}
	}
	r.keptRunning("the pair stopped", others)
	// Off the dual-stack network: it serves again.
	r.apply(r.tailnetAssignment(false))
	testwait.For(t, "the tailnet routes again", func() bool {
		return r.viaTailnet(tailPeer, "ips.example.test").Status == http.StatusOK
	})
}

// withHolder is a with sg-tailnet changed by change, its hash new.
func (r *rig) withHolder(a *model.Assignment, hash string, change func(c *model.Container)) *model.Assignment {
	i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == r.tailHolder() })
	change(&a.Containers[i])
	a.Containers[i].ConfigHash = hash
	return a
}

// sg-tailnet made anew (a new key or image): sg-caddytailnet is made anew
// after it, in the same apply, and the tailnet routes serve again.
// Nothing else is touched.
func TestCaddyTailnetFollowsItsHolderMadeAnew(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	others := r.running(r.caddy, r.upstream, r.verifierName())
	pair := r.running(r.tailHolder(), r.tailCaddy())
	r.apply(r.withHolder(r.tailnetAssignment(false), "tailnet2", func(c *model.Container) {}))
	now := r.running(r.tailHolder(), r.tailCaddy())
	for n := range pair {
		if now[n] == pair[n] {
			t.Errorf("%s was not made anew", n)
		}
	}
	testwait.For(t, "the tailnet routes again", func() bool {
		return r.viaTailnet(tailPeer, "ips.example.test").Status == http.StatusOK
	})
	r.keptRunning("sg-tailnet made anew", others)
}

// A new sg-tailnet that does not run is taken back: the old one is put
// back and started, in a namespace of its own again. Its start wakes the
// agent, and the tailnet routes serve again, the update not tried again.
func TestCaddyTailnetBackAfterItsHolderIsPutBack(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	others := r.running(r.caddy, r.upstream, r.verifierName())
	oldID := strings.Fields(r.running(r.tailHolder())[r.tailHolder()])[0]
	wctx, stop := context.WithCancel(r.ctx)
	defer stop()
	go r.d.Watch(wctx, func() {})
	bad := func() *model.Assignment {
		// Runs, but never healthy: not confirmed, so taken back.
		return r.withHolder(r.tailnetAssignment(false), "tailnet-bad", func(c *model.Container) {
			c.Health = &model.Health{Cmd: []string{"CMD", "false"}, Interval: time.Second, Timeout: time.Second, Retries: 1}
		})
	}
	rep, err := r.d.Apply(r.ctx, bad())
	t.Logf("the failed update: %v, held %v", err, rep.Held)
	if id := strings.Fields(r.running(r.tailHolder())[r.tailHolder()])[0]; id != oldID {
		t.Fatalf("sg-tailnet is %s, want the old one (%s) put back", id, oldID)
	}
	testwait.For(t, "the tailnet routes again", func() bool {
		select {
		case <-r.d.Wake():
			r.d.Apply(r.ctx, bad())
		default:
		}
		return r.viaTailnet(tailPeer, "ips.example.test").Status == http.StatusOK
	})
	r.keptRunning("sg-tailnet put back", others)
}

// When sg-tailnet starts again (Docker's restart policy, or a hand),
// sg-caddytailnet is left in the namespace that was, and the tailnet routes
// stop. The start wakes the agent (Watch), whose apply makes
// sg-caddytailnet anew: they serve again, and nothing else is touched. An
// apply with nothing changed redoes nothing.
func TestCaddyTailnetBackAfterTailnetRestart(t *testing.T) {
	r := newTailnetRig(t)
	r.startTailnet()
	a := r.tailnetAssignment(false)
	all := r.running(r.caddy, r.upstream, r.verifierName(), r.tailHolder(), r.tailCaddy())
	r.apply(a)
	r.keptRunning("an unchanged apply", all)
	others := r.running(r.caddy, r.upstream, r.verifierName())
	caddyBefore := r.running(r.tailCaddy())[r.tailCaddy()]

	// The watch, as the agent runs it, listening before the restart.
	wctx, stop := context.WithCancel(r.ctx)
	defer stop()
	var seen atomic.Int32
	go r.d.Watch(wctx, func() { seen.Add(1) })
	zero := 0
	testwait.For(t, "the watch listening", func() bool {
		if seen.Load() > 0 {
			return true
		}
		// The rig's client, which nothing here asks of: its start is seen.
		r.cli.ContainerRestart(r.ctx, r.clientName, client.ContainerRestartOptions{Timeout: &zero})
		return false
	})
	for len(r.d.Wake()) > 0 {
		<-r.d.Wake()
	}
	if _, err := r.cli.ContainerRestart(r.ctx, r.tailHolder(), client.ContainerRestartOptions{Timeout: &zero}); err != nil {
		t.Fatal(err)
	}
	if resp := r.viaTailnet(tailPeer, "ips.example.test"); resp.Status != 0 {
		t.Errorf("right after sg-tailnet's restart: %+v, want no listener in its new namespace", resp)
	}
	select {
	case <-r.d.Wake():
	case <-r.ctx.Done():
		t.Fatal("sg-tailnet's start woke nothing")
	}
	r.apply(a)
	testwait.For(t, "the tailnet routes again", func() bool {
		return r.viaTailnet(tailPeer, "ips.example.test").Status == http.StatusOK
	})
	if now := r.running(r.tailCaddy())[r.tailCaddy()]; now == caddyBefore {
		t.Error("sg-caddytailnet was not made anew")
	}
	r.keptRunning("sg-tailnet restarted", others)
}
