//go:build docker

// The tailnet pair with a real sg-tailnet (the pinned tailscale/tailscale
// image, as TailnetPlatform makes it, its auth key and control server
// aside) on a tailnet of the test's own: a local Headscale with a CA made
// for the test, and a device of that tailnet in kernel mode. All of it
// carries the rig's label and goes with the rig; nothing reaches a tailnet
// or a control server outside the test.
package ingress_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// headscaleImage is Headscale v0.29.9, the spike's.
const headscaleImage = "headscale/headscale@sha256:283bc78297214ae91da36c90ac0ee71c81a98afc2d47e0f4bd1eecde049ae1c8"

const headscaleURL = "https://headscale:8443"

func (r *rig) headscale() string { return "sg-t" + r.id + "-headscale" }
func (r *rig) peerName() string  { return "sg-t" + r.id + "-peer" }

// pulled pulls ref unless Docker has it.
func (r *rig) pulled(ref string) {
	r.t.Helper()
	if _, err := r.cli.ImageInspect(r.ctx, ref); err == nil {
		return
	} else if !cerrdefs.IsNotFound(err) {
		r.t.Fatal(err)
	}
	resp, err := r.cli.ImagePull(r.ctx, ref, client.ImagePullOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Close()
	if err := resp.Wait(r.ctx); err != nil {
		r.t.Fatal(err)
	}
}

// testPKI writes a CA and Headscale's certificate under dir, and the CA
// beside the test binary (binDir/ca.crt), which every device mounts.
func (r *rig) testPKI(dir string) {
	r.t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			r.t.Fatal(err)
		}
		return k
	}
	caKey, hsKey := key(), key()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sg tailnet test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		r.t.Fatal(err)
	}
	hs := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "headscale"}, DNSNames: []string{"headscale"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	hsDER, err := x509.CreateCertificate(rand.Reader, hs, ca, &hsKey.PublicKey, caKey)
	if err != nil {
		r.t.Fatal(err)
	}
	hsKeyDER, err := x509.MarshalECPrivateKey(hsKey)
	if err != nil {
		r.t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	write := func(p string, b []byte) {
		if err := os.WriteFile(p, b, 0o644); err != nil { // read by Headscale's own user
			r.t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "hs.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hsDER}))
	write(filepath.Join(dir, "hs.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: hsKeyDER}))
	write(filepath.Join(r.d.DataRoot, "volumes", "bin", "ca.crt"), caPEM)
}

// headscaleConfig: every device may reach every port of every other (no
// policy), the worst case for the pair.
const headscaleConfig = `server_url: https://headscale:8443
listen_addr: 0.0.0.0:8443
tls_cert_path: /etc/headscale/hs.crt
tls_key_path: /etc/headscale/hs.key
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: sgt
    region_name: sg-test
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp_server_private.key
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
log:
  level: warn
policy:
  mode: file
  path: ""
dns:
  magic_dns: false
  base_domain: tn.sg.test
  override_local_dns: false
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
`

// startHeadscale starts Headscale on the rig's sg-edge as "headscale" and
// returns a pre-auth key for each user named, in order.
func (r *rig) startHeadscale(users ...string) []string {
	r.t.Helper()
	r.pulled(headscaleImage)
	dir := filepath.Join(r.d.DataRoot, "headscale")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	r.testPKI(dir)
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(headscaleConfig), 0o644); err != nil {
		r.t.Fatal(err)
	}
	c, err := r.cli.ContainerCreate(r.ctx, client.ContainerCreateOptions{Name: r.headscale(),
		Config: &container.Config{Image: headscaleImage, Cmd: []string{"serve"}, Labels: map[string]string{testLabel: r.id}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(r.edgeNet),
			Mounts: []mount.Mount{{Type: mount.TypeBind, Source: dir, Target: "/etc/headscale", ReadOnly: true}},
			Tmpfs:  map[string]string{"/var/lib/headscale": "mode=1777", "/var/run/headscale": "mode=1777"}},
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{r.edgeNet: {Aliases: []string{"headscale"}}}}})
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.cli.ContainerStart(r.ctx, c.ID, client.ContainerStartOptions{}); err != nil {
		r.t.Fatal(err)
	}
	testwait.For(r.t, "Headscale answering", func() bool {
		code, _ := r.rawExec(r.headscale(), "headscale", "users", "list")
		return code == 0
	})
	var keys []string
	for i, u := range users {
		if code, out := r.rawExec(r.headscale(), "headscale", "users", "create", u); code != 0 {
			r.t.Fatalf("users create %s: %q", u, out)
		}
		code, out := r.rawExec(r.headscale(), "headscale", "preauthkeys", "create", "--user", fmt.Sprint(i+1), "--expiration", "1h", "-o", "json")
		var k struct {
			Key string `json:"key"`
		}
		if code != 0 || json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &k) != nil || k.Key == "" {
			r.t.Fatalf("preauthkeys create for %s: %d", u, code)
		}
		keys = append(keys, k.Key)
	}
	return keys
}

// realTailnetAssignment is tailnetAssignment's with the real sg-tailnet
// in place of the busybox, joining Headscale with key: TailnetPlatform's
// container, renamed and on the rig's networks, trusting the test's CA.
func (r *rig) realTailnetAssignment(key string) *model.Assignment {
	return r.realTailnetAssignmentOf(ingress.TailnetEntry{AuthKey: key})
}

// realTailnetAssignmentOf is realTailnetAssignment of e, with the rig's
// control server, host name and image.
func (r *rig) realTailnetAssignmentOf(e ingress.TailnetEntry) *model.Assignment {
	r.t.Helper()
	a := r.tailnetAssignment(false)
	e.ControlURL, e.Hostname, e.Image = headscaleURL, "sheerglass-test", settings.DefaultTailnetImage
	cs, vols, err := ingress.TailnetPlatform("default", "dep1", e, r.tailnetRoutes(), []string{r.appNet}, "caddy:2")
	if err != nil {
		r.t.Fatal(err)
	}
	ts := cs[0]
	ts.Name, ts.Networks, ts.GatewayNetwork = r.tailHolder(), []string{r.edgeNet, r.appNet}, r.edgeNet
	ts.Labels = r.platformLabels("tailnet")
	ts.Env["SSL_CERT_FILE"] = binDir + "/ca.crt"
	ts.Mounts = append(ts.Mounts, model.Mount{Volume: "bin", ContainerPath: binDir, ReadOnly: true})
	if err := resolve.SetConfigHash(&ts); err != nil {
		r.t.Fatal(err)
	}
	i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == r.tailHolder() })
	a.Containers[i] = ts
	a.Volumes = append(a.Volumes, vols...)
	return a
}

// startPeer starts a device of the tailnet in kernel mode (its own
// tailscale0, so it sends to any address), and beside it, in its
// namespace, a busybox with the test binary. It returns that one's name.
func (r *rig) startPeer(key string) string {
	r.t.Helper()
	ca := mount.Mount{Type: mount.TypeBind, Source: filepath.Join(r.d.DataRoot, "volumes", "bin"), Target: binDir, ReadOnly: true}
	c, err := r.cli.ContainerCreate(r.ctx, client.ContainerCreateOptions{Name: r.peerName(),
		Config: &container.Config{Image: settings.DefaultTailnetImage, Labels: map[string]string{testLabel: r.id}, Env: []string{
			"TS_AUTHKEY=" + key, "TS_USERSPACE=false", "TS_HOSTNAME=alice", "TS_NO_LOGS_NO_SUPPORT=true",
			"TS_EXTRA_ARGS=--login-server=" + headscaleURL, "SSL_CERT_FILE=" + binDir + "/ca.crt"}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(r.edgeNet), CapAdd: []string{"NET_ADMIN"}, Mounts: []mount.Mount{ca},
			Resources: container.Resources{Devices: []container.DeviceMapping{{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"}}}},
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.cli.ContainerStart(r.ctx, c.ID, client.ContainerStartOptions{}); err != nil {
		r.t.Fatal(err)
	}
	return r.outsider("peerbin", []string{"container:" + r.peerName()}, nil)
}

// tailnetIP is container name's tailnet address, as its tailscaled says.
func (r *rig) tailnetIP(name, socket string) netip.Addr {
	r.t.Helper()
	cmd := []string{"tailscale", "ip", "-4"}
	if socket != "" {
		cmd = []string{"tailscale", "--socket=" + socket, "ip", "-4"}
	}
	var a netip.Addr
	testwait.For(r.t, name+" on the tailnet", func() bool {
		code, out := r.rawExec(name, cmd...)
		var err error
		a, err = netip.ParseAddr(strings.TrimSpace(out))
		return code == 0 && err == nil
	})
	return a
}

// fromPeer sends a request for host to sg-tailnet's tailnet address, port
// 443, from the device's namespace: what any device of the tailnet sends.
func (r *rig) fromPeer(in string, box netip.Addr, host string, headers ...[2]string) allowResp {
	r.t.Helper()
	b, _ := json.Marshal(proxyReq{Dst: netip.AddrPortFrom(box, 443).String(), Host: host, Headers: headers})
	_, out := r.rawExec(in, binDir+"/ingress.test", proxyReqArg, string(b))
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var resp allowResp
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &resp); err != nil {
		r.t.Fatalf("bad answer %q: %v", out, err)
	}
	return resp
}

// A device of the tailnet reaches the tailnet routes through Serve, its
// own address in the PROXY header: an ips entry matches it in Caddy, a
// tailnet entry is the verifier's, told the device. It reaches nothing
// else of the pair's namespace (no port of Caddy's or of containerboot's
// on 127.0.0.1, where netstack hands it) and no app network through
// sg-tailnet. After sg-tailnet starts again, the wake and the apply bring
// the routes back.
func TestTailnetPeerEndToEnd(t *testing.T) {
	r := newTailnetRig(t)
	r.pulled(settings.DefaultTailnetImage)
	// The rig's networks first: Headscale is on its sg-edge.
	r.apply(r.allowAssignment([]ingress.Route{r.route("open.example.test")}))
	keys := r.startHeadscale("box", "alice")
	a := r.realTailnetAssignment(keys[0])
	r.apply(a)
	r.waitServed("open.example.test")
	box := r.tailnetIP(r.tailHolder(), "/run/sg/"+ingress.TailnetSocket)
	in := r.startPeer(keys[1])
	alice := r.tailnetIP(r.peerName(), "")
	if alice.String() != tailPeer {
		t.Fatalf("the device is %s, the fake verifier knows %s", alice, tailPeer)
	}
	testwait.For(t, "ips.example.test from the device", func() bool {
		return r.fromPeer(in, box, "ips.example.test").Status == http.StatusOK
	})
	r.control("/reset")

	// A tailnet entry in a range: the device's address, from the header,
	// is what the app and the verifier hear.
	app := saw(t, r.fromPeer(in, box, "ips.example.test", [2]string{"X-Forwarded-For", "203.0.113.9"}))
	if got := app.Headers.Values("X-Forwarded-For"); !slices.Equal(got, []string{tailPeer}) {
		t.Errorf("the app got X-Forwarded-For %q, want the device", got)
	}
	if seen := r.verifierSeen(); len(seen) != 1 || seen[0].Headers.Get("Sg-Peer") != tailPeer {
		t.Errorf("the verifier saw %+v, want one check of %s", seen, tailPeer)
	}
	r.control("/reset")
	// A tailnet entry: the verifier hears the device.
	saw(t, r.fromPeer(in, box, "tail.example.test", [2]string{"Sg-Peer", "100.64.9.9"}))
	if seen := r.verifierSeen(); len(seen) != 1 || seen[0].Headers.Get("Sg-Peer") != tailPeer {
		t.Errorf("the verifier saw %+v, want one check of %s", seen, tailPeer)
	}

	// Every socket that listens in the namespace, TCP or UDP, on any
	// address, dialled from the device at the same port (netstack hands a
	// peer's connection to 127.0.0.1:<port>). Two are tailscaled's own and
	// allowed, each named by its port:
	//   - its peer API (TCP, on 0.0.0.0 bound to lo): it knows the peer by
	//     WireGuard, never by anything the peer sends, and has no path to
	//     Caddy (it dials nothing on 127.0.0.2), so it can't make a request
	//     there under another device's address. It answers the device,
	//     naming it: checked below;
	//   - magicsock (UDP, IPv4 and IPv6, each on a port of its own):
	//     the tailnet's own transport, which takes only authenticated
	//     WireGuard and disco packets. It answers no probe. Its sockets are
	//     named as the tailscaled process's own.
	// Docker's resolver on 127.0.0.11 and Caddy's 127.0.0.2:8443 are not
	// on 127.0.0.1: the device reaches neither. Any other socket fails.
	peerAPI, magic := r.tailscaledPorts(r.tailHolder())
	tcp, udp := r.sockets(r.tailHolder())
	tsd := r.tailscaledSockets(r.tailHolder())
	if len(tcp) == 0 || len(udp) == 0 {
		t.Fatalf("sockets %v %v: none read", tcp, udp)
	}
	var tcpTo, udpTo []string
	for _, l := range tcp {
		switch {
		case l == netip.MustParseAddrPort(tailListen) || l.Addr() == dockerDNS || l.Port() == peerAPI:
		default:
			t.Errorf("TCP %s listens in sg-tailnet's namespace", l)
		}
		tcpTo = append(tcpTo, netip.AddrPortFrom(box, l.Port()).String())
	}
	for _, l := range udp {
		if l.at.Addr() != dockerDNS && !(tsd[l.inode] && (magic[l.at.Port()] || l.at.Addr().Is6())) {
			t.Errorf("UDP %s listens in sg-tailnet's namespace", l.at)
		}
		udpTo = append(udpTo, netip.AddrPortFrom(box, l.at.Port()).String())
	}
	tcpTo = append(tcpTo, netip.AddrPortFrom(box, 2019).String(), netip.AddrPortFrom(box, 80).String())
	slices.Sort(tcpTo)
	tcpTo = slices.Compact(tcpTo)
	peerAt := netip.AddrPortFrom(box, peerAPI).String()
	for to, made := range r.dial(in, true, dialReq{To: tcpTo}) {
		if made != (to == peerAt) {
			t.Errorf("from the device, a connection to %s: made %v", to, made)
		}
	}
	if page := r.rawSend(in, allowReq{URL: "http://" + peerAt + "/"}); page.Status != http.StatusOK || !strings.Contains(page.Body, tailPeer) {
		t.Errorf("the peer API's page: %d, naming the device %v", page.Status, strings.Contains(page.Body, tailPeer))
	}
	for to, replied := range r.udpProbe(in, udpTo) {
		if replied {
			t.Errorf("from the device, UDP %s answered", to)
		}
	}
	if got := r.dial(in, true, dialReq{To: []string{netip.AddrPortFrom(box, 443).String()}}); !got[netip.AddrPortFrom(box, 443).String()] {
		t.Error("the device does not reach Serve's port: the checks above say nothing")
	}

	// No app network through sg-tailnet, even with a route to it.
	upstream := r.addrOn(r.upstream, r.appNet).String() + ":" + upPort
	if code, out := r.rawExec(r.peerName(), "ip", "route", "add", r.appSubnet, "dev", "tailscale0"); code != 0 {
		t.Fatalf("the device's route to the app network: %q", out)
	}
	noneMade(t, "the device, through the tailnet to an app network", r.dial(in, true, dialReq{To: []string{upstream}}))

	// sg-tailnet starts again: the routes stop until the apply its start
	// wakes.
	others := r.running(r.caddy, r.upstream, r.verifierName())
	var seen atomic.Int32
	wctx, stop := context.WithCancel(r.ctx)
	defer stop()
	go r.d.Watch(wctx, func() { seen.Add(1) })
	zero := 0
	testwait.For(t, "the watch listening", func() bool {
		if seen.Load() > 0 {
			return true
		}
		r.cli.ContainerRestart(r.ctx, r.clientName, client.ContainerRestartOptions{Timeout: &zero})
		return false
	})
	for len(r.d.Wake()) > 0 {
		<-r.d.Wake()
	}
	if _, err := r.cli.ContainerRestart(r.ctx, r.tailHolder(), client.ContainerRestartOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.d.Wake():
	case <-r.ctx.Done():
		t.Fatal("sg-tailnet's start woke nothing")
	}
	r.apply(a)
	testwait.For(t, "ips.example.test from the device again", func() bool {
		return r.fromPeer(in, box, "ips.example.test").Status == http.StatusOK
	})
	r.keptRunning("sg-tailnet restarted", others)
}

// tailscaledPorts are sg-tailnet's peer API port and its magicsock UDP
// ports, as `tailscale status --json` says them (Self.PeerAPIURL, and the
// ports of Self.Addrs, its endpoints).
func (r *rig) tailscaledPorts(name string) (peerAPI uint16, magic map[uint16]bool) {
	r.t.Helper()
	code, out := r.rawExec(name, "tailscale", "--socket=/run/sg/"+ingress.TailnetSocket, "status", "--json")
	var st struct {
		Self struct {
			PeerAPIURL []string
			Addrs      []string
		}
	}
	if code != 0 || json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &st) != nil {
		r.t.Fatalf("tailscale status: %d", code)
	}
	magic = map[uint16]bool{}
	for _, a := range st.Self.Addrs {
		if ap, err := netip.ParseAddrPort(a); err == nil {
			magic[ap.Port()] = true
		}
	}
	for _, u := range st.Self.PeerAPIURL {
		if i := strings.LastIndex(u, ":"); i >= 0 {
			if p, err := strconv.ParseUint(u[i+1:], 10, 16); err == nil {
				peerAPI = uint16(p)
			}
		}
	}
	if peerAPI == 0 || len(magic) == 0 {
		r.t.Fatalf("tailscale status names peer API %v and endpoints %v", st.Self.PeerAPIURL, st.Self.Addrs)
	}
	return peerAPI, magic
}

// udpSocket is a UDP socket and its inode.
type udpSocket struct {
	at    netip.AddrPort
	inode string
}

// tailscaledSockets are the inodes of the sockets the tailscaled process
// of container name holds.
func (r *rig) tailscaledSockets(name string) map[string]bool {
	r.t.Helper()
	_, out := r.rawExec(name, "sh", "-c", `for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = tailscaled ] && ls -l $p/fd 2>/dev/null; done`)
	own := map[string]bool{}
	for _, f := range strings.Fields(out) {
		if ino, ok := strings.CutPrefix(f, "socket:["); ok {
			own[strings.TrimSuffix(ino, "]")] = true
		}
	}
	if len(own) == 0 {
		r.t.Fatalf("no socket of tailscaled's in %s", name)
	}
	return own
}

// sockets are the TCP sockets listening in container name's namespace, and
// its UDP sockets bound to no peer (which take datagrams from anyone).
func (r *rig) sockets(name string) (tcp []netip.AddrPort, udp []udpSocket) {
	r.t.Helper()
	tcp = r.listeners(name, true)
	code, out := r.rawExec(name, "cat", "/proc/net/udp", "/proc/net/udp6")
	if code != 0 {
		r.t.Fatalf("/proc/net/udp in %s: %q", name, out)
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] == "sl" {
			continue
		}
		if strings.Trim(strings.ReplaceAll(f[2], ":", ""), "0") != "" {
			continue // connected: it takes datagrams from its peer alone
		}
		if len(f) < 10 {
			r.t.Fatalf("a line of /proc/net/udp: %q", line)
		}
		udp = append(udp, udpSocket{procAddrPort(r.t, f[1]), f[9]})
	}
	return tcp, udp
}

// rawSend runs q in container in, which the driver need not manage.
func (r *rig) rawSend(in string, q allowReq) allowResp {
	r.t.Helper()
	b, _ := json.Marshal(q)
	_, out := r.rawExec(in, binDir+"/ingress.test", allowReqArg, string(b))
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var resp allowResp
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &resp); err != nil {
		r.t.Fatalf("bad answer %q: %v", out, err)
	}
	return resp
}

// udpProbe sends a datagram to each address from container in, and says
// which answered within dialBound.
func (r *rig) udpProbe(in string, to []string) map[string]bool {
	r.t.Helper()
	b, _ := json.Marshal(dialReq{To: to})
	_, out := r.rawExec(in, binDir+"/ingress.test", udpProbeArg, string(b))
	lines := strings.Split(strings.TrimSpace(out), "\n")
	got := map[string]bool{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil || len(got) != len(to) {
		r.t.Fatalf("udp probe from %s: %q", in, out)
	}
	return got
}

// The auth key is in sg-tailnet's config only until the device joins:
// made again Joined, neither container of the pair holds the key anywhere
// Docker shows or keeps (its env, its whole inspect), and sg-tailnet stays
// the same device of the tailnet, from its state and TS_AUTH_ONCE, also
// after the pair was taken away and brought back; the state of a control
// server the box left is dropped, never the current one.
func TestTailnetKeyGoneOnceJoined(t *testing.T) {
	r := newTailnetRig(t)
	r.pulled(settings.DefaultTailnetImage)
	r.apply(r.allowAssignment([]ingress.Route{r.route("open.example.test")}))
	keys := r.startHeadscale("box")
	r.apply(r.realTailnetAssignmentOf(ingress.TailnetEntry{AuthKey: keys[0]}))
	socket := "/run/sg/" + ingress.TailnetSocket
	before := r.tailnetIP(r.tailHolder(), socket)
	// The config of both containers of the pair, as docker inspect has it.
	inspect := func() string {
		t.Helper()
		var out string
		for _, name := range []string{r.tailHolder(), r.tailCaddy()} {
			res, err := r.cli.ContainerInspect(r.ctx, name, client.ContainerInspectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(res.Container)
			if err != nil {
				t.Fatal(err)
			}
			out += string(b)
		}
		return out
	}
	if !strings.Contains(inspect(), keys[0]) {
		t.Fatal("before the join, sg-tailnet has no key: the check below says nothing")
	}
	r.apply(r.realTailnetAssignmentOf(ingress.TailnetEntry{Joined: true}))
	after := r.tailnetIP(r.tailHolder(), socket)
	if got := inspect(); strings.Contains(got, keys[0]) || strings.Contains(got, "TS_AUTHKEY") {
		t.Error("joined, sg-tailnet's config still holds the auth key")
	}
	if after != before {
		t.Errorf("the device is %s after its key went, was %s", after, before)
	}
	// The pair taken away keeps its state volume (the driver removes no
	// volume): brought back without a key, it is the same device.
	r.apply(r.allowAssignment([]ingress.Route{r.route("open.example.test")}))
	if _, err := r.cli.ContainerInspect(r.ctx, r.tailHolder(), client.ContainerInspectOptions{}); err == nil {
		t.Fatal("the pair stays after an assignment without it")
	}
	r.apply(r.realTailnetAssignmentOf(ingress.TailnetEntry{Joined: true}))
	if again := r.tailnetIP(r.tailHolder(), socket); again != before {
		t.Errorf("brought back without its key, the device is %s, was %s", again, before)
	}
	// The state of a control server the box left is dropped; the current
	// server's, which sg-tailnet binds, is kept, and the device with it.
	left := ingress.TailnetStateSpec("default", ingress.TailnetStateVolume("https://left.example.test"))
	cur := ingress.TailnetStateSpec("default", ingress.TailnetStateVolume(headscaleURL))
	leftDir := filepath.Join(r.d.DataRoot, "volumes", filepath.FromSlash(left.Path))
	if err := os.MkdirAll(filepath.Join(leftDir, "files"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leftDir, "files", "tailscaled.state"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := r.realTailnetAssignmentOf(ingress.TailnetEntry{Joined: true})
	a.DropVolumes = []model.VolumeSpec{left, cur}
	r.apply(a)
	if _, err := os.Stat(leftDir); !os.IsNotExist(err) {
		t.Errorf("the left server's state stays: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.d.DataRoot, "volumes", filepath.FromSlash(cur.Path))); err != nil {
		t.Errorf("the current server's state went: %v", err)
	}
	if again := r.tailnetIP(r.tailHolder(), socket); again != before {
		t.Errorf("after the drop, the device is %s, was %s", again, before)
	}
}
