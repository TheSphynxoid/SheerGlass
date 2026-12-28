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
	r.t.Helper()
	a := r.tailnetAssignment(false)
	cs, vols, err := ingress.TailnetPlatform("default", "dep1", ingress.TailnetEntry{
		AuthKey: key, ControlURL: headscaleURL, Hostname: "sheerglass-test", Image: settings.DefaultTailnetImage,
	}, r.tailnetRoutes(), []string{r.appNet}, "caddy:2")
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
	r := newRig(t)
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

	// An ips entry: the device's address, from the header, in Caddy alone.
	app := saw(t, r.fromPeer(in, box, "ips.example.test", [2]string{"X-Forwarded-For", "203.0.113.9"}))
	if got := app.Headers.Values("X-Forwarded-For"); !slices.Equal(got, []string{tailPeer}) {
		t.Errorf("the app got X-Forwarded-For %q, want the device", got)
	}
	if seen := r.verifierSeen(); len(seen) != 0 {
		t.Errorf("the verifier was asked of a device in the range: %+v", seen)
	}
	// A tailnet entry: the verifier hears the device.
	saw(t, r.fromPeer(in, box, "tail.example.test", [2]string{"Sg-Peer", "100.64.9.9"}))
	if seen := r.verifierSeen(); len(seen) != 1 || seen[0].Headers.Get("Sg-Peer") != tailPeer {
		t.Errorf("the verifier saw %+v, want one check of %s", seen, tailPeer)
	}

	// Nothing else of the namespace: every port a peer could name is
	// handed to 127.0.0.1, where nothing of Caddy's or containerboot's is.
	var ports []string
	for _, p := range []uint16{80, 2019, 8443, 9002, 9090, 8080, 5252, 1055} {
		ports = append(ports, netip.AddrPortFrom(box, p).String())
	}
	noneMade(t, "the device", r.dial(in, true, dialReq{To: ports}))
	if got := r.dial(in, true, dialReq{To: []string{netip.AddrPortFrom(box, 443).String()}}); !got[netip.AddrPortFrom(box, 443).String()] {
		t.Error("the device does not reach Serve's port: the check above says nothing")
	}
	own := r.ownSockets(r.tailHolder())
	for _, l := range r.listenersWithInode(r.tailHolder()) {
		switch {
		case l.at == netip.MustParseAddrPort(tailListen) || l.at.Addr() == dockerDNS:
		case own[l.inode] && !l.at.Addr().IsLoopback():
			// tailscaled's own (its peer API, on 0.0.0.0 bound to lo):
			// authenticated by peer, named in the docs.
			t.Logf("tailscaled listens on %s", l.at)
		default:
			t.Errorf("%s listens in sg-tailnet's namespace", l.at)
		}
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

// listened is a listening socket and its inode.
type listened struct {
	at    netip.AddrPort
	inode string
}

// listenersWithInode is listeners' with each socket's inode.
func (r *rig) listenersWithInode(in string) []listened {
	r.t.Helper()
	code, out := r.rawExec(in, "cat", "/proc/net/tcp", "/proc/net/tcp6")
	if code != 0 {
		r.t.Fatalf("/proc/net/tcp in %s: %q", in, out)
	}
	ats := r.listeners(in, true)
	var ls []listened
	i := 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		ls = append(ls, listened{at: ats[i], inode: f[9]})
		i++
	}
	return ls
}

// ownSockets are the inodes of the sockets the processes of container in
// hold (its own pid namespace: none of a container sharing its network).
func (r *rig) ownSockets(in string) map[string]bool {
	r.t.Helper()
	_, out := r.rawExec(in, "sh", "-c", "ls -l /proc/[0-9]*/fd 2>/dev/null")
	own := map[string]bool{}
	for _, f := range strings.Fields(out) {
		if ino, ok := strings.CutPrefix(f, "socket:["); ok {
			own[strings.TrimSuffix(ino, "]")] = true
		}
	}
	return own
}
