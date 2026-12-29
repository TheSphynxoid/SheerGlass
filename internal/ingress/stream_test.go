//go:build docker

// Integration tests of sg-caddy against a real Docker daemon, applied with
// the Docker runtime. Every object carries sheerglass.test=<id> and the
// driver only sees objects with that label; names carry the id too, so a
// real sg-caddy or sg-edge is never touched. The test binary doubles as the
// upstream server and the HTTP client inside containers (see TestMain).
// Run: GOOS=linux go test -c -tags docker ./internal/ingress
// then, from any directory: wsl -e ./ingress.test -test.v -test.timeout 30m
package ingress_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	rtdocker "github.com/TheSphynxoid/sheerglass/internal/runtime/docker"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

const (
	testLabel   = "sheerglass.test"
	upstreamEnv = "SG_INGRESS_UPSTREAM"
	clientArg   = "sg-client"
	busybox     = "busybox:latest"
	binDir      = "/sg"
	upPort      = "8080"
)

func TestMain(m *testing.M) {
	// Client first: an exec in the upstream container inherits its env.
	if len(os.Args) == 5 && os.Args[1] == clientArg {
		os.Exit(runClient(os.Args[2], os.Args[3], os.Args[4]))
	}
	if addr := os.Getenv(upstreamEnv); addr != "" {
		serveUpstream(addr)
		return
	}
	os.Exit(m.Run())
}

// serveUpstream is the app behind sg-caddy: /headers echoes the request
// headers and peer, /stream?bytes=N&rate=R sends N bytes at R bytes/s.
// It sets no timeouts.
func serveUpstream(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"headers": r.Header, "remote": r.RemoteAddr})
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		rate, _ := strconv.ParseInt(r.URL.Query().Get("rate"), 10, 64)
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		chunk := make([]byte, 256<<10)
		start := time.Now()
		var sent int64
		for sent < n {
			k := min(int64(len(chunk)), n-sent)
			if _, err := w.Write(chunk[:k]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			sent += k
			if ahead := time.Duration(float64(sent)/float64(rate)*float64(time.Second)) - time.Since(start); ahead > 0 {
				time.Sleep(ahead)
			}
		}
	})
	srv := &http.Server{Addr: addr, Handler: mux}
	fmt.Fprintln(os.Stderr, srv.ListenAndServe())
	os.Exit(1)
}

// credentialHeaders are the headers with credentials every client sends:
// the access logs keep none of them.

var credentialHeaders = map[string]string{
	"Authorization": "Bearer sg-auth-marker", "Cookie": "s=sg-cookie-marker",
	"Cf-Access-Jwt-Assertion": "sg-jwt-marker", "X-Api-Key": "sg-key-marker",
}

// forgedIP is what every client sends in the client-address headers no peer
// may set (forgeClientIPHeaders).
const forgedIP = "198.51.100.99"

// forgeClientIPHeaders sets every other client-address header an upstream
// might trust to forgedIP, as a hostile client would.
func forgeClientIPHeaders(h http.Header) {
	h.Set("X-Real-IP", forgedIP)
	h.Set("X-Forwarded-For", forgedIP)
	h.Set("True-Client-IP", forgedIP)
	h.Set("Forwarded", "for="+forgedIP)
	h.Set("X-Client-IP", forgedIP)
	// Cloudflare's headers past the ones it always sets, and the same
	// names written with _, which some app servers read as the - ones.
	h.Set("Cf-Client-Cert-Sha256", forgedIP)
	for _, k := range underscored {
		h[k] = []string{forgedIP}
	}
}

// underscored are client-address and Cloudflare headers written with _ for
// -, as a client may send them (sent as they are, not canonicalised).
var underscored = []string{"cf_access_authenticated_user_email", "CF_CONNECTING_IP", "x_forwarded_for", "X_Real_IP", "True_Client_IP"}

// runClient GETs url with Host host, CF-Connecting-IP cfIP and forged
// client-address headers, with no timeout, and prints the status and
// either the body (small) or its size.
func runClient(url, host, cfIP string) int {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	req.Host = host
	req.Header.Set("CF-Connecting-IP", cfIP)
	forgeClientIPHeaders(req.Header)
	for k, v := range credentialHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	defer resp.Body.Close()
	if strings.HasSuffix(req.URL.Path, "/stream") {
		n, err := io.Copy(io.Discard, resp.Body)
		fmt.Printf("status=%d bytes=%d err=%v\n", resp.StatusCode, n, err)
		return 0
	}
	b, _ := io.ReadAll(resp.Body)
	fmt.Printf("status=%d\n%s", resp.StatusCode, b)
	return 0
}

type rig struct {
	t                      *testing.T
	d                      *rtdocker.Driver
	cli                    *client.Client
	ctx                    context.Context
	id                     string
	edgeSubnet, appSubnet  string
	port                   int
	caddy, edgeNet, appNet string
	upstream, clientName   string
	stranger               string
	// edgeOnly: the direct rig's sg-caddypublic is on sg-edge alone, as on
	// a box (directAssignment).
	edgeOnly bool
}

func newRig(t *testing.T) *rig {
	t.Helper()
	b := make([]byte, 4)
	rand.Read(b)
	id := hex.EncodeToString(b)
	root := t.TempDir()
	d, err := rtdocker.New(root)
	if err != nil {
		t.Fatal(err)
	}
	d.Selector = map[string]string{testLabel: id}
	// What the node reaches resolves here, never through the network.
	d.LookupHost = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	d.AuthFile = filepath.Join(root, "no-such-config.json")
	cli, err := client.New(client.FromEnv)
	if err != nil {
		t.Fatal(err)
	}
	// A daemon whose containers run in a pid namespace of its own (Docker
	// Desktop's) has none of their processes here: the tailnet pair's
	// routes are read through the container then, as a test may.
	if info, err := cli.Info(context.Background(), client.InfoOptions{}); err == nil && strings.Contains(info.Info.OperatingSystem, "Docker Desktop") {
		d.RouteRead = func(ctx context.Context, name string, _ int, file string) (string, error) {
			var sb strings.Builder
			err := d.Exec(ctx, name, []string{"cat", "/proc/net/" + file}, &sb)
			return sb.String(), err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	x, _ := rand.Int(rand.Reader, big.NewInt(250))
	p, _ := rand.Int(rand.Reader, big.NewInt(10000))
	r := &rig{
		t: t, d: d, cli: cli, ctx: ctx, id: id,
		edgeSubnet: fmt.Sprintf("10.253.%d.0/24", x.Int64()+1),
		appSubnet:  fmt.Sprintf("10.252.%d.0/24", x.Int64()+1),
		port:       30000 + int(p.Int64()),
		caddy:      "sg-caddy-test-" + id, edgeNet: "sg-edge-test-" + id,
		appNet: "sg-t" + id + "-app", upstream: "sg-t" + id + "-up", clientName: "sg-t" + id + "-client",
		stranger: "sg-t" + id + "-stranger",
	}
	t.Cleanup(func() {
		defer cancel()
		r.cleanup()
	})
	// The test binary runs in the upstream and client containers.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "volumes", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "volumes", "bin", "ingress.test"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

// cleanup removes the containers and networks carrying this test's label.
func (r *rig) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := make(client.Filters).Add("label", testLabel+"="+r.id)
	if cs, err := r.cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: f}); err == nil {
		for _, c := range cs.Items {
			r.cli.ContainerRemove(ctx, c.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		}
	}
	if ns, err := r.cli.NetworkList(ctx, client.NetworkListOptions{Filters: f}); err == nil {
		for _, n := range ns.Items {
			r.cli.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{})
		}
	}
	r.cli.Close()
	r.d.Close()
}

func (r *rig) labels(svc string) map[string]string {
	return map[string]string{
		resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "t" + r.id,
		resolve.LabelDeployment: "dep1", resolve.LabelService: svc,
	}
}

// assignment is sg-caddy (renamed for the test, no cloudflared) routing
// routes, an upstream on the app network, a client on sg-edge at
// cloudflared's pinned address (standing in for cloudflared) and a stranger
// on sg-edge at an address Docker picks.
func (r *rig) assignment(routes []ingress.Route) *model.Assignment {
	r.t.Helper()
	conf := config.IngressConf{EdgeSubnet: r.edgeSubnet, LocalPort: r.port, CaddyImage: "caddy:2"}
	cs, nets, err := ingress.Platform(conf, "default", "dep1", routes, []string{r.appNet}, "", nil, false, ingress.PlatformOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	caddy := cs[0]
	caddy.Name = r.caddy
	caddy.Networks[0] = r.edgeNet
	if err := resolve.SetConfigHash(&caddy); err != nil {
		r.t.Fatal(err)
	}
	edge := nets[0]
	edge.Name = r.edgeNet
	cfdIP, _, err := ingress.EdgeAddresses(r.edgeSubnet)
	if err != nil {
		r.t.Fatal(err)
	}
	binMount := []model.Mount{{Volume: "bin", ContainerPath: binDir, ReadOnly: true}}
	return &model.Assignment{
		Containers: []model.Container{
			{Name: r.upstream, Image: busybox, Cmd: []string{binDir + "/ingress.test"},
				Env: map[string]string{upstreamEnv: ":" + upPort}, Mounts: binMount,
				Networks: []string{r.appNet}, Labels: r.labels("up"), ConfigHash: "up1"},
			{Name: r.clientName, Image: busybox, Cmd: []string{"sleep", "3600"}, Mounts: binMount,
				Networks: []string{r.edgeNet}, IPv4: map[string]string{r.edgeNet: cfdIP.String()},
				Labels: r.labels("client"), ConfigHash: "client1"},
			{Name: r.stranger, Image: busybox, Cmd: []string{"sleep", "3600"}, Mounts: binMount,
				Networks: []string{r.edgeNet}, Labels: r.labels("stranger"), ConfigHash: "stranger1"},
			caddy,
		},
		Networks: []model.NetworkSpec{edge, {Name: r.appNet, IPv4Subnet: r.appSubnet, Labels: r.labels("net")}},
		Volumes:  []model.VolumeSpec{{Name: "bin", Path: "bin"}},
	}
}

func (r *rig) apply(a *model.Assignment) []string {
	r.t.Helper()
	var events []string
	for {
		rep, err := r.d.Apply(r.ctx, a)
		if err != nil {
			r.t.Fatalf("apply: %v (events %v)", err, rep.Events)
		}
		events = append(events, rep.Events...)
		// An image the node had to pull first: applied again once it has it.
		if !slices.ContainsFunc(slices.Collect(maps.Values(rep.Held)), runtime.Waits) {
			if len(rep.Held) > 0 {
				r.t.Fatalf("apply held %q", rep.Held)
			}
			return events
		}
		select {
		case <-r.d.Wake():
		case <-r.ctx.Done():
			r.t.Fatalf("apply: waited for an image: %v", r.ctx.Err())
		}
	}
}

func (r *rig) route(domain string) ingress.Route {
	return ingress.Route{Domain: domain, Upstream: r.upstream + ":" + upPort}
}

// get runs the client in container in against sg-caddy. Only r.clientName
// (cloudflared's address) is trusted; r.stranger (elsewhere on sg-edge) and
// r.upstream (an app network) are not.
func (r *rig) get(in, host, path, cfIP string) (string, error) {
	var out bytes.Buffer
	err := r.d.Exec(r.ctx, in, []string{binDir + "/ingress.test", clientArg, "http://" + r.caddy + path, host, cfIP}, &out)
	return out.String(), err
}

// waitRoute waits until sg-caddy routes host (Caddy starting or reloading).
func (r *rig) waitRoute(host string) {
	r.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		out, err := r.get(r.clientName, host, "/headers", "192.0.2.1")
		if err == nil && strings.HasPrefix(out, "status=200") {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%s not routed: %q %v", host, out, err)
		}
		time.Sleep(time.Second)
	}
}

type echoed struct {
	Headers http.Header `json:"headers"`
	Remote  string      `json:"remote"`
}

func (r *rig) headers(in, host, cfIP string) echoed {
	r.t.Helper()
	out, err := r.get(in, host, "/headers", cfIP)
	if err != nil {
		r.t.Fatalf("get: %v %q", err, out)
	}
	_, body, _ := strings.Cut(out, "\n")
	var e echoed
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		r.t.Fatalf("bad echo %q: %v", out, err)
	}
	return e
}

// fromHost sends the request through sg-caddy's host port on 127.0.0.1,
// which reaches Caddy from the sg-edge gateway.
func (r *rig) fromHost(host, cfIP string) echoed {
	r.t.Helper()
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/headers", r.port), nil)
	if err != nil {
		r.t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("CF-Connecting-IP", cfIP)
	forgeClientIPHeaders(req.Header)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatalf("host port: %v", err)
	}
	defer resp.Body.Close()
	var e echoed
	if err := json.NewDecoder(resp.Body).Decode(&e); err != nil || resp.StatusCode != 200 {
		r.t.Fatalf("host port: HTTP %d, %v", resp.StatusCode, err)
	}
	return e
}

// noForgedClientIP checks that the forged client-address headers did not
// reach the upstream: True-Client-IP, Forwarded and X-Client-IP are gone
// and X-Real-IP is the one client IP.
func noForgedClientIP(t *testing.T, from string, e echoed, clientIP string) {
	t.Helper()
	for _, h := range []string{"True-Client-IP", "Forwarded", "X-Client-IP"} {
		if got := e.Headers.Values(h); len(got) != 0 {
			t.Errorf("%s: forged %s reached the upstream: %q", from, h, got)
		}
	}
	if got := e.Headers.Values("X-Real-IP"); len(got) != 1 || got[0] != clientIP {
		t.Errorf("%s: X-Real-IP = %q, want %s", from, got, clientIP)
	}
	for k := range e.Headers {
		if strings.Contains(k, "_") {
			t.Errorf("%s: %s reached the upstream", from, k)
		}
	}
}

func TestClientIPReachesUpstream(t *testing.T) {
	const forged = "198.51.100.66"
	r := newRig(t)
	r.apply(r.assignment([]ingress.Route{r.route("a.example.test")}))
	r.waitRoute("a.example.test")

	// From cloudflared's pinned address: CF-Connecting-IP passes unchanged
	// and is the one X-Forwarded-For entry.
	e := r.headers(r.clientName, "a.example.test", "203.0.113.7")
	if got := e.Headers.Values("Cf-Connecting-Ip"); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Errorf("CF-Connecting-IP at upstream = %q, want unchanged 203.0.113.7", got)
	}
	if got := e.Headers.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Errorf("X-Forwarded-For at upstream = %q, want 203.0.113.7", got)
	}
	noForgedClientIP(t, "cloudflared", e, "203.0.113.7")
	if got := e.Headers.Values("Cf-Client-Cert-Sha256"); len(got) != 1 {
		t.Errorf("from cloudflared, Cf-Client-Cert-Sha256 = %q, want it passed", got)
	}

	// From anywhere else a forged CF-Connecting-IP is deleted, and
	// X-Forwarded-For is the one real peer address.
	untrusted := map[string]func() echoed{
		"host port (sg-edge gateway)": func() echoed { return r.fromHost("a.example.test", forged) },
		"app network container":       func() echoed { return r.headers(r.upstream, "a.example.test", forged) },
		"other sg-edge container":     func() echoed { return r.headers(r.stranger, "a.example.test", forged) },
	}
	for from, get := range untrusted {
		e := get()
		for k := range e.Headers {
			if strings.HasPrefix(strings.ToLower(k), "cf") {
				t.Errorf("%s: forged %s reached the upstream", from, k)
			}
		}
		got := e.Headers.Values("X-Forwarded-For")
		if len(got) != 1 || got[0] == forged || got[0] == forgedIP || strings.Contains(got[0], ",") {
			t.Errorf("%s: X-Forwarded-For = %q, want the single peer address", from, got)
		}
		if len(got) == 1 {
			noForgedClientIP(t, from, e, got[0])
		}
	}
	// Unknown hosts get 404.
	if out, err := r.get(r.clientName, "nobody.example.test", "/headers", "192.0.2.1"); err != nil || !strings.HasPrefix(out, "status=404") {
		t.Errorf("unknown host: %q %v", out, err)
	}
}

func TestRouteChangeReloadsWithoutRestart(t *testing.T) {
	r := newRig(t)
	r.apply(r.assignment([]ingress.Route{r.route("a.example.test")}))
	r.waitRoute("a.example.test")
	loud := r.route("b.example.test")
	loud.LogPaths = true
	events := r.apply(r.assignment([]ingress.Route{r.route("a.example.test"), loud}))
	for _, ev := range events {
		if strings.Contains(ev, r.caddy) && strings.Contains(ev, "container") && !strings.Contains(ev, "wrote file") {
			t.Errorf("route change touched the container: %q", ev)
		}
	}
	if !strings.Contains(strings.Join(events, "\n"), "wrote file "+ingress.CaddyConfigPath) {
		t.Errorf("caddy.json not rewritten: %v", events)
	}
	r.waitRoute("b.example.test")

	// The reloaded config is live, and its logs keep URIs only for the
	// LogPaths route.
	for host, q := range map[string]string{"a.example.test": "quiet-sh4re-token", "b.example.test": "loud-path-marker"} {
		if out, err := r.get(r.clientName, host, "/headers?token="+q, "192.0.2.1"); err != nil || !strings.HasPrefix(out, "status=200") {
			t.Fatalf("%s: %q %v", host, out, err)
		}
	}
	var logs string
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(logs, "loud-path-marker") && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		logs = r.logs(r.caddy)
	}
	if !strings.Contains(logs, "loud-path-marker") {
		t.Errorf("LogPaths route's URI not in Caddy's logs:\n%s", logs)
	}
	if strings.Contains(logs, "quiet-sh4re-token") {
		t.Errorf("URI of a route without LogPaths reached Caddy's logs:\n%s", logs)
	}
	// Neither log keeps a request header, one with a credential included.
	if strings.Contains(logs, `"Go-http-client`) {
		t.Errorf("a request header reached Caddy's logs:\n%s", logs)
	}
	for k, v := range credentialHeaders {
		_, marker, _ := strings.Cut(v, "sg-")
		if strings.Contains(logs, marker) {
			t.Errorf("%s reached Caddy's logs:\n%s", k, logs)
		}
	}
	// A list turned on, changed and turned off: reloads, never a restart.
	r.listOnChangeOff(t)
}

// TestFallbackUpstreamAcrossRename: a route whose upstream is a name
// nothing runs under yet, with the running container's name as its
// fallback, is served by the fallback; once the container is renamed (with
// Docker's rename, live) to the upstream's name, the same config serves it
// under the new name, the old one failing at DNS. Every request answers
// 200, before, at and after the rename: Caddy is never left without an
// upstream.
func TestFallbackUpstreamAcrossRename(t *testing.T) {
	r := newRig(t)
	const host = "renamed.example.test"
	renamed := r.upstream + "-new"
	route := ingress.Route{Domain: host, Upstream: renamed + ":" + upPort, Fallback: r.upstream + ":" + upPort}
	r.apply(r.assignment([]ingress.Route{route}))
	r.waitRoute(host)
	all200 := func(when string, n int) {
		t.Helper()
		for i := range n {
			out, err := r.get(r.clientName, host, "/headers", "192.0.2.1")
			if err != nil || !strings.HasPrefix(out, "status=200") {
				t.Fatalf("%s, request %d: %q %v", when, i, out, err)
			}
		}
	}
	all200("before the rename (the fallback)", 5)
	if _, err := r.cli.ContainerRename(r.ctx, r.upstream, client.ContainerRenameOptions{NewName: renamed}); err != nil {
		t.Fatal(err)
	}
	all200("after the rename (the upstream)", 10)
}

// logs returns a container's stdout and stderr.
func (r *rig) logs(name string) string {
	r.t.Helper()
	rc, err := r.cli.ContainerLogs(r.ctx, name, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		r.t.Fatal(err)
	}
	defer rc.Close()
	var out bytes.Buffer
	if _, err := stdcopy.StdCopy(&out, &out, rc); err != nil {
		r.t.Fatal(err)
	}
	return out.String()
}

func TestStreamsLargeSlowDownload(t *testing.T) {
	const size, rate = 2 << 30, 8 << 20 // 2 GiB at 8 MiB/s: about 256 s
	r := newRig(t)
	r.apply(r.assignment([]ingress.Route{r.route("dl.example.test")}))
	r.waitRoute("dl.example.test")
	start := time.Now()
	out, err := r.get(r.clientName, "dl.example.test", fmt.Sprintf("/stream?bytes=%d&rate=%d", size, rate), "203.0.113.7")
	took := time.Since(start)
	if err != nil {
		t.Fatalf("download: %v %q", err, out)
	}
	want := fmt.Sprintf("status=200 bytes=%d err=<nil>", size)
	if strings.TrimSpace(out) != want {
		t.Errorf("download = %q, want %q", strings.TrimSpace(out), want)
	}
	if took <= 60*time.Second {
		t.Errorf("download took %v; it must outlast 60 s to prove no timeout fired", took)
	}
	t.Logf("2 GiB through sg-caddy in %v", took.Round(time.Second))
}
