//go:build docker

// Integration tests of an allow list in sg-caddy against a real Docker
// daemon, on the rig of stream_test.go. The verifier is a fake: the test
// binary in a container of its own on sg-edge, at an address of the lower
// half (which Docker never allocates), so that these tests run alike on a
// Docker of the host and on Docker Desktop, where the test process cannot
// listen on the edge network. Caddy only dials an address and port; the
// real verifier (internal/agent) listens on the edge gateway.
package ingress_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/moby/moby/client"
)

const (
	allowAppEnv      = "SG_ALLOW_APP"      // the app: its listen address
	allowVerifierEnv = "SG_ALLOW_VERIFIER" // the fake verifier: its table (fakeVerifierConf)
	allowReqArg      = "sg-allow-req"      // the client: one request (allowReq) as JSON
	appControl       = "127.0.0.1:8081"    // the app's count, reached from its own container
	verifierPort     = 7702
	verifierControl  = 7703
	gate             = "sg-gate-token-for-the-test-0123456789"
	inside           = "203.0.113.7"  // in the lists' range
	outside          = "198.51.100.7" // in none
	insideRange      = "203.0.113.0/24"
)

func init() {
	if len(os.Args) == 3 && os.Args[1] == allowReqArg {
		os.Exit(runAllowReq(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == outageArg {
		os.Exit(runOutage(os.Args[2]))
	}
	if addr := os.Getenv(allowAppEnv); addr != "" {
		serveAllowApp(addr)
	}
	if c := os.Getenv(allowVerifierEnv); c != "" {
		serveFakeVerifier(c)
	}
}

// allowReq is one request a container sends. Headers are written as they
// are given (names not canonicalised, a name given twice sent twice).
type allowReq struct {
	URL     string      `json:"url"`
	Host    string      `json:"host,omitempty"`
	Method  string      `json:"method,omitempty"`
	Headers [][2]string `json:"headers,omitempty"`
	Body    string      `json:"body,omitempty"`
	// Raw writes the request byte for byte over TCP, its header names as
	// given: Go's client is not the only client.
	Raw bool `json:"raw,omitempty"`
	// NoFollow answers a redirect itself, its Location in the answer.
	NoFollow bool `json:"no_follow,omitempty"`
	// SNI is the TLS server name of an https request; the Host when "".
	SNI string `json:"sni,omitempty"`
}

type allowResp struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
	Err    string `json:"err,omitempty"`
	// Location is a redirect's (NoFollow); Names the names of the
	// certificate an https answer came with.
	Location string   `json:"location,omitempty"`
	Names    []string `json:"names,omitempty"`
}

func runAllowReq(arg string) int {
	var q allowReq
	r := allowResp{}
	if err := json.Unmarshal([]byte(arg), &q); err != nil {
		r.Err = err.Error()
	} else {
		r = doAllowReq(q)
	}
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	return 0
}

func doAllowReq(q allowReq) allowResp {
	if q.Method == "" {
		q.Method = http.MethodGet
	}
	if q.Raw {
		return rawAllowReq(q)
	}
	req, err := http.NewRequest(q.Method, q.URL, strings.NewReader(q.Body))
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	if q.Body == "" {
		req.Body = nil
	}
	if q.Host != "" {
		req.Host = q.Host
	}
	for _, h := range q.Headers {
		req.Header[h[0]] = append(req.Header[h[0]], h[1])
	}
	c := &http.Client{Timeout: time.Minute}
	if req.URL.Scheme == "https" {
		// The SNI is the Host; the certificate is from Caddy's internal
		// issuer, which the test trusts by reading its names (Names).
		sni := req.Host
		if q.SNI != "" {
			sni = q.SNI
		}
		c.Transport = &http.Transport{TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}
	}
	if q.NoFollow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := c.Do(req)
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := allowResp{Status: resp.StatusCode, Body: string(b), Location: resp.Header.Get("Location")}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		out.Names = resp.TLS.PeerCertificates[0].DNSNames
	}
	return out
}

func rawAllowReq(q allowReq) allowResp {
	u, err := url.Parse(q.URL)
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	addr := u.Host
	if u.Port() == "" {
		addr += ":80"
	}
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", q.Method, u.RequestURI(), q.Host)
	for _, h := range q.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(q.Body), q.Body)
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return allowResp{Err: err.Error()}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return allowResp{Err: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return allowResp{Status: resp.StatusCode, Body: string(body)}
}

// appSaw is what the app echoes of a request.
type appSaw struct {
	Method  string      `json:"method"`
	URI     string      `json:"uri"`
	Headers http.Header `json:"headers"`
	BodyLen int         `json:"body_len"`
}

// serveAllowApp is the app behind the list: it counts every request and
// echoes it. Its count is on appControl, which only its own container
// reaches.
func serveAllowApp(addr string) {
	var n atomic.Int64
	go func() {
		ctl := http.NewServeMux()
		ctl.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, n.Load()) })
		fmt.Fprintln(os.Stderr, http.ListenAndServe(appControl, ctl))
		os.Exit(1)
	}()
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		b, _ := io.ReadAll(r.Body)
		json.NewEncoder(w).Encode(appSaw{Method: r.Method, URI: r.RequestURI, Headers: r.Header, BodyLen: len(b)})
	})
	fmt.Fprintln(os.Stderr, http.ListenAndServe(addr, app))
	os.Exit(1)
}

// fakeVerifierConf is the fake verifier's table: per route id the entries
// that need it, each with the token it wants (Bearer: in Authorization).
type fakeVerifierConf struct {
	Routes map[string][]fakeEntry `json:"routes"`
}

type fakeEntry struct {
	Prefixes []string `json:"prefixes,omitempty"`
	Header   string   `json:"header"`
	Bearer   bool     `json:"bearer,omitempty"`
	Token    string   `json:"token,omitempty"`
	// Tailnet: the peer (Sg-Peer, through the entry) is one of Peers, the
	// tailnet's devices as WhoIs would tell them.
	Tailnet bool     `json:"tailnet,omitempty"`
	Peers   []string `json:"peers,omitempty"`
}

// verifierSaw is what the fake verifier records of a check.
type verifierSaw struct {
	Method  string      `json:"method"`
	URI     string      `json:"uri"`
	Headers http.Header `json:"headers"`
	BodyLen int         `json:"body_len"`
}

// serveFakeVerifier decides as the verifier does (Decision 1), and on its
// control port takes a mode: ok (decide), 500, hang (never answer),
// closed (the port closed), restart?ms=N (closed for N ms, then ok); seen
// lists the checks it got, reset forgets them.
func serveFakeVerifier(raw string) {
	var conf fakeVerifierConf
	if err := json.Unmarshal([]byte(raw), &conf); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var (
		mu   sync.Mutex
		mode = "ok"
		seen []verifierSaw
		srv  *http.Server
	)
	check := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, verifierSaw{Method: r.Method, URI: r.RequestURI, Headers: r.Header.Clone(), BodyLen: len(b)})
		m := mode
		mu.Unlock()
		switch m {
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "hang":
			<-r.Context().Done()
			return
		}
		if r.Method != http.MethodGet || r.RequestURI != ingress.VerifierPath {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, e := range conf.Routes[r.Header.Get("Sg-Route")] {
			if fakeHolds(e, r.Header) {
				return // 200
			}
		}
		w.WriteHeader(http.StatusForbidden)
	})
	open := func() {
		l, err := net.Listen("tcp", ":"+strconv.Itoa(verifierPort))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		s := &http.Server{Handler: check}
		srv = s
		go s.Serve(l)
	}
	open()
	ctl := http.NewServeMux()
	ctl.HandleFunc("/mode", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		m := r.URL.Query().Get("m")
		if m == "closed" && mode != "closed" {
			srv.Close()
		}
		if mode == "closed" && m != "closed" {
			open()
		}
		mode = m
	})
	ctl.HandleFunc("/restart", func(w http.ResponseWriter, r *http.Request) {
		ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
		mu.Lock()
		srv.Close()
		mode = "closed"
		mu.Unlock()
		go func() {
			time.Sleep(time.Duration(ms) * time.Millisecond) // the fake's own downtime, not a test's wait
			mu.Lock()
			open()
			mode = "ok"
			mu.Unlock()
		}()
	})
	ctl.HandleFunc("/seen", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(w).Encode(seen)
	})
	ctl.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = nil
	})
	fmt.Fprintln(os.Stderr, http.ListenAndServe(":"+strconv.Itoa(verifierControl), ctl))
	os.Exit(1)
}

func fakeHolds(e fakeEntry, h http.Header) bool {
	if e.Tailnet && (h.Get("Sg-Via") != "entry" || len(h.Values("Sg-Peer")) != 1 || !slices.Contains(e.Peers, h.Get("Sg-Peer"))) {
		return false
	}
	if len(e.Prefixes) > 0 {
		c, err := netip.ParseAddr(h.Get("Sg-Client"))
		if err != nil || h.Get("Sg-Via") != "entry" || !slices.ContainsFunc(e.Prefixes, func(p string) bool {
			return netip.MustParsePrefix(p).Contains(c)
		}) {
			return false
		}
	}
	if e.Header == "" {
		return true
	}
	v := h.Values("Sg-Token-" + e.Header)
	want := e.Token
	if e.Bearer {
		want = "Bearer " + e.Token
	}
	return len(v) == 1 && v[0] == want && !strings.Contains(v[0], ",")
}

// verifierAddr is the fake verifier's pinned address on the rig's sg-edge.
func (r *rig) verifierAddr() netip.Addr {
	p := netip.MustParsePrefix(r.edgeSubnet)
	b := p.Addr().As4()
	b[3] = 100
	return netip.AddrFrom4(b)
}

func (r *rig) verifierName() string { return "sg-t" + r.id + "-verifier" }

// allowAssignment is the rig's assignment with routes' lists in sg-caddy,
// the counting app as the upstream and the fake verifier on sg-edge.
func (r *rig) allowAssignment(routes []ingress.Route) *model.Assignment {
	r.t.Helper()
	open := slices.Clone(routes)
	for i := range open {
		open[i].Allow = nil
	}
	a := r.assignment(open)
	verifier := netip.AddrPortFrom(r.verifierAddr(), verifierPort).String()
	conf, err := ingress.CaddyConfig(routes, ingress.CaddyOptions{EdgeSubnet: r.edgeSubnet, Verifier: verifier})
	if err != nil {
		r.t.Fatal(err)
	}
	table := fakeVerifierConf{Routes: map[string][]fakeEntry{}}
	for _, rt := range routes {
		if rt.Allow == nil || !rt.Allow.NeedsVerifier() {
			continue
		}
		for _, e := range rt.Allow.Entries {
			if e.Slot < 0 {
				continue
			}
			h := rt.Allow.TokenHeaders[e.Slot]
			fe := fakeEntry{Header: h, Bearer: h == "Authorization", Token: gate}
			for _, p := range e.Prefixes {
				fe.Prefixes = append(fe.Prefixes, p.String())
			}
			table.Routes[rt.Allow.RouteID] = append(table.Routes[rt.Allow.RouteID], fe)
		}
	}
	tb, _ := json.Marshal(table)
	sum := sha256.Sum256(tb)
	for i := range a.Containers {
		c := &a.Containers[i]
		switch c.Name {
		case r.caddy:
			c.Files[0].Content = conf
			if err := resolve.SetConfigHash(c); err != nil {
				r.t.Fatal(err)
			}
		case r.upstream:
			c.Env = map[string]string{allowAppEnv: ":" + upPort}
			c.ConfigHash = "allowapp1"
		}
	}
	a.Containers = append(a.Containers, model.Container{
		Name: r.verifierName(), Image: busybox, Cmd: []string{binDir + "/ingress.test"},
		Env:      map[string]string{allowVerifierEnv: string(tb)},
		Mounts:   []model.Mount{{Volume: "bin", ContainerPath: binDir, ReadOnly: true}},
		Networks: []string{r.edgeNet}, IPv4: map[string]string{r.edgeNet: r.verifierAddr().String()},
		Labels: r.labels("verifier"), ConfigHash: "verifier-" + hex.EncodeToString(sum[:8]),
	})
	return a
}

// send runs q in container in and returns the answer.
func (r *rig) send(in string, q allowReq) allowResp {
	r.t.Helper()
	b, _ := json.Marshal(q)
	var out bytes.Buffer
	if err := r.d.Exec(r.ctx, in, []string{binDir + "/ingress.test", allowReqArg, string(b)}, &out); err != nil {
		r.t.Fatalf("exec in %s: %v %q", in, err, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var resp allowResp
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &resp); err != nil {
		r.t.Fatalf("bad answer %q: %v", out.String(), err)
	}
	return resp
}

// to is a request to host through sg-caddy, with CF-Connecting-IP cf ("":
// none) and the headers given.
func (r *rig) to(host, cf string, headers ...[2]string) allowReq {
	q := allowReq{URL: "http://" + r.caddy + "/echo", Host: host, Headers: headers}
	if cf != "" {
		q.Headers = append([][2]string{{"CF-Connecting-IP", cf}}, q.Headers...)
	}
	return q
}

func bearer(v string) [2]string { return [2]string{"Authorization", "Bearer " + v} }

// count is how many requests the app has had.
func (r *rig) count() int {
	r.t.Helper()
	resp := r.send(r.upstream, allowReq{URL: "http://" + appControl + "/count"})
	n, err := strconv.Atoi(resp.Body)
	if err != nil {
		r.t.Fatalf("count: %+v", resp)
	}
	return n
}

func (r *rig) control(path string) allowResp {
	r.t.Helper()
	resp := r.send(r.clientName, allowReq{URL: fmt.Sprintf("http://%s:%d%s", r.verifierAddr(), verifierControl, path)})
	if resp.Status != http.StatusOK {
		r.t.Fatalf("verifier control %s: %+v", path, resp)
	}
	return resp
}

// startAllow applies routes and waits until sg-caddy serves all of them,
// through open.example.test (open) and the fake verifier answering.
func (r *rig) startAllow(routes ...ingress.Route) {
	r.t.Helper()
	routes = append([]ingress.Route{r.route("open.example.test")}, routes...)
	r.apply(r.allowAssignment(routes))
	r.waitServed("open.example.test")
	testwait.For(r.t, "the fake verifier answering", func() bool {
		resp := r.send(r.clientName, allowReq{URL: fmt.Sprintf("http://%s:%d/seen", r.verifierAddr(), verifierControl)})
		return resp.Status == http.StatusOK
	})
}

// waitServed waits until the app answers through sg-caddy for host.
func (r *rig) waitServed(host string) {
	r.t.Helper()
	testwait.For(r.t, host+" served", func() bool { return r.send(r.clientName, r.to(host, inside)).Status == http.StatusOK })
}

func (r *rig) gated(domain string, l ...spec.AllowEntry) ingress.Route {
	r.t.Helper()
	a, err := ingress.NewAllow(domain, l)
	if err != nil {
		r.t.Fatal(err)
	}
	rt := r.route(domain)
	rt.Allow = a
	return rt
}

func isForbidden(resp allowResp) bool {
	return resp.Status == http.StatusForbidden && resp.Body == ingress.ForbiddenBody
}

func TestRefusedNeverReachesTheApp(t *testing.T) {
	r := newRig(t)
	r.startAllow(
		r.gated("ips.example.test", spec.AllowEntry{IPs: []string{insideRange}}),
		r.gated("token.example.test", spec.AllowEntry{Token: "GATE"}),
		r.gated("header.example.test", spec.AllowEntry{Token: "GATE", Header: "X-Gate"}),
		r.gated("and.example.test", spec.AllowEntry{IPs: []string{insideRange}, Token: "GATE"}),
		// A range that covers the edge subnet (10.253.x.0/24 here, the
		// default 10.254.254.0/24 on a box).
		r.gated("wide.example.test", spec.AllowEntry{IPs: []string{"10.0.0.0/8"}}),
	)
	refused := map[string]func() allowResp{
		// cloudflared's slot sends no CF-Connecting-IP: the client address
		// is cloudflared's own, inside 10.0.0.0/8, and passes nothing.
		"wide, the entry's own address": func() allowResp { return r.send(r.clientName, r.to("wide.example.test", "")) },
		"wide, an unparsable address": func() allowResp {
			return r.send(r.clientName, r.to("wide.example.test", "", [2]string{"CF-Connecting-IP", "not-an-address"}))
		},
		"ips, outside":    func() allowResp { return r.send(r.clientName, r.to("ips.example.test", outside)) },
		"ips, no address": func() allowResp { return r.send(r.clientName, r.to("ips.example.test", "")) },
		"token, none":     func() allowResp { return r.send(r.clientName, r.to("token.example.test", inside)) },
		"token, wrong":    func() allowResp { return r.send(r.clientName, r.to("token.example.test", inside, bearer(gate+"x"))) },
		"token, no scheme": func() allowResp {
			return r.send(r.clientName, r.to("token.example.test", inside, [2]string{"Authorization", gate}))
		},
		"token, in another header": func() allowResp {
			return r.send(r.clientName, r.to("token.example.test", inside, [2]string{"X-Gate", gate}))
		},
		"token, in the query": func() allowResp {
			q := r.to("token.example.test", inside)
			q.URL += "?token=" + gate
			return r.send(r.clientName, q)
		},
		"header, in Authorization": func() allowResp { return r.send(r.clientName, r.to("header.example.test", inside, bearer(gate))) },
		"header, wrong": func() allowResp {
			return r.send(r.clientName, r.to("header.example.test", inside, [2]string{"X-Gate", gate + "x"}))
		},
		"and, token right, outside":     func() allowResp { return r.send(r.clientName, r.to("and.example.test", outside, bearer(gate))) },
		"and, inside, token wrong":      func() allowResp { return r.send(r.clientName, r.to("and.example.test", inside, bearer(gate+"x"))) },
		"and, inside but not the entry": func() allowResp { return r.send(r.stranger, r.to("and.example.test", inside, bearer(gate))) },
	}
	before := r.count()
	for name, send := range refused {
		if resp := send(); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", name, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d refused requests", n-before)
	}
	// Each condition holds when it should.
	admitted := map[string]allowReq{
		"ips":    r.to("ips.example.test", inside),
		"token":  r.to("token.example.test", outside, bearer(gate)),
		"header": r.to("header.example.test", outside, [2]string{"X-Gate", gate}),
		"and":    r.to("and.example.test", inside, bearer(gate)),
		"wide":   r.to("wide.example.test", "10.1.2.3"),
	}
	for name, q := range admitted {
		if resp := r.send(r.clientName, q); resp.Status != http.StatusOK {
			t.Errorf("%s: %+v, want it admitted", name, resp)
		}
	}
	if n := r.count(); n != before+len(admitted) {
		t.Errorf("the app got %d requests, want %d", n-before, len(admitted))
	}
}

// A CF-Connecting-IP in the range, sent from anything but the entry (another
// container on sg-edge, the host through the local port), passes no ips
// entry.
func TestForgedConnectingIPDoesNotPassIPs(t *testing.T) {
	r := newRig(t)
	r.startAllow(r.gated("ips.example.test", spec.AllowEntry{IPs: []string{insideRange}}))
	before := r.count()
	if resp := r.send(r.stranger, r.to("ips.example.test", inside)); !isForbidden(resp) {
		t.Errorf("another sg-edge container: %+v, want the fixed 403", resp)
	}
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/echo", r.port), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "ips.example.test"
	req.Header.Set("CF-Connecting-IP", inside)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("host port: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !isForbidden(allowResp{Status: resp.StatusCode, Body: string(body)}) {
		t.Errorf("host port: HTTP %d %q, want the fixed 403", resp.StatusCode, body)
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d forged requests", n-before)
	}
	if resp := r.send(r.clientName, r.to("ips.example.test", inside)); resp.Status != http.StatusOK {
		t.Errorf("from the entry: %+v, want it admitted", resp)
	}
}

// A container on the app's network whose own address is in the entry's range
// passes no ips entry: it is no entry proxy.
func TestAppContainerNeverPassesIPs(t *testing.T) {
	r := newRig(t)
	r.startAllow(r.gated("ips.example.test", spec.AllowEntry{IPs: []string{r.appSubnet}}))
	before := r.count()
	p := netip.MustParsePrefix(r.appSubnet)
	for name, cf := range map[string]string{"no header": "", "an address in the range": p.Addr().Next().Next().Next().String()} {
		if resp := r.send(r.upstream, r.to("ips.example.test", cf)); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", name, resp)
		}
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d requests from the app network", n-before)
	}
}

// The verifier gets GET VerifierPath with no body and only its headers: no
// cookie, no path, no other header of the client's; the app still gets the
// whole request.
func TestVerifierSeesOnlyItsHeaders(t *testing.T) {
	r := newRig(t)
	const host = "gated.example.test"
	r.startAllow(r.gated(host, spec.AllowEntry{Token: "GATE", Header: "X-Gate"}, spec.AllowEntry{Token: "GATE"}))
	r.control("/reset")
	body := strings.Repeat("body-marker-", 1000)
	q := r.to(host, inside, bearer(gate), [2]string{"Cookie", "s=cookie-marker"}, [2]string{"X-Custom", "custom-marker"},
		[2]string{"Content-Type", "text/plain"})
	q.Method = http.MethodPost
	q.URL = "http://" + r.caddy + "/some/path-marker?q=query-marker"
	q.Body = body
	resp := r.send(r.clientName, q)
	if resp.Status != http.StatusOK {
		t.Fatalf("admitted request: %+v; the verifier saw %s", resp, r.control("/seen").Body)
	}
	var app appSaw
	if err := json.Unmarshal([]byte(resp.Body), &app); err != nil {
		t.Fatal(err)
	}
	if app.Method != http.MethodPost || app.URI != "/some/path-marker?q=query-marker" || app.BodyLen != len(body) {
		t.Errorf("the app got %s %s with %d bytes, want the whole request", app.Method, app.URI, app.BodyLen)
	}
	var seen []verifierSaw
	if err := json.Unmarshal([]byte(r.control("/seen").Body), &seen); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 {
		t.Fatalf("the verifier saw %d checks, want 1: %+v", len(seen), seen)
	}
	s := seen[0]
	if s.Method != http.MethodGet || s.URI != ingress.VerifierPath || s.BodyLen != 0 {
		t.Errorf("the verifier got %s %s with %d bytes, want GET %s and no body", s.Method, s.URI, s.BodyLen, ingress.VerifierPath)
	}
	want := http.Header{
		"Sg-Route": {host}, "Sg-Via": {"entry"}, "Sg-Client": {inside},
		"Sg-Token-Authorization": {"Bearer " + gate}, "Sg-Token-X-Gate": {""},
	}
	for k, v := range s.Headers {
		if !slices.Equal(want[k], v) {
			t.Errorf("the verifier got %s: %q", k, v)
		}
	}
	for k, v := range want {
		if !slices.Equal(s.Headers[k], v) {
			t.Errorf("the verifier got %s %q, want %q", k, s.Headers[k], v)
		}
	}
}

// A request with none of a list's token headers is Caddy's own fixed 403:
// the verifier is never asked, so a flood without a token never reaches
// it. One with a token header, right or wrong, is the verifier's.
func TestNoTokenHeaderNeverAsksTheVerifier(t *testing.T) {
	r := newRig(t)
	const host = "gated.example.test"
	r.startAllow(r.gated(host, spec.AllowEntry{Token: "GATE", Header: "X-Gate"}, spec.AllowEntry{Token: "GATE"}))
	r.control("/reset")
	before := r.count()
	seen := func() []verifierSaw {
		t.Helper()
		var s []verifierSaw
		if err := json.Unmarshal([]byte(r.control("/seen").Body), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for what, q := range map[string]allowReq{
		"no header":                r.to(host, inside),
		"a cookie":                 r.to(host, inside, [2]string{"Cookie", "s=" + gate}),
		"the token in another one": r.to(host, inside, [2]string{"X-Gate-Too", gate}),
		"the token in X_Gate":      r.to(host, inside, [2]string{"X_Gate", gate}),
	} {
		if resp := r.send(r.clientName, q); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", what, resp)
		}
	}
	if s := seen(); len(s) != 0 {
		t.Errorf("the verifier was asked %d times for requests without a token header: %+v", len(s), s)
	}
	for what, q := range map[string]allowReq{
		"a wrong Bearer token": r.to(host, inside, bearer("wrong")),
		"a wrong X-Gate":       r.to(host, inside, [2]string{"X-Gate", "wrong"}),
	} {
		if resp := r.send(r.clientName, q); !isForbidden(resp) {
			t.Errorf("%s: %+v, want the fixed 403", what, resp)
		}
	}
	if s := seen(); len(s) != 2 {
		t.Errorf("the verifier was asked %d times for two requests with a token header, want 2", len(s))
	}
	if resp := r.send(r.clientName, r.to(host, inside, [2]string{"X-Gate", gate})); resp.Status != http.StatusOK {
		t.Errorf("the right token: %+v", resp)
	}
	if n := r.count() - before; n != 1 {
		t.Errorf("the app got %d requests, want the one admitted", n)
	}
}

// The verifier closed, never answering or answering 500: the fixed 403,
// never the app, never a 502.
func TestVerifierDownOrSlowIs403(t *testing.T) {
	r := newRig(t)
	const host = "gated.example.test"
	r.startAllow(r.gated(host, spec.AllowEntry{Token: "GATE"}))
	q := r.to(host, inside, bearer(gate))
	if resp := r.send(r.clientName, q); resp.Status != http.StatusOK {
		t.Fatalf("with the verifier up: %+v", resp)
	}
	before := r.count()
	for _, mode := range []string{"closed", "hang", "500"} {
		r.control("/mode?m=" + mode)
		testwait.For(t, "the fixed 403 with the verifier "+mode, func() bool {
			resp := r.send(r.clientName, q)
			if !isForbidden(resp) {
				t.Logf("verifier %s: %+v", mode, resp)
			}
			return isForbidden(resp)
		})
	}
	if n := r.count(); n != before {
		t.Errorf("the app got %d requests with the verifier away", n-before)
	}
	r.control("/mode?m=ok")
	if resp := r.send(r.clientName, q); resp.Status != http.StatusOK {
		t.Errorf("with the verifier back: %+v", resp)
	}
}

// An app that is down is a 502 behind a list as without one: only the
// verifier's outcome becomes the 403.
func TestAppDownStill502(t *testing.T) {
	r := newRig(t)
	down := func(rt ingress.Route) ingress.Route { rt.Upstream = r.upstream + ":9"; return rt }
	r.startAllow(
		down(r.gated("token.example.test", spec.AllowEntry{Token: "GATE"})),
		down(r.gated("ips.example.test", spec.AllowEntry{IPs: []string{insideRange}})),
	)
	for name, q := range map[string]allowReq{
		"token": r.to("token.example.test", outside, bearer(gate)),
		"ips":   r.to("ips.example.test", inside),
	} {
		if resp := r.send(r.clientName, q); resp.Status != http.StatusBadGateway {
			t.Errorf("%s: %+v, want 502", name, resp)
		}
	}
	if resp := r.send(r.clientName, r.to("token.example.test", outside, bearer(gate+"x"))); !isForbidden(resp) {
		t.Errorf("refused: %+v, want the fixed 403", resp)
	}
}

// Whatever entry admits a request, the token headers of the route (each of
// its spellings) and every Sg- header are gone before the app.
func TestTokenHeaderVariantsStripped(t *testing.T) {
	r := newRig(t)
	const host = "variants.example.test"
	r.startAllow(r.gated(host,
		spec.AllowEntry{IPs: []string{insideRange}},
		spec.AllowEntry{Token: "GATE"},
		spec.AllowEntry{Token: "GATE", Header: "X-Gate"},
		spec.AllowEntry{Token: "GATE", Header: "X-Api-Key"}))
	raw := func(q allowReq) allowReq { q.Raw = true; return q }
	variants := [][2]string{
		{"Authorization", "Bearer variant-marker"}, {"Authorization", "Bearer variant-marker"},
		{"X_Gate", "variant-marker"}, {"x_gate", "variant-marker"}, {"Sg-Route", "variant-marker"},
		{"Sg-Token-X-Gate", "variant-marker"}, {"sg_via", "variant-marker"}, {"Sg-Client", "variant-marker"},
		{"X-Api_Key", "variant-marker"}, {"x_API-key", "variant-marker"}, {"X_api_KEY", "variant-marker"},
		{"x-api-KEY", "variant-marker"},
	}
	// The spellings reach an app that is sent them (the client is raw, not
	// Go's, which would not tell). Caddy 2.11.9 itself drops every header
	// name with _ when it proxies; the deletes are for a Caddy that does
	// not (its image is a setting), and the unit test holds them.
	direct := r.send(r.upstream, allowReq{URL: "http://127.0.0.1:" + upPort + "/echo", Host: "x", Headers: variants, Raw: true})
	var saw appSaw
	if err := json.Unmarshal([]byte(direct.Body), &saw); err != nil {
		t.Fatalf("direct: %+v: %v", direct, err)
	}
	for _, k := range []string{"X-Api_key", "X_api-Key", "X_api_key", "X_gate"} {
		if len(saw.Headers[k]) == 0 {
			t.Errorf("%s did not reach the app sent it directly: %v", k, saw.Headers)
		}
	}
	if resp := r.send(r.clientName, raw(r.to("open.example.test", inside, variants...))); strings.Contains(resp.Body, "X_gate") {
		t.Logf("this Caddy passes header names with _ to an app: the deletes hold them")
	}
	for name, q := range map[string]allowReq{
		"by the address":   raw(r.to(host, inside, variants...)),
		"by Authorization": raw(r.to(host, outside, append([][2]string{bearer(gate)}, variants[2:]...)...)),
		"by X-Gate":        raw(r.to(host, outside, append([][2]string{{"x-gate", gate}}, variants[2:]...)...)),
		"by X-Api-Key":     raw(r.to(host, outside, append([][2]string{{"X-API-KEY", gate}}, variants[2:11]...)...)),
	} {
		resp := r.send(r.clientName, q)
		if resp.Status != http.StatusOK {
			t.Errorf("%s: %+v, want it admitted", name, resp)
			continue
		}
		var app appSaw
		if err := json.Unmarshal([]byte(resp.Body), &app); err != nil {
			t.Fatal(err)
		}
		for k, v := range app.Headers {
			// Any spelling: CGI-style servers read _ as -, in any case.
			l := strings.ReplaceAll(strings.ToLower(k), "_", "-")
			if l == "authorization" || l == "x-gate" || l == "x-api-key" || strings.HasPrefix(l, "sg-") ||
				slices.ContainsFunc(v, func(s string) bool { return strings.Contains(s, "variant-marker") || strings.Contains(s, gate) }) {
				t.Errorf("%s: %s %q reached the app", name, k, v)
			}
		}
	}
}

// The verifier away for less than the try duration (an agent's restart): a
// request that came while its port was closed waits and is admitted. The
// outage is the test's own: the client closes the port, sends the request,
// and opens the port again only after outageHold, while the request is
// still waiting; without a try duration Caddy's first refused dial would
// answer it at once.
func TestVerifierRestartWithinTryDurationAdmits(t *testing.T) {
	r := newRig(t)
	const host = "gated.example.test"
	r.startAllow(r.gated(host, spec.AllowEntry{Token: "GATE"}))
	q := r.to(host, inside, bearer(gate))
	if resp := r.send(r.clientName, q); resp.Status != http.StatusOK {
		t.Fatalf("with the verifier up: %+v", resp)
	}
	ctl := fmt.Sprintf("http://%s:%d/mode?m=", r.verifierAddr(), verifierControl)
	b, _ := json.Marshal(outage{Close: ctl + "closed", Open: ctl + "ok", Check: q})
	var out bytes.Buffer
	if err := r.d.Exec(r.ctx, r.clientName, []string{binDir + "/ingress.test", outageArg, string(b)}, &out); err != nil {
		t.Fatalf("exec: %v %q", err, out.String())
	}
	var got outageResult
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil {
		t.Fatalf("bad answer %q: %v", out.String(), err)
	}
	if got.AnsweredWhileClosed {
		t.Errorf("answered while the verifier's port was closed: %+v", got.Resp)
	}
	if got.Resp.Status != http.StatusOK {
		t.Errorf("during the verifier's restart: %+v, want it admitted", got.Resp)
	}
}

const (
	outageArg  = "sg-allow-outage"
	outageHold = 1500 * time.Millisecond // within try_duration (5 s), past many try_intervals
)

// outage is one restart the client stages: Close, then Check sent, then Open
// once outageHold has passed.
type outage struct {
	Close, Open string
	Check       allowReq
}

type outageResult struct {
	Resp                allowResp
	AnsweredWhileClosed bool
}

func runOutage(arg string) int {
	var o outage
	if err := json.Unmarshal([]byte(arg), &o); err != nil {
		fmt.Println(err)
		return 1
	}
	get := func(u string) error {
		resp, err := http.Get(u)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(o.Close); err != nil {
		fmt.Println(err)
		return 1
	}
	done := make(chan allowResp, 1)
	go func() { done <- doAllowReq(o.Check) }()
	var res outageResult
	select {
	case res.Resp = <-done:
		res.AnsweredWhileClosed = true
	case <-time.After(outageHold): // the staged outage, not a wait for an event
	}
	if err := get(o.Open); err != nil {
		fmt.Println(err)
		return 1
	}
	if !res.AnsweredWhileClosed {
		res.Resp = <-done
	}
	b, _ := json.Marshal(res)
	fmt.Println(string(b))
	return 0
}

// running is each named container's id and start time, as Docker has them.
func (r *rig) running(names ...string) map[string]string {
	r.t.Helper()
	out := map[string]string{}
	for _, n := range names {
		c, err := r.cli.ContainerInspect(r.ctx, n, client.ContainerInspectOptions{})
		if err != nil {
			r.t.Fatal(err)
		}
		if !c.Container.State.Running {
			r.t.Errorf("%s is not running", n)
		}
		out[n] = c.Container.ID + " " + c.Container.State.StartedAt
	}
	return out
}

// keptRunning fails unless every container of before (running's) is the
// one that ran then, started when it was: neither recreated nor restarted.
func (r *rig) keptRunning(what string, before map[string]string) {
	r.t.Helper()
	now := r.running(slices.Collect(maps.Keys(before))...)
	for n, was := range before {
		if now[n] != was {
			r.t.Errorf("%s: %s was recreated or restarted: %s, was %s", what, n, now[n], was)
		}
	}
}

// listOnChangeOff turns a list on, changes it and turns it off on
// b.example.test: sg-caddy reloads each time, and neither it nor the app
// is ever recreated or restarted. The rig's app is first made the counting
// one of allowAssignment (a container of the rig's own, made again for
// that), with no list yet.
func (r *rig) listOnChangeOff(t *testing.T) {
	caddy := r.running(r.caddy)
	r.apply(r.allowAssignment([]ingress.Route{r.route("a.example.test"), r.route("b.example.test")}))
	r.waitServed("b.example.test")
	r.keptRunning("the rig's app made the counting one", caddy)
	before := r.running(r.caddy, r.upstream)
	steps := []struct {
		name   string
		route  ingress.Route
		admit  []allowReq
		refuse []allowReq
	}{
		{"on", r.gated("b.example.test", spec.AllowEntry{IPs: []string{insideRange}}),
			[]allowReq{r.to("b.example.test", inside)}, []allowReq{r.to("b.example.test", outside)}},
		{"changed", r.gated("b.example.test", spec.AllowEntry{IPs: []string{"198.51.100.0/24"}}, spec.AllowEntry{Token: "GATE"}),
			[]allowReq{r.to("b.example.test", outside), r.to("b.example.test", "192.0.2.9", bearer(gate))},
			[]allowReq{r.to("b.example.test", inside)}},
		{"off", r.route("b.example.test"),
			[]allowReq{r.to("b.example.test", inside), r.to("b.example.test", outside)}, nil},
	}
	for _, s := range steps {
		events := r.apply(r.allowAssignment([]ingress.Route{r.route("a.example.test"), s.route}))
		for _, ev := range events {
			if strings.Contains(ev, r.caddy) && strings.Contains(ev, "container") && !strings.Contains(ev, "wrote file") {
				t.Errorf("list %s touched the container: %q", s.name, ev)
			}
		}
		// The reload is Caddy's own, after the file is written.
		testwait.For(t, "the list "+s.name, func() bool {
			for _, q := range s.admit {
				if r.send(r.clientName, q).Status != http.StatusOK {
					return false
				}
			}
			for _, q := range s.refuse {
				if !isForbidden(r.send(r.clientName, q)) {
					return false
				}
			}
			return true
		})
	}
	r.keptRunning("the list on, changed and off", before)
}
