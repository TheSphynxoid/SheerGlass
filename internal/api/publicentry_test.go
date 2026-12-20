package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// entryFor is a PublicEntry in mode, for host, trusting the peers.
func entryFor(mode, host string, peers ...string) PublicEntry {
	var ps []netip.Addr
	for _, p := range peers {
		ps = append(ps, netip.MustParseAddr(p))
	}
	return PublicEntry{
		Peers: func() []netip.Addr { return ps },
		Host:  func() string { return host },
		Mode:  func() string { return mode },
	}
}

// serve runs one request through h as a TCP peer at remote with header.
func serve(h http.Handler, remote string, hdr http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPublicClientAddrOnlyFromPinnedPeer(t *testing.T) {
	var ran bool
	var got string
	var left http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran, got, left = true, ClientAddr(r), r.Header.Clone()
		if !IsPublic(r.Context()) {
			t.Error("a public request is not marked public")
		}
	})
	h := entryFor("tunnel", "sheerglass.example.net", "172.30.0.3").Wrap(next)
	const pinnedPeer = "172.30.0.3:51000"
	xff := func(v ...string) http.Header { return http.Header{"X-Forwarded-For": v} }
	cases := []struct {
		name   string
		remote string
		hdr    http.Header
		code   int
		client string
	}{
		{"pinned peer", pinnedPeer, xff("203.0.113.9"), 200, "203.0.113.9"},
		{"rightmost wins", pinnedPeer, xff("198.51.100.1, 203.0.113.9"), 200, "203.0.113.9"},
		{"rightmost of two lines", pinnedPeer, xff("198.51.100.1", "203.0.113.9"), 200, "203.0.113.9"},
		{"ipv6 client", pinnedPeer, xff("2001:db8::7"), 200, "2001:db8::7"},
		{"mapped client", pinnedPeer, xff("::ffff:203.0.113.9"), 200, "203.0.113.9"},
		{"unpinned peer", "172.30.0.9:51000", xff("203.0.113.9"), 403, ""},
		{"the host itself", "127.0.0.1:51000", xff("203.0.113.9"), 403, ""},
		{"no peer address", "garbage", xff("203.0.113.9"), 403, ""},
		{"no XFF", pinnedPeer, nil, 400, ""},
		{"junk XFF", pinnedPeer, xff("junk"), 400, ""},
		{"empty XFF", pinnedPeer, xff(""), 400, ""},
		{"trailing junk", pinnedPeer, xff("203.0.113.9, junk"), 400, ""},
		{"zoned address", pinnedPeer, xff("fe80::1%eth0"), 400, ""},
	}
	for _, c := range cases {
		ran, got = false, ""
		w := serve(h, c.remote, c.hdr)
		if w.Code != c.code {
			t.Errorf("%s: status %d, want %d", c.name, w.Code, c.code)
		}
		if c.code != 200 {
			if ran {
				t.Errorf("%s: the handler ran", c.name)
			}
			continue
		}
		if got != c.client {
			t.Errorf("%s: client %q, want %q", c.name, got, c.client)
		}
	}
	// Forged client-address headers are neither used nor passed on.
	hdr := xff("203.0.113.9")
	for _, h := range []string{"CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "Forwarded", "X-Client-IP", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		hdr.Set(h, "192.0.2.66")
	}
	if w := serve(h, pinnedPeer, hdr); w.Code != 200 || got != "203.0.113.9" {
		t.Fatalf("forged headers: %d, client %q", w.Code, got)
	}
	for _, name := range forwardedHeaders {
		if v := left.Get(name); v != "" {
			t.Errorf("%s reached the handler: %q", name, v)
		}
	}
}

func TestPublicOffAnswers404(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the handler ran with the public entry off")
	})
	hdr := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	for _, c := range []struct{ mode, host string }{
		{"off", "sheerglass.example.net"}, {"", "sheerglass.example.net"}, {"tunnel", ""}, {"direct", ""},
	} {
		h := entryFor(c.mode, c.host, "172.30.0.3").Wrap(next)
		for _, path := range []string{"/", "/llms.txt", "/v1/status", "/assets/app.css"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.RemoteAddr = "172.30.0.3:1"
			r.Header = hdr.Clone()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 404 {
				t.Errorf("mode %q host %q GET %s: %d, want 404", c.mode, c.host, path, w.Code)
			}
			if w.Header().Get("Strict-Transport-Security") != "" {
				t.Errorf("mode %q: HSTS sent while the entry is off", c.mode)
			}
		}
	}
	// A nil field fails closed.
	if w := serve(PublicEntry{}.Wrap(next), "172.30.0.3:1", hdr); w.Code != 404 {
		t.Errorf("a zero PublicEntry: %d, want 404", w.Code)
	}
}

func TestPublicEntryReadsItsSettingsPerRequest(t *testing.T) {
	mode := "off"
	e := entryFor("", "h.example.net", "172.30.0.3")
	e.Mode = func() string { return mode }
	h := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	hdr := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	if w := serve(h, "172.30.0.3:1", hdr); w.Code != 404 {
		t.Fatalf("off: %d", w.Code)
	}
	mode = "direct"
	if w := serve(h, "172.30.0.3:1", hdr); w.Code != 200 {
		t.Fatalf("direct: %d", w.Code)
	}
}

func TestPublicResponsesCarryHSTS(t *testing.T) {
	h := entryFor("tunnel", "h.example.net", "172.30.0.3").Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusNotFound)
	}))
	hdr := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	w := serve(h, "172.30.0.3:1", hdr)
	if got := w.Header().Get("Strict-Transport-Security"); got != "max-age=15552000" {
		t.Errorf("HSTS = %q", got)
	}
}

// publicAPI is the API as the public listener serves it, behind the entry
// pinning 127.0.0.1 (the httptest server's own peer address).
func publicAPI(t *testing.T, f *fixture) *httptest.Server {
	t.Helper()
	h := entryFor("tunnel", "h.example.net", "127.0.0.1").Wrap(NewServer(f.srv.Service(), PublicSurface(nil)).Handler())
	hs := httptest.NewServer(h)
	t.Cleanup(hs.Close)
	return hs
}

func signInVia(t *testing.T, base, client string, body SignInBody) int {
	t.Helper()
	b, _ := json.Marshal(body)
	r, err := http.NewRequest(http.MethodPost, base+"/v1/signin", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	if client != "" {
		r.Header.Set("X-Forwarded-For", client)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestPublicSignInLimitsAreByClient(t *testing.T) {
	f, clock := signInFixture(t)
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	hs := publicAPI(t, f)
	// The client A tries unknown accounts until its address is limited.
	for i := range addressLimitAfter + 1 {
		if got := signInVia(t, hs.URL, addrA, SignInBody{Account: fmt.Sprintf("nobody%d", i), Password: "wrong password!", TOTP: "000000"}); got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	good := func() SignInBody {
		return SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())}
	}
	if got := signInVia(t, hs.URL, addrA, good()); got != 401 {
		t.Errorf("a limited client signed in: %d", got)
	}
	clock.Add(30 * time.Second)
	// Another client, through the same proxy, is not limited.
	if got := signInVia(t, hs.URL, addrB, good()); got != 200 {
		t.Errorf("another client: %d, want 200", got)
	}
	// Both the refusals and the success name the client, not the proxy.
	for _, action := range []string{"signin.refuse", "signin"} {
		es := auditEntries(t, f, platformOrg, action)
		if len(es) == 0 {
			t.Fatalf("no %s entries", action)
		}
		for _, e := range es {
			if a := e.Data["addr"]; a != addrA && a != addrB {
				t.Errorf("%s entry addr = %v, want a client address", action, a)
			}
		}
	}
}

// The public listener refuses an IPv6 client per /64 (its own network),
// and only slows per /48: each /64 of a /48 has its own address count, and
// the failures of one account from them share one pair count.
func TestIPv6ClientsCountPerSlash64AndSlowPerSlash48(t *testing.T) {
	f, _ := signInFixture(t)
	hs := publicAPI(t, f)
	for _, c := range []string{"2001:db8:0:1::1", "2001:db8:0:1:ffff::2", "2001:db8:0:2::3"} {
		signInVia(t, hs.URL, c, SignInBody{Account: "nobody", Password: "wrong password!", TOTP: "000000"})
	}
	ctx := context.Background()
	count := func(key string) int {
		n, err := f.st.ReserveLoginAttempt(ctx, key, time.Now(), loginWindow, addressLimitAfter+100)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("addr:2001:db8:0:1::/64"); n != 3 { // two attempts and this probe
		t.Errorf("the first /64 counted %d with its probe, want 3", n)
	}
	if n := count("addr:2001:db8:0:2::/64"); n != 2 {
		t.Errorf("the second /64 counted %d with its probe, want 2", n)
	}
	pair := accountKey(WithPublic(ctx), f.srv.Service().unknownSubject("nobody")) + "|2001:db8::/48"
	if n := count(pair); n != 4 { // three attempts from the /48 and this probe
		t.Errorf("the /48's pair counted %d with its probe, want 4", n)
	}
	// The audit entry keeps the full address.
	var full bool
	for _, e := range auditEntries(t, f, platformOrg, "signin.refuse") {
		full = full || e.Data["addr"] == "2001:db8:0:1:ffff::2"
	}
	if !full {
		t.Error("no refusal names the client's full IPv6 address")
	}
}

func TestPrivateListenerIgnoresForwardedHeaders(t *testing.T) {
	f, _ := signInFixture(t)
	for _, h := range []string{"X-Forwarded-For", "CF-Connecting-IP", "Forwarded", "X-Real-IP", "True-Client-IP"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "100.64.0.7:4000"
		r.Header.Set(h, "203.0.113.9")
		if got := ClientAddr(r); got != "100.64.0.7" {
			t.Errorf("%s changed the client address: %q", h, got)
		}
	}
	// And through the private server: the audit entry names the TCP peer.
	b, _ := json.Marshal(SignInBody{Account: "nobody", Password: "wrong password!", TOTP: "000000"})
	r, _ := http.NewRequest(http.MethodPost, f.http.URL+"/v1/signin", bytes.NewReader(b))
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	es := auditEntries(t, f, platformOrg, "signin.refuse")
	if len(es) != 1 || es[0].Data["addr"] != "127.0.0.1" {
		t.Errorf("refusals = %+v, want one from 127.0.0.1", es)
	}
}

// The sign-in path through the public entry still keeps secrets out of logs
// and audit entries.
func TestPublicSignInNeverLogsSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f, clock := signInFixture(t)
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	hs := publicAPI(t, f)
	const wrong = "Tr0ub4dor&3-wrong-one"
	good := totpAt(secret, clock.Now())
	signInVia(t, hs.URL, addrA, SignInBody{Account: "dana", Password: wrong, TOTP: good})
	if got := signInVia(t, hs.URL, addrA, SignInBody{Account: "dana", Password: danaPassword, TOTP: good}); got != 200 {
		t.Fatalf("sign-in: %d", got)
	}
	for _, action := range []string{"signin.refuse", "signin"} {
		for _, e := range auditEntries(t, f, platformOrg, action) {
			b, _ := json.Marshal([]any{e.Actor, e.Target, e.Data})
			for _, s := range []string{danaPassword, wrong, good} {
				if strings.Contains(string(b), s) {
					t.Errorf("audit entry %s carries a secret: %s", action, b)
				}
			}
		}
	}
	for _, s := range []string{danaPassword, wrong, good} {
		if strings.Contains(buf.String(), s) {
			t.Errorf("log carries a secret: %q", buf.String())
		}
	}
}

func TestPublicEntryEnablesOnlyKnownModes(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	hdr := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	for mode, want := range map[string]int{"tunnel": 200, "direct": 200, "off": 404, "": 404, "Tunnel": 404, "on": 404, "true": 404} {
		if w := serve(entryFor(mode, "h.example.net", "172.30.0.3").Wrap(next), "172.30.0.3:1", hdr); w.Code != want {
			t.Errorf("mode %q: %d, want %d", mode, w.Code, want)
		}
	}
}

// withClient is h as PublicEntry.Wrap would call it: with a client address.
func withClient(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(WithClientAddr(r.Context(), netip.MustParseAddr("203.0.113.9"))))
	})
}

// A request the tunnel reports as plain http is refused, never served; one
// reported as https (or with no report) is served.
func TestPublicRefusesARequestThePeerReportsAsHTTP(t *testing.T) {
	ran := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ran = true })
	h := entryFor("tunnel", "sheerglass.example.net", "172.30.0.3").Wrap(next)
	const peer = "172.30.0.3:51000"
	cases := []struct {
		name string
		hdr  http.Header
		code int
	}{
		{"https", http.Header{"X-Forwarded-For": {"203.0.113.9"}, "X-Forwarded-Proto": {"https"}}, 200},
		{"no report", http.Header{"X-Forwarded-For": {"203.0.113.9"}}, 200},
		{"forwarded http alone", http.Header{"X-Forwarded-For": {"203.0.113.9"}, "X-Forwarded-Proto": {"http"}}, 200},
		{"forwarded http, visitor https", http.Header{"X-Forwarded-For": {"203.0.113.9"}, "X-Forwarded-Proto": {"http"}, "Cf-Visitor": {`{"scheme":"https"}`}}, 200},
		{"visitor http", http.Header{"X-Forwarded-For": {"203.0.113.9"}, "Cf-Visitor": {`{"scheme":"http"}`}}, 426},
		{"visitor https", http.Header{"X-Forwarded-For": {"203.0.113.9"}, "Cf-Visitor": {`{"scheme":"https"}`}}, 200},
	}
	for _, c := range cases {
		ran = false
		w := serve(h, peer, c.hdr)
		if w.Code != c.code || ran != (c.code == 200) {
			t.Errorf("%s: status %d (handler ran %v), want %d", c.name, w.Code, ran, c.code)
		}
		if c.code == 426 && !strings.Contains(w.Body.String(), "use https") {
			t.Errorf("%s: body %q", c.name, w.Body.String())
		}
	}
	// From an unpinned peer the header is not believed or acted on: 403.
	if w := serve(h, "172.30.0.9:1", http.Header{"X-Forwarded-Proto": {"http"}}); w.Code != 403 {
		t.Errorf("unpinned: %d", w.Code)
	}
}

// Direct mode never consults CF-Visitor: a client may send it.
func TestDirectIgnoresAClientsCFVisitor(t *testing.T) {
	ran := false
	h := entryFor("direct", "sheerglass.example.net", "172.30.0.3").Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran = r.Header.Get("CF-Visitor") == ""
	}))
	w := serve(h, "172.30.0.3:1", http.Header{"X-Forwarded-For": {"203.0.113.9"}, "Cf-Visitor": {`{"scheme":"http"}`}})
	if w.Code != 200 || !ran {
		t.Errorf("status %d, handler ran clean %v", w.Code, ran)
	}
}
