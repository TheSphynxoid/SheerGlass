package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// The verifier's fixtures: one key, two routes, the entry proxies on an
// edge subnet of 10.9.0.0/24.
var (
	vKey      = func() []byte { k := sha256.Sum256([]byte("the verifier's test key")); return k[:] }()
	vStart    = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	caddyIP   = netip.MustParseAddr("10.9.0.3")
	publicIP  = netip.MustParseAddr("10.9.0.4")
	cfdIP     = netip.MustParseAddr("10.9.0.2")
	strangeIP = netip.MustParseAddr("10.9.0.50")
)

const (
	routeA = "a.example.net"
	routeB = "b.example.net"
	tokA   = "tok-A-0123456789"
	tokX   = "tok-X-0123456789"
	tokB   = "tok-B-0123456789"
)

// mac is the MAC of token in header for route, as model.VerifyMAC says it
// is made: written out here, so that a change of its framing fails.
func mac(key []byte, route, header, token string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(route + "\x00" + header + "\x00" + token))
	return hex.EncodeToString(m.Sum(nil))
}

// fakePeers is a PeerAddrs: by container name, the address it answers;
// hang makes every lookup wait for its ctx.
type fakePeers struct {
	mu     sync.Mutex
	addrs  map[string]netip.Addr
	calls  int
	hang   bool
	panics bool
	failed map[string]error
}

func (f *fakePeers) EdgeAddress(ctx context.Context, name string) (netip.Addr, error) {
	f.mu.Lock()
	f.calls++
	hang, panics := f.hang, f.panics
	a, ok := f.addrs[name]
	err := f.failed[name]
	f.mu.Unlock()
	if panics {
		panic("a lookup that panics")
	}
	if hang {
		<-ctx.Done()
		return netip.Addr{}, ctx.Err()
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if !ok {
		return netip.Addr{}, runtime.ErrNoContainer
	}
	return a, nil
}

func (f *fakePeers) set(name string, a netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs[name] = a
}

func (f *fakePeers) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newPeers() *fakePeers {
	return &fakePeers{addrs: map[string]netip.Addr{"sg-caddy": caddyIP, "sg-caddypublic": publicIP}}
}

// table is routeA with a Bearer token (in Authorization) and a token in
// X-Gate; routeB with one token in a named header, X-Key.
func table() *model.VerifyTable {
	return &model.VerifyTable{
		Port: 853,
		Routes: map[string][]model.VerifyEntry{
			routeA: {{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)}, {Header: "X-Gate", MAC: mac(vKey, routeA, "X-Gate", tokX)}},
			routeB: {{Header: "X-Key", MAC: mac(vKey, routeB, "X-Key", tokB)}},
		},
		Peers:   []string{"sg-caddy", "sg-caddypublic"},
		Proxies: []string{cfdIP.String(), "10.9.0.5"},
	}
}

func newTestVerifier(t *testing.T, tab *model.VerifyTable) (*Verifier, *fakePeers, *clock.Fake) {
	t.Helper()
	clk := clock.NewFake(vStart)
	p := newPeers()
	v := NewVerifier(clk, p)
	v.Update(tab, vKey)
	return v, p, clk
}

// req is a check from peer with the headers h (a nil value leaves the
// header out); the defaults are a request from the entry for routeA.
func req(peer netip.Addr, h map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/check", nil)
	r.RemoteAddr = netip.AddrPortFrom(peer, 40000).String()
	base := map[string]string{"Sg-Route": routeA, "Sg-Via": "entry", "Sg-Client": "198.51.100.7"}
	for k, v := range base {
		if _, ok := h[k]; !ok {
			r.Header.Set(k, v)
		}
	}
	for k, v := range h {
		if v != "\x00" {
			r.Header.Set(k, v)
		}
	}
	return r
}

const absent = "\x00"

func code(v *Verifier, r *http.Request) int {
	w := httptest.NewRecorder()
	v.ServeHTTP(w, r)
	if w.Body.Len() != 0 {
		return -w.Code // an answer with a body is wrong whatever its status
	}
	return w.Code
}

func wantCode(t *testing.T, v *Verifier, what string, r *http.Request, want int) {
	t.Helper()
	if got := code(v, r); got != want {
		t.Errorf("%s: %d, want %d", what, got, want)
	}
}

func TestVerifierAdmitsOnlyItsTokens(t *testing.T) {
	v, _, _ := newTestVerifier(t, table())
	ok := func(what string, h map[string]string) { t.Helper(); wantCode(t, v, what, req(caddyIP, h), 200) }
	no := func(what string, h map[string]string) { t.Helper(); wantCode(t, v, what, req(caddyIP, h), 403) }

	ok("its Bearer token", map[string]string{"Sg-Token-Authorization": "Bearer " + tokA})
	ok("its named token", map[string]string{"Sg-Token-Authorization": "", "Sg-Token-X-Gate": tokX})
	ok("from another peer", map[string]string{"Sg-Token-Authorization": "Bearer " + tokA})
	wantCode(t, v, "from sg-caddypublic", req(publicIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 200)
	ok("through no entry proxy", map[string]string{"Sg-Via": "other", "Sg-Token-Authorization": "Bearer " + tokA})
	ok("its route's token for b", map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB})

	no("a wrong token", map[string]string{"Sg-Token-Authorization": "Bearer wrong"})
	no("its token one letter short", map[string]string{"Sg-Token-Authorization": "Bearer " + tokA[1:]})
	no("its token with more", map[string]string{"Sg-Token-Authorization": "Bearer " + tokA + "x"})
	no("no token", nil)
	no("empty headers", map[string]string{"Sg-Token-Authorization": "", "Sg-Token-X-Gate": ""})
	no("the named token in Authorization", map[string]string{"Sg-Token-Authorization": "Bearer " + tokX})
	no("the Bearer token in the named header", map[string]string{"Sg-Token-X-Gate": tokA})
	no("the Bearer form in the named header", map[string]string{"Sg-Token-X-Gate": "Bearer " + tokA})
	no("a header no entry has", map[string]string{"Sg-Token-X-Other": tokX})
	no("another route's token", map[string]string{"Sg-Token-X-Gate": tokB})
	no("another route's token in a's header", map[string]string{"Sg-Token-Authorization": tokB})
	no("a's token for b", map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokX})
	no("a's Bearer token for b", map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": "Bearer " + tokA})
	no("an unknown route", map[string]string{"Sg-Route": "c.example.net", "Sg-Token-Authorization": "Bearer " + tokA})
	no("a route in another case", map[string]string{"Sg-Route": "A.example.net", "Sg-Token-Authorization": "Bearer " + tokA})
	no("no route", map[string]string{"Sg-Route": absent, "Sg-Token-Authorization": "Bearer " + tokA})
	no("no Sg-Via", map[string]string{"Sg-Via": absent, "Sg-Token-Authorization": "Bearer " + tokA})
	no("a Sg-Via of neither", map[string]string{"Sg-Via": "Entry", "Sg-Token-Authorization": "Bearer " + tokA})

	// The client address: there, one that parses, and no entry proxy's own.
	for what, c := range map[string]string{
		"no client":                 absent,
		"an empty client":           "",
		"a client that won't parse": "198.51.100.7:80",
		"a client with a zone":      "fe80::1%eth0",
		"two clients":               "198.51.100.7, 198.51.100.8",
		"sg-caddy as the client":    caddyIP.String(),
		"sg-caddypublic as client":  publicIP.String(),
		"cloudflared as the client": cfdIP.String(),
		"cloudflared's other slot":  "10.9.0.5",
		"cloudflared, mapped":       "::ffff:" + cfdIP.String(),
		"sg-caddy, mapped":          "::ffff:" + caddyIP.String(),
	} {
		no(what, map[string]string{"Sg-Client": c, "Sg-Token-Authorization": "Bearer " + tokA})
	}

	// Only GET /v1/check, exactly, without a body.
	good := func() *http.Request {
		return req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA})
	}
	for _, uri := range []string{"/v1/check?", "/v1/check?x=1", "/v1/check/", "/v1/checks", "//v1/check", "/v1/Check",
		"/v1/check#x", "http://sg-caddy/v1/check", "/v1/../v1/check", "*"} {
		r := good()
		r.RequestURI = uri
		wantCode(t, v, "URI "+uri, r, 403)
	}
	for _, m := range []string{http.MethodPost, http.MethodHead, http.MethodPut, "get"} {
		r := good()
		r.Method = m
		wantCode(t, v, "method "+m, r, 403)
	}
	r := good()
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader("x")), 1
	wantCode(t, v, "a body", r, 403)
	r = good()
	r.TransferEncoding = []string{"chunked"}
	wantCode(t, v, "a chunked body", r, 403)
	wantCode(t, v, "the same request after all that", good(), 200)
}

func TestBearerParsing(t *testing.T) {
	v, _, _ := newTestVerifier(t, table())
	for _, s := range []string{"Bearer " + tokA, "bearer " + tokA, "BEARER " + tokA, "bEaReR " + tokA} {
		wantCode(t, v, fmt.Sprintf("%q", s), req(caddyIP, map[string]string{"Sg-Token-Authorization": s}), 200)
	}
	for _, s := range []string{
		tokA, "Bearer", "Bearer ", "Bearer  " + tokA, "Bearer\t" + tokA, " Bearer " + tokA, "Bearer " + tokA + " ",
		"Bearer" + tokA, "Basic " + tokA, "Token " + tokA, "Bearer: " + tokA, "Bearer " + " " + tokA, "Bearer\u00a0" + tokA,
		"Bearer " + tokA + "\t",
	} {
		wantCode(t, v, fmt.Sprintf("%q", s), req(caddyIP, map[string]string{"Sg-Token-Authorization": s}), 403)
	}
	// A named header's value is the token whole: no scheme is taken off.
	wantCode(t, v, "a scheme in a named header", req(caddyIP, map[string]string{"Sg-Token-X-Gate": "Bearer " + tokX}), 403)
	wantCode(t, v, "a named header's token", req(caddyIP, map[string]string{"Sg-Token-X-Gate": tokX}), 200)
}

func TestTwoTokenHeadersRefused(t *testing.T) {
	tab := table()
	tab.Routes[routeB] = append(tab.Routes[routeB], model.VerifyEntry{Header: "X-Key", MAC: mac(vKey, routeB, "X-Key", tokB+","+tokB)})
	v, _, _ := newTestVerifier(t, tab)
	for what, s := range map[string]string{
		"two Bearer tokens joined":     "Bearer " + tokA + ", Bearer " + tokA,
		"two Bearer tokens, no space":  "Bearer " + tokA + ",Bearer " + tokA,
		"a token and an empty one":     "Bearer " + tokA + ",",
		"an empty one and a token":     ", Bearer " + tokA,
		"the token with a comma after": "Bearer " + tokA + ",x",
	} {
		wantCode(t, v, what, req(caddyIP, map[string]string{"Sg-Token-Authorization": s}), 403)
	}
	// Two headers, as a peer could send them itself.
	r := req(caddyIP, nil)
	r.Header.Add("Sg-Token-Authorization", "Bearer "+tokA)
	r.Header.Add("Sg-Token-Authorization", "Bearer "+tokA)
	wantCode(t, v, "two Sg-Token-Authorization headers", r, 403)
	r = req(caddyIP, map[string]string{"Sg-Token-X-Gate": tokX})
	r.Header.Add("Sg-Token-X-Gate", tokX)
	wantCode(t, v, "two Sg-Token-X-Gate headers", r, 403)
	// A comma never matches, even when the MAC is of a value with one.
	wantCode(t, v, "a token with a comma", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB + "," + tokB}), 403)
	wantCode(t, v, "b's token alone", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB}), 200)
	// Two routes, two clients, two vias: each refused.
	for _, k := range []string{"Sg-Route", "Sg-Via", "Sg-Client"} {
		r := req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA})
		r.Header.Add(k, r.Header.Get(k))
		wantCode(t, v, "two "+k, r, 403)
	}
}

func TestPrefixesHoldOnlyViaTheEntry(t *testing.T) {
	tab := table()
	tab.Routes = map[string][]model.VerifyEntry{
		routeA: {{Prefixes: []string{"203.0.113.0/24", "2001:db8::/32"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)}},
		// An entry of addresses alone is Caddy's: it admits nothing here.
		routeB: {{Prefixes: []string{"203.0.113.0/24"}}},
	}
	v, _, _ := newTestVerifier(t, tab)
	tok := "Bearer " + tokA
	for _, c := range []struct {
		via, client string
		want        int
	}{
		{"entry", "203.0.113.9", 200},
		{"entry", "2001:db8::9", 200},
		{"other", "203.0.113.9", 403},
		{"other", "2001:db8::9", 403},
		{"entry", "203.0.114.9", 403},
		{"entry", "2001:db9::9", 403},
		{"entry", "::ffff:203.0.113.9", 403}, // mapped: never a v4 range
		{"entry", "203.0.113.9%eth0", 403},
		{"Entry", "203.0.113.9", 403},
		{"entry ", "203.0.113.9", 403},
	} {
		wantCode(t, v, c.via+" "+c.client, req(caddyIP, map[string]string{"Sg-Via": c.via, "Sg-Client": c.client, "Sg-Token-Authorization": tok}), c.want)
	}
	wantCode(t, v, "an entry of addresses alone", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Client": "203.0.113.9"}), 403)
}

func TestAndEntryNeedsEveryCondition(t *testing.T) {
	tab := table()
	tab.Routes = map[string][]model.VerifyEntry{routeA: {
		{Prefixes: []string{"203.0.113.0/24"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		{Header: "X-Gate", MAC: mac(vKey, routeA, "X-Gate", tokX)},
	}}
	v, _, _ := newTestVerifier(t, tab)
	in, out := "203.0.113.9", "198.51.100.7"
	for _, c := range []struct {
		what   string
		client string
		h      map[string]string
		want   int
	}{
		{"its token in its range", in, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}, 200},
		{"its token outside its range", out, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}, 403},
		{"its range without its token", in, nil, 403},
		{"its range with a wrong token", in, map[string]string{"Sg-Token-Authorization": "Bearer " + tokX}, 403},
		{"the other entry's token from anywhere", out, map[string]string{"Sg-Token-X-Gate": tokX}, 200},
		{"the other entry's token in the range", in, map[string]string{"Sg-Token-X-Gate": tokX}, 200},
	} {
		h := map[string]string{"Sg-Client": c.client}
		for k, x := range c.h {
			h[k] = x
		}
		wantCode(t, v, c.what, req(caddyIP, h), c.want)
	}
}

// A table the verifier can't use whole drops what it can't use, never
// more than that: an entry it can't read admits nothing, and no part of
// one is read alone.
func TestUnreadableEntriesAdmitNothing(t *testing.T) {
	tok := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	for what, e := range map[string]model.VerifyEntry{
		"a MAC that is no hex":       {Header: "Authorization", Bearer: true, MAC: "zz" + mac(vKey, routeA, "Authorization", tokA)[2:]},
		"a short MAC":                {Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)[:62]},
		"no MAC":                     {Header: "Authorization", Bearer: true},
		"a range that won't parse":   {Prefixes: []string{"198.51.100.0/33"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		"a range not masked":         {Prefixes: []string{"198.51.100.7/24"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		"a range of everything":      {Prefixes: []string{"0.0.0.0/0"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		"a mapped range":             {Prefixes: []string{"::ffff:198.51.100.0/120"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		"a good range and a bad one": {Prefixes: []string{"198.51.100.0/24", "nonsense"}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		"an empty range":             {Prefixes: []string{""}, Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
		"no condition at all":        {},
	} {
		tab := table()
		tab.Routes = map[string][]model.VerifyEntry{routeA: {e}}
		v, _, _ := newTestVerifier(t, tab)
		wantCode(t, v, what, req(caddyIP, tok), 403)
	}
	// A key that is not 32 bytes, an unreadable proxy address: nothing.
	for what, f := range map[string]func(*model.VerifyTable) []byte{
		"a short key":     func(*model.VerifyTable) []byte { return vKey[:31] },
		"a zero key":      func(*model.VerifyTable) []byte { return make([]byte, 32) },
		"no key":          func(*model.VerifyTable) []byte { return nil },
		"a bad proxy":     func(t *model.VerifyTable) []byte { t.Proxies = append(t.Proxies, "10.9.0.x"); return vKey },
		"a zoned proxy":   func(t *model.VerifyTable) []byte { t.Proxies = []string{"fe80::1%eth0"}; return vKey },
		"no peer listed":  func(t *model.VerifyTable) []byte { t.Peers = nil; return vKey },
		"too many ranges": func(t *model.VerifyTable) []byte { t.Routes[routeA][0].Prefixes = manyPrefixes(65); return vKey },
	} {
		tab := table()
		if what == "too many ranges" {
			tab.Routes[routeA][0].Prefixes = nil
		}
		key := f(tab)
		v, _, _ := newTestVerifier(t, nil)
		v.Update(tab, key)
		h := tok
		if what == "too many ranges" {
			h = map[string]string{"Sg-Token-Authorization": "Bearer " + tokA, "Sg-Client": "10.1.0.1"}
		}
		wantCode(t, v, what, req(caddyIP, h), 403)
	}
}

// A MAC holds for its route and its header only: the same token's MAC
// under another route or header, or of the token alone, admits nothing.
func TestMACBindsRouteAndHeader(t *testing.T) {
	alone := func(tok string) string {
		m := hmac.New(sha256.New, vKey)
		m.Write([]byte(tok))
		return hex.EncodeToString(m.Sum(nil))
	}
	bearer := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	named := map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB}
	for what, c := range map[string]struct {
		e model.VerifyEntry
		h map[string]string
	}{
		"the MAC of the token alone":      {model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: alone(tokA)}, bearer},
		"the MAC of another route":        {model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeB, "Authorization", tokA)}, bearer},
		"the MAC of another header":       {model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "X-Gate", tokA)}, bearer},
		"the MAC with Bearer in it":       {model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", "Bearer "+tokA)}, bearer},
		"the MAC without its separators":  {model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: alone(routeA + "Authorization" + tokA)}, bearer},
		"Authorization without Bearer":    {model.VerifyEntry{Header: "Authorization", MAC: mac(vKey, routeA, "Authorization", tokA)}, bearer},
		"Bearer in a named header":        {model.VerifyEntry{Header: "X-Key", Bearer: true, MAC: mac(vKey, routeA, "X-Key", tokA)}, bearer},
		"no header":                       {model.VerifyEntry{Bearer: true, MAC: mac(vKey, routeA, "", tokA)}, bearer},
		"a header not canonical":          {model.VerifyEntry{Header: "x-key", MAC: mac(vKey, routeB, "x-key", tokB)}, named},
		"a header with a NUL":             {model.VerifyEntry{Header: "X-Key\x00", MAC: mac(vKey, routeB, "X-Key\x00", tokB)}, named},
		"a header with two hyphens":       {model.VerifyEntry{Header: "X--Key", MAC: mac(vKey, routeB, "X--Key", tokB)}, named},
		"a header with a space":           {model.VerifyEntry{Header: "X Key", MAC: mac(vKey, routeB, "X Key", tokB)}, named},
		"a header with too many hyphens":  {model.VerifyEntry{Header: "A-B-C-D-E-F-G-H", MAC: mac(vKey, routeB, "A-B-C-D-E-F-G-H", tokB)}, named},
		"route a's MAC asked for route b": {model.VerifyEntry{Header: "X-Key", MAC: mac(vKey, routeA, "X-Key", tokB)}, named},
	} {
		tab := table()
		route := routeA
		if c.h["Sg-Route"] == routeB {
			route = routeB
		}
		tab.Routes = map[string][]model.VerifyEntry{route: {c.e}}
		v, _, _ := newTestVerifier(t, tab)
		wantCode(t, v, what, req(caddyIP, c.h), 403)
	}
	// Two tokens in one header: each is admitted there, and neither in
	// the route's other header.
	tab := table()
	tab.Routes[routeA] = append(tab.Routes[routeA], model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokB)})
	v, _, _ := newTestVerifier(t, tab)
	wantCode(t, v, "a's first Bearer token", req(caddyIP, bearer), 200)
	wantCode(t, v, "a's second Bearer token", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokB}), 200)
	wantCode(t, v, "a's second Bearer token in X-Gate", req(caddyIP, map[string]string{"Sg-Token-X-Gate": tokB}), 403)
	// One token on two routes, and in two headers of one route: each MAC
	// holds where it was made for alone.
	const same = "the-same-token-0123"
	tab = table()
	tab.Routes = map[string][]model.VerifyEntry{
		routeA: {{Header: "X-Key", MAC: mac(vKey, routeA, "X-Key", same)}},
		routeB: {{Header: "X-Key", MAC: mac(vKey, routeA, "X-Key", same)}, {Header: "X-Gate", MAC: mac(vKey, routeB, "X-Gate", same)}},
	}
	v, _, _ = newTestVerifier(t, tab)
	wantCode(t, v, "a's token for a", req(caddyIP, map[string]string{"Sg-Token-X-Key": same}), 200)
	wantCode(t, v, "b's entry made with a's MAC", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": same}), 403)
	wantCode(t, v, "b's X-Gate entry", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Gate": same}), 200)
}

// A route's entries read at most spec.MaxAllowTokens headers, as a list
// may: a route over that is refused, and said by name, and every other
// route of the table (another organisation's, say) is answered as before.
func TestTooManyTokenHeaders(t *testing.T) {
	with := func(n int) *model.VerifyTable {
		tab := table()
		for i := range n - 2 { // routeA reads Authorization and X-Gate already
			h := fmt.Sprintf("X-Extra%d", i)
			tab.Routes[routeA] = append(tab.Routes[routeA], model.VerifyEntry{Header: h, MAC: mac(vKey, routeA, h, tokX)})
		}
		return tab
	}
	b := map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB}
	v, _, _ := newTestVerifier(t, with(spec.MaxAllowTokens))
	wantCode(t, v, "a route of 8 headers", req(caddyIP, map[string]string{"Sg-Token-X-Extra5": tokX}), 200)
	wantCode(t, v, "another route beside it", req(caddyIP, b), 200)
	var logs lockedBuffer
	v.logf = func(f string, args ...any) { fmt.Fprintf(&logs, f+"\n", args...) }
	v.Update(with(spec.MaxAllowTokens+1), vKey)
	wantCode(t, v, "a route of 9 headers", req(caddyIP, map[string]string{"Sg-Token-X-Extra5": tokX}), 403)
	wantCode(t, v, "a route of 9 headers, its Bearer token", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 403)
	wantCode(t, v, "another route beside it", req(caddyIP, b), 200)
	want := "sheerglass-agent: the verifier refuses every check of route " + routeA + ": its entries read more than 8 token headers\n"
	if logs.String() != want {
		t.Errorf("said %q, want %q", logs.String(), want)
	}
	// During an apply too, and the route of the old table alone is kept.
	logs = lockedBuffer{}
	v.updateDuring(with(spec.MaxAllowTokens+1), vKey, table(), vKey)
	wantCode(t, v, "during an apply, the route of 9 headers", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 403)
	wantCode(t, v, "during an apply, another route", req(caddyIP, b), 200)
	if !strings.Contains(logs.String(), routeA) || strings.Contains(logs.String(), routeB) {
		t.Errorf("during an apply, said %q", logs.String())
	}
}

func manyPrefixes(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("10.%d.0.0/16", i))
	}
	return out
}

func TestNilTableRefusesAll(t *testing.T) {
	v, _, _ := newTestVerifier(t, table())
	good := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	wantCode(t, v, "with the table", req(caddyIP, good), 200)
	v.Update(nil, nil)
	wantCode(t, v, "without one", req(caddyIP, good), 403)
	v.Update(table(), vKey)
	wantCode(t, v, "with it again", req(caddyIP, good), 200)
	v.Update(table(), nil)
	wantCode(t, v, "a table without its key", req(caddyIP, good), 403)
	// A verifier never given a table refuses too.
	fresh := NewVerifier(clock.NewFake(vStart), newPeers())
	wantCode(t, fresh, "a new verifier", req(caddyIP, good), 403)
	// The key the verifier holds is its own copy: the caller's may be
	// cleared.
	key := bytes.Clone(vKey)
	v.Update(table(), key)
	clear(key)
	wantCode(t, v, "after the caller's copy was cleared", req(caddyIP, good), 200)
}

func TestUnknownPeerRefused(t *testing.T) {
	v, p, clk := newTestVerifier(t, table())
	good := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	wantCode(t, v, "a stranger", req(strangeIP, good), 403)
	first := p.count()
	if first == 0 {
		t.Fatal("an unknown peer made no refresh")
	}
	for range 50 {
		wantCode(t, v, "a stranger again", req(strangeIP, good), 403)
	}
	clk.Advance(verifyRefreshEvery - time.Nanosecond)
	wantCode(t, v, "a stranger just before a second", req(strangeIP, good), 403)
	if n := p.count(); n != first {
		t.Fatalf("%d lookups after 51 strangers within a second, want %d (one refresh)", n, first)
	}
	// Known peers make no refresh.
	for range 20 {
		wantCode(t, v, "a peer", req(caddyIP, good), 200)
	}
	if n := p.count(); n != first {
		t.Fatalf("known peers made %d lookups", n-first)
	}
	// sg-caddy is made again with another address: refused until a refresh,
	// which comes at most once a second.
	moved := netip.MustParseAddr("10.9.0.7")
	p.set("sg-caddy", moved)
	wantCode(t, v, "moved, within the second", req(moved, good), 403)
	clk.Advance(time.Nanosecond)
	wantCode(t, v, "moved, after a second", req(moved, good), 200)
	wantCode(t, v, "its old address", req(caddyIP, good), 403)
	// A container whose name is not listed is no peer, whatever it is.
	p.set("sg-otel", strangeIP)
	clk.Advance(verifyRefreshEvery)
	wantCode(t, v, "an unlisted container", req(strangeIP, good), 403)
	// A refresh the engine never answers ends at verifyDeadline on the
	// clock, and refuses.
	p.mu.Lock()
	p.hang = true
	p.mu.Unlock()
	clk.Advance(verifyRefreshEvery)
	done := make(chan int, 1)
	go func() { done <- code(v, req(strangeIP, good)) }()
	clk.BlockUntil(1)
	select {
	case c := <-done:
		t.Fatalf("the refresh ended before its deadline: %d", c)
	default:
	}
	clk.Advance(verifyDeadline)
	if c := <-done; c != 403 {
		t.Errorf("a refresh past its deadline: %d, want 403", c)
	}
	// Meanwhile and after, known peers are answered.
	wantCode(t, v, "a peer after a hung refresh", req(moved, good), 200)
	// A lookup that fails but does not say the container is gone keeps the
	// address it had.
	p.mu.Lock()
	p.hang, p.failed = false, map[string]error{"sg-caddy": errors.New("engine trouble")}
	p.mu.Unlock()
	clk.Advance(verifyRefreshEvery)
	wantCode(t, v, "a stranger while the engine fails", req(strangeIP, good), 403)
	wantCode(t, v, "a peer the engine failed to look up", req(moved, good), 200)
	// One that says it is gone drops it.
	p.mu.Lock()
	p.failed = map[string]error{"sg-caddy": fmt.Errorf("sg-caddy: %w", runtime.ErrNoContainer)}
	p.mu.Unlock()
	clk.Advance(verifyRefreshEvery)
	wantCode(t, v, "a stranger once sg-caddy is gone", req(strangeIP, good), 403)
	wantCode(t, v, "sg-caddy's address once it is gone", req(moved, good), 403)
	wantCode(t, v, "sg-caddypublic still", req(publicIP, good), 200)
	// A table without sg-caddypublic drops it at once.
	tab := table()
	tab.Peers = []string{"sg-caddy"}
	v.Update(tab, vKey)
	wantCode(t, v, "a peer no longer listed", req(publicIP, good), 403)
}

// A flood of checks with a wrong token on one route, from one client
// prefix, through the one peer every request comes through: that prefix is
// over its rate on that route, and every other route, and every other
// prefix on that route, is answered.
func TestFloodOnARouteSparesAnother(t *testing.T) {
	v, _, _ := newTestVerifier(t, table())
	limited := 0
	for i := range 3 * verifyBurst {
		client := fmt.Sprintf("198.51.100.%d", i%256)
		if code(v, req(caddyIP, map[string]string{"Sg-Client": client, "Sg-Token-Authorization": "Bearer wrong"})) == 429 {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("the flood on a was never over the rate")
	}
	wantCode(t, v, "a's token from the flood's prefix", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 429)
	for i := range 100 {
		if c := code(v, req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB})); c != 200 {
			t.Fatalf("check %d of b, from the flood's prefix, during a's flood: %d", i, c)
		}
	}
	wantCode(t, v, "a refused token of b", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": "x"}), 403)
}

// A flood on a route from one client prefix (a /24, or a /48 for IPv6)
// leaves that route answered for every other prefix.
func TestFloodFromOnePrefixSparesOthers(t *testing.T) {
	for _, c := range []struct{ flood, same, other string }{
		{"203.0.113.9", "203.0.113.200", "203.0.114.9"},
		{"2001:db8:1:2::9", "2001:db8:1:ffff::1", "2001:db8:2::9"},
	} {
		v, _, _ := newTestVerifier(t, table())
		from := func(client, tok string) *http.Request {
			return req(caddyIP, map[string]string{"Sg-Client": client, "Sg-Token-Authorization": "Bearer " + tok})
		}
		for range verifyBurst + 10 {
			code(v, from(c.flood, "wrong"))
		}
		wantCode(t, v, c.flood+": its own token after its flood", from(c.flood, tokA), 429)
		wantCode(t, v, c.same+": in the flood's prefix", from(c.same, tokA), 429)
		for i := range 100 {
			if got := code(v, from(c.other, tokA)); got != 200 {
				t.Fatalf("%s: check %d from another prefix during the flood: %d", c.other, i, got)
			}
		}
	}
}

func TestRateLimitIsPerRouteAndPrefix(t *testing.T) {
	v, _, clk := newTestVerifier(t, table())
	good := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	bad := map[string]string{"Sg-Token-Authorization": "Bearer wrong"}
	for i := range verifyBurst {
		h := good
		if i%2 == 1 {
			h = bad // a refusal costs as much as an admission
		}
		if c := code(v, req(caddyIP, h)); c == 429 {
			t.Fatalf("check %d of the burst was over the rate", i)
		}
	}
	wantCode(t, v, "past the burst", req(caddyIP, good), 429)
	wantCode(t, v, "through another peer", req(publicIP, good), 429)
	wantCode(t, v, "another route", req(caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB}), 200)
	wantCode(t, v, "another prefix", req(caddyIP, map[string]string{"Sg-Client": "198.51.101.7", "Sg-Token-Authorization": "Bearer " + tokA}), 200)
	clk.Advance(100 * time.Millisecond) // verifyRate/10
	for i := range verifyRate / 10 {
		if c := code(v, req(caddyIP, good)); c != 200 {
			t.Fatalf("check %d after 100ms: %d", i, c)
		}
	}
	wantCode(t, v, "past what 100ms refilled", req(caddyIP, good), 429)
	// The bucket holds no more than the burst, however long it was idle.
	clk.Advance(time.Hour)
	n := 0
	for code(v, req(caddyIP, good)) == 200 {
		n++
		if n > 2*verifyBurst {
			break
		}
	}
	if n != verifyBurst {
		t.Errorf("%d checks after an hour, want the burst, %d", n, verifyBurst)
	}
	// Strangers hold no bucket, however many, nor do routes the table does
	// not hold, nor clients that don't parse: three buckets, a's and b's
	// from 198.51.100.0/24 and a's from 198.51.101.0/24.
	for i := range 300 {
		code(v, req(netip.AddrFrom4([4]byte{10, 9, 1, byte(i)}), map[string]string{"Sg-Client": fmt.Sprintf("192.0.%d.1", i%256)}))
		code(v, req(caddyIP, map[string]string{"Sg-Route": fmt.Sprintf("r%d.example.net", i)}))
		code(v, req(caddyIP, map[string]string{"Sg-Client": fmt.Sprintf("x%d", i)}))
	}
	if n := v.bucketCount(); n != 3 {
		t.Errorf("%d buckets, want 3", n)
	}
}

// A peer has no ceiling over its routes: every route of a table can use
// its whole burst through one peer, from one client.
func TestNoPeerCeiling(t *testing.T) {
	tab := table()
	const routes = 30
	for i := range routes {
		id := fmt.Sprintf("r%d.example.net", i)
		tab.Routes[id] = []model.VerifyEntry{{Header: "X-Key", MAC: mac(vKey, id, "X-Key", tokB)}}
	}
	v, _, _ := newTestVerifier(t, tab)
	for i := range routes {
		r := req(caddyIP, map[string]string{"Sg-Route": fmt.Sprintf("r%d.example.net", i), "Sg-Token-X-Key": tokB})
		for j := range verifyBurst {
			if c := code(v, r); c != 200 {
				t.Fatalf("route %d, check %d: %d", i, j, c)
			}
		}
	}
}

// Past verifyMaxBuckets, the buckets that refilled are dropped first; when
// none did, every bucket starts full again.
func TestBucketOverflow(t *testing.T) {
	v, _, clk := newTestVerifier(t, table())
	from := func(i int) *http.Request {
		return req(caddyIP, map[string]string{"Sg-Client": fmt.Sprintf("10.%d.%d.1", 100+i/256, i%256), "Sg-Token-Authorization": "Bearer " + tokA})
	}
	for i := range verifyMaxBuckets - 1 {
		code(v, from(i))
	}
	clk.Advance(verifyBurst * time.Second / verifyRate) // those refilled
	drained := req(caddyIP, map[string]string{"Sg-Client": "198.51.100.7", "Sg-Token-Authorization": "Bearer " + tokA})
	for range verifyBurst {
		code(v, drained)
	}
	wantCode(t, v, "the drained prefix", drained, 429)
	if n := v.bucketCount(); n != verifyMaxBuckets {
		t.Fatalf("%d buckets, want %d", n, verifyMaxBuckets)
	}
	wantCode(t, v, "a new prefix past the bound", from(verifyMaxBuckets), 200)
	if n := v.bucketCount(); n != 2 {
		t.Errorf("%d buckets after the refilled ones were dropped, want the drained one and the new one", n)
	}
	wantCode(t, v, "the drained prefix, kept", drained, 429)
	// None refilled: all start again.
	for i := range verifyMaxBuckets - 2 {
		code(v, from(verifyMaxBuckets+1+i))
	}
	wantCode(t, v, "a new prefix past the bound again", from(3*verifyMaxBuckets), 200)
	if n := v.bucketCount(); n != 1 {
		t.Errorf("%d buckets after a clear, want the new one", n)
	}
	wantCode(t, v, "the drained prefix after the clear", drained, 200)
}

func TestInFlightCap(t *testing.T) {
	v, _, _ := newTestVerifier(t, table())
	entered, release := make(chan struct{}), make(chan struct{})
	v.inCheck = func() { entered <- struct{}{}; <-release }
	good := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	codes := make(chan int, verifyMaxInFlight)
	for range verifyMaxInFlight {
		go func() { codes <- code(v, req(caddyIP, good)) }()
		<-entered
	}
	v.inCheck = nil
	wantCode(t, v, "one past the cap", req(publicIP, good), 429)
	close(release)
	for range verifyMaxInFlight {
		if c := <-codes; c != 200 {
			t.Errorf("a check in flight: %d", c)
		}
	}
	wantCode(t, v, "once they ended", req(publicIP, good), 200)
}

// serveVerifier runs v as runVerifier does, behind its door, on a
// loopback port, for a peer at 127.0.0.1.
func serveVerifier(t *testing.T, v *Verifier) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(v)
	srv.Config = v.server()
	srv.Listener = v.door(t.Context(), srv.Listener)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// A stranger's connection is closed at Accept: nothing is read from it,
// nothing answered, and however many it opens none stays open.
func TestStrangerClosedAtAccept(t *testing.T) {
	v, p, clk := newTestVerifier(t, loopbackTable()) // 127.0.0.1 is no peer
	v.setEdge(testEdge)
	addr := serveVerifier(t, v)
	for i := range 600 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			continue // reset before the dial returned: closed too
		}
		c.SetDeadline(time.Now().Add(testwait.Ceiling))
		io.WriteString(c, checkText(""))
		if n, err := c.Read(make([]byte, 64)); n != 0 || err == nil {
			t.Fatalf("connection %d of a stranger: read %d bytes, %v; want it closed without an answer", i, n, err)
		}
		c.Close()
		if n := v.openConns(); n != 0 {
			t.Fatalf("after %d connections of a stranger, %d are open", i+1, n)
		}
	}
	testwait.For(t, "a stranger to have the peers read again", func() bool { return p.count() > 0 })
	if n := p.count(); n > 2*len(loopbackTable().Peers) {
		t.Errorf("600 connections of a stranger within a second made %d lookups, want one refresh", n)
	}
	// A peer made again at that address is let in once a refresh read it.
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	clk.Advance(verifyRefreshEvery)
	testwait.For(t, "the peer at its new address answered", func() bool { return rawCheck(t, addr, checkText("")) == 200 })
}

// resetAtDial reports whether a dial failed because the other end reset the
// connection. The door closes what it does not let in with a reset (shut),
// which can arrive before the dial returns: closed at once, as a reset seen
// at the first read is. Where the connection had to be let in, the status
// checked is then 0, and the test fails as it would have.
func resetAtDial(err error) bool {
	// 10054 is Windows' own WSAECONNRESET, which syscall.ECONNRESET is not.
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.Errno(10054))
}

// The connections the door lets in are capped: past the cap, a peer's new
// connection is closed at once, and once one closes a new one is served.
func TestConnectionsCapped(t *testing.T) {
	v, _ := loopbackVerifier(t)
	v.maxConns, v.maxPeerConns = 3, 3
	addr := serveVerifier(t, v)
	keep := func() (net.Conn, *bufio.Reader, int) {
		c, err := net.Dial("tcp", addr)
		if resetAtDial(err) {
			return nil, nil, 0
		}
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(testwait.Ceiling))
		io.WriteString(c, strings.Replace(checkText(""), "Connection: close\r\n", "", 1))
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return c, br, 0
		}
		resp.Body.Close()
		return c, br, resp.StatusCode
	}
	var open []net.Conn
	for i := range 3 {
		c, _, code := keep()
		if code != 200 {
			t.Fatalf("connection %d within the cap: %d", i, code)
		}
		open = append(open, c)
	}
	c, _, code := keep()
	if c != nil {
		c.Close()
	}
	if code != 0 {
		t.Errorf("a connection past the cap was answered %d", code)
	}
	if n := v.openConns(); n != 3 {
		t.Errorf("%d connections open, want the cap, 3", n)
	}
	open[0].Close()
	testwait.For(t, "the closed connection to be counted out", func() bool { return v.openConns() == 2 })
	c, _, code = keep()
	defer c.Close()
	if code != 200 {
		t.Errorf("a connection once one closed: %d", code)
	}
	for _, c := range open[1:] {
		c.Close()
	}
}

// One peer can't take every connection: past its share (perPeerConns), its
// new connection is closed at once while another peer's is served, under
// the cap they share.
func TestOnePeerCantTakeEveryConnection(t *testing.T) {
	v, p := loopbackVerifier(t)
	other := netip.MustParseAddr("127.0.0.2")
	p.set("sg-caddypublic", other)
	v.refresh(context.Background())
	v.maxConns, v.maxPeerConns = 6, 2
	addr := serveVerifier(t, v)
	keep := func(from netip.Addr) (net.Conn, int) {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: from.AsSlice()}}
		c, err := d.Dial("tcp", addr)
		if resetAtDial(err) {
			return nil, 0
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(testwait.Ceiling))
		io.WriteString(c, strings.Replace(checkText(""), "Connection: close\r\n", "", 1))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return c, 0
		}
		resp.Body.Close()
		return c, resp.StatusCode
	}
	if verifyMaxPeerConns < 1 || verifyMaxPeerConns >= verifyMaxConns {
		t.Fatalf("a peer's share of %d is %d", verifyMaxConns, verifyMaxPeerConns)
	}
	share := v.perPeerConns()
	caddy := netip.MustParseAddr("127.0.0.1")
	for i := range share {
		if _, code := keep(caddy); code != 200 {
			t.Fatalf("the flooding peer's connection %d within its share: %d", i, code)
		}
	}
	for i := range 3 {
		if _, code := keep(caddy); code != 0 {
			t.Errorf("the flooding peer's connection %d past its share was answered %d", i, code)
		}
	}
	if _, code := keep(other); code != 200 {
		t.Errorf("the other peer, while one floods: %d", code)
	}
}

// A panic in what the verifier's own goroutines run (the refresh a
// stranger's connection starts, beside the door) ends that work alone: the
// verifier goes on answering its peers.
func TestVerifierOutlivesAPanicOfItsOwnGoroutines(t *testing.T) {
	v, p, clk := newTestVerifier(t, loopbackTable()) // 127.0.0.1 is no peer
	v.setEdge(testEdge)
	addr := serveVerifier(t, v)
	p.mu.Lock()
	p.panics = true
	p.mu.Unlock()
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
	}
	testwait.For(t, "the refresh that panicked to end", func() bool { return !v.refreshing.Load() && p.count() > 0 })
	p.mu.Lock()
	p.panics = false
	p.mu.Unlock()
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	clk.Advance(verifyRefreshEvery)
	testwait.For(t, "the peer answered after the panic", func() bool { return rawCheck(t, addr, checkText("")) == 200 })
}

// A refusal closes the connection; an admission keeps it.
func TestRefusalClosesTheConnection(t *testing.T) {
	v, _ := loopbackVerifier(t)
	addr := serveVerifier(t, v)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(testwait.Ceiling))
	br := bufio.NewReader(c)
	send := func(text string) *http.Response {
		t.Helper()
		io.WriteString(c, strings.Replace(text, "Connection: close\r\n", "", 1))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := send(checkText("")); resp.StatusCode != 200 || resp.Close {
		t.Fatalf("an admission: %d, close %v", resp.StatusCode, resp.Close)
	}
	wrong := strings.Replace(checkText(""), "Bearer "+tokA, "Bearer wrong", 1)
	// ReadResponse takes "Connection: close" out of the header into Close.
	if resp := send(wrong); resp.StatusCode != 403 || !resp.Close {
		t.Fatalf("a refusal on the same connection: %d, close %v", resp.StatusCode, resp.Close)
	}
	if n, err := br.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("the connection after a refusal: read %d, %v; want it closed", n, err)
	}
	w := httptest.NewRecorder()
	v.ServeHTTP(w, req(publicIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}))
	if w.Code != 200 || w.Header().Get("Connection") != "" {
		t.Errorf("an admission says Connection %q", w.Header().Get("Connection"))
	}
	for i := range verifyBurst + 1 {
		w := httptest.NewRecorder()
		v.ServeHTTP(w, req(publicIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}))
		if w.Code == 429 {
			if w.Header().Get("Connection") != "close" {
				t.Errorf("a 429 says Connection %q", w.Header().Get("Connection"))
			}
			break
		}
		if i == verifyBurst {
			t.Error("never over the rate")
		}
	}
}

// rawCheck sends the request text and returns the status of the answer; 0
// when nothing listens there, or the connection closed without one.
func rawCheck(t *testing.T, addr, text string) int {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return 0
	}
	defer c.Close()
	go io.WriteString(c, text) // the server may answer before it has read it all
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0 // closed without an answer: refused
	}
	resp.Body.Close()
	return resp.StatusCode
}

func loopbackTable() *model.VerifyTable {
	tab := table()
	tab.Proxies = nil
	return tab
}

func loopbackVerifier(t *testing.T) (*Verifier, *fakePeers) {
	t.Helper()
	p := newPeers()
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	v := NewVerifier(clock.NewFake(vStart), p)
	v.Update(loopbackTable(), vKey)
	v.refresh(context.Background()) // as the agent does once it listens
	v.setEdge(testEdge)
	return v, p
}

// testEdge is the tests' sg-edge subnet.
var testEdge = netip.MustParsePrefix("10.9.0.0/24")

// Until a table names the entry proxies' addresses, no client in sg-edge's
// subnet is admitted (none has an address there; an entry proxy that sent
// no client address leaves its own), and none at all while the subnet is
// not known.
func TestClientOnTheEdgeRefusedWithoutProxies(t *testing.T) {
	v, _, _ := newTestVerifier(t, loopbackTable())
	good := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	client := func(c string) map[string]string {
		return map[string]string{"Sg-Client": c, "Sg-Token-Authorization": "Bearer " + tokA}
	}
	wantCode(t, v, "the subnet not known", req(caddyIP, good), 403)
	v.setEdge(testEdge)
	wantCode(t, v, "a client from outside", req(caddyIP, good), 200)
	wantCode(t, v, "a client from outside, v6", req(caddyIP, client("2001:db8::7")), 200)
	for _, c := range []string{cfdIP.String(), "10.9.0.5", "10.9.0.77", "10.9.0.0", "10.9.0.255", "::ffff:10.9.0.2"} {
		wantCode(t, v, "a client in sg-edge's subnet, "+c, req(caddyIP, client(c)), 403)
	}
	wantCode(t, v, "next to the subnet", req(caddyIP, client("10.9.1.2")), 200)
	// Both its subnets, when sg-edge has IPv6 too.
	v.setEdge(testEdge, netip.MustParsePrefix("fd00:9::/64"))
	wantCode(t, v, "a client in sg-edge's IPv6 subnet", req(caddyIP, client("fd00:9::7")), 403)
	wantCode(t, v, "a client in its IPv4 subnet still", req(caddyIP, client("10.9.0.77")), 403)
	wantCode(t, v, "a client outside both", req(caddyIP, client("2001:db8::7")), 200)
	// With the proxies named, they are what is refused.
	v.Update(table(), vKey)
	wantCode(t, v, "a named proxy", req(caddyIP, client(cfdIP.String())), 403)
	wantCode(t, v, "an address of the subnet no proxy has", req(caddyIP, client("10.9.0.77")), 200)
}

func checkText(extra string) string {
	return "GET /v1/check HTTP/1.1\r\nHost: a.example.net\r\nSg-Route: " + routeA + "\r\nSg-Via: entry\r\nSg-Client: 198.51.100.7\r\n" +
		"Sg-Token-Authorization: Bearer " + tokA + "\r\n" + extra + "Connection: close\r\n\r\n"
}

func TestHeaderLimit(t *testing.T) {
	v, _ := loopbackVerifier(t)
	addr := serveVerifier(t, v)
	if c := rawCheck(t, addr, checkText("")); c != 200 {
		t.Fatalf("a check within the limit: %d", c)
	}
	for _, n := range []int{verifyMaxHeaderBytes, verifyMaxHeaderBytes + 4096, 4 * verifyMaxHeaderBytes} {
		pad := "X-Pad: " + strings.Repeat("p", n) + "\r\n"
		if c := rawCheck(t, addr, checkText(pad)); c == 200 {
			t.Errorf("a check with %d bytes of padding was admitted", n)
		}
	}
	// Many small headers count as much as one large one.
	var many strings.Builder
	for i := range verifyMaxHeaderBytes / 16 {
		fmt.Fprintf(&many, "X-P%d: pppppppp\r\n", i)
	}
	if c := rawCheck(t, addr, checkText(many.String())); c == 200 {
		t.Error("a check with many headers over the limit was admitted")
	}
	if v.server().MaxHeaderBytes != verifyMaxHeaderBytes || v.server().ReadHeaderTimeout <= 0 {
		t.Errorf("the server's limits: %d bytes, %s", v.server().MaxHeaderBytes, v.server().ReadHeaderTimeout)
	}
}

// The verifier answers, through its listener, while an apply holds the
// work lock and Run's loop: it takes neither.
func TestVerifierAnswersDuringApply(t *testing.T) {
	a, addr, applying, release := applyRig(t, 2, func(k *seal.KeyPair) []*model.Assignment {
		return []*model.Assignment{verifyAsg(t, 1, k), verifyAsg(t, 2, k)}
	})
	<-applying
	if _, ok := a.work.tryExclusive(); ok {
		t.Fatal("the work lock is not held during the apply")
	}
	good := checkWith(map[string]string{"Sg-Token-Authorization": "Bearer " + tokA})
	for range 10 {
		if c := listenerCode(t, addr, good); c != 200 {
			t.Errorf("a check during the apply: %d", c)
		}
	}
	if c := listenerCode(t, addr, checkWith(map[string]string{"Sg-Token-Authorization": "Bearer x"})); c != 403 {
		t.Errorf("a wrong token during the apply: %d", c)
	}
	release()
}

// During an apply (Caddy's config may be the old one or the new one), the
// verifier admits, through its listener, what both tables admit: a token
// taken away is refused from the start of the apply, an unchanged one
// admitted, a new route's admitted; a token added to a route waits for the
// apply's end.
func TestRevokedTokenRefusedDuringApply(t *testing.T) {
	const (
		routeC = "c.example.net"
		tokN   = "tok-N-0123456789"
		tokC   = "tok-C-0123456789"
	)
	_, addr, applying, release := applyRig(t, 2, func(k *seal.KeyPair) []*model.Assignment {
		two := verifyAsg(t, 2, k)
		two.Verify.Routes = map[string][]model.VerifyEntry{
			routeA: {
				{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", tokA)},
				{Header: "X-Gate", MAC: mac(vKey, routeA, "X-Gate", tokN)},
			},
			routeC: {{Header: "X-Key", MAC: mac(vKey, routeC, "X-Key", tokC)}},
		}
		return []*model.Assignment{verifyAsg(t, 1, k), two}
	})
	<-applying
	check := func(when, what string, h map[string]string, want int) {
		t.Helper()
		if got := listenerCode(t, addr, checkWith(h)); got != want {
			t.Errorf("%s: %s: %d, want %d", when, what, got, want)
		}
	}
	unchanged := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	revoked := map[string]string{"Sg-Token-X-Gate": tokX}
	added := map[string]string{"Sg-Token-X-Gate": tokN}
	gone := map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB}
	fresh := map[string]string{"Sg-Route": routeC, "Sg-Token-X-Key": tokC}
	check("during", "the unchanged token", unchanged, 200)
	check("during", "the revoked token", revoked, 403)
	check("during", "the token added to a", added, 403)
	check("during", "the token of a route taken away", gone, 403)
	check("during", "the token of a new route", fresh, 200)
	release()
	testwait.For(t, "the added token admitted after the apply", func() bool { return rawCheck(t, addr(), checkWith(added)) == 200 })
	check("after", "the unchanged token", unchanged, 200)
	check("after", "the revoked token", revoked, 403)
	check("after", "the token of a route taken away", gone, 403)
	check("after", "the token of a new route", fresh, 200)
}

// During an apply, a check of a route the old table holds is admitted only
// when both tables admit it, each under its own key; a route only the new
// one holds, by the new one alone; one only the old one holds, never.
func TestDecidesByBothTables(t *testing.T) {
	key2 := func() []byte { k := sha256.Sum256([]byte("the verifier's next key")); return k[:] }()
	const (
		routeC = "c.example.net"
		tokC   = "tok-C-0123456789"
	)
	old := table()
	old.Peers = []string{"sg-caddy", "sg-caddytailnet"}
	old.Routes[routeA] = append(old.Routes[routeA], model.VerifyEntry{Header: "X-Gate", Prefixes: []string{"198.51.100.0/24", "203.0.113.0/24"}, MAC: mac(vKey, routeA, "X-Gate", tokB)})
	next := &model.VerifyTable{Peers: []string{"sg-caddy", "sg-caddypublic"}, Proxies: old.Proxies, Routes: map[string][]model.VerifyEntry{
		routeA: {
			// Authorization's token unchanged, under the new key; X-Gate's
			// first token taken away, its second with its ranges
			// reordered; a token added in X-Key.
			{Header: "Authorization", Bearer: true, MAC: mac(key2, routeA, "Authorization", tokA)},
			{Header: "X-Gate", Prefixes: []string{"203.0.113.0/24", "198.51.100.0/24"}, MAC: mac(key2, routeA, "X-Gate", tokB)},
			{Header: "X-Key", MAC: mac(key2, routeA, "X-Key", tokX)},
		},
		routeC: {{Header: "X-Key", MAC: mac(key2, routeC, "X-Key", tokC)}},
	}}
	v, p, _ := newTestVerifier(t, nil)
	p.set("sg-caddytailnet", strangeIP)
	v.updateDuring(next, key2, old, vKey)
	for _, c := range []struct {
		what string
		peer netip.Addr
		h    map[string]string
		want int
	}{
		{"an unchanged token under a new key", caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}, 200},
		{"an unchanged token whose ranges were reordered", caddyIP, map[string]string{"Sg-Token-X-Gate": tokB}, 200},
		{"a token taken away", caddyIP, map[string]string{"Sg-Token-X-Gate": tokX}, 403},
		{"a token added to a route", caddyIP, map[string]string{"Sg-Token-X-Key": tokX}, 403},
		{"a new route's token", caddyIP, map[string]string{"Sg-Route": routeC, "Sg-Token-X-Key": tokC}, 200},
		{"a route only the old table holds", caddyIP, map[string]string{"Sg-Route": routeB, "Sg-Token-X-Key": tokB}, 403},
		{"a peer of the old table only", strangeIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}, 200},
		{"a peer of the new table only", publicIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}, 200},
	} {
		wantCode(t, v, c.what, req(c.peer, c.h), c.want)
	}
	// Once the apply returned, the new table alone.
	v.Update(next, key2)
	wantCode(t, v, "the added token after the apply", req(caddyIP, map[string]string{"Sg-Token-X-Key": tokX}), 200)
	// An old table that can't be used refuses everything meanwhile.
	v.updateDuring(next, key2, old, make([]byte, 32))
	wantCode(t, v, "an old table under a key it can't use", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 403)
}

// peerRuntime is a fakeRuntime whose containers have addresses on sg-edge,
// and whose sg-edge has gateway (none when invalid) and subnets (testEdge
// when "", none when "none", else those listed with commas).
// subnetGate, when set, holds each subnet read until it is closed (or the
// read's context ends), and subnetIn hears of each read as it begins;
// subnetReads counts them.
type peerRuntime struct {
	fakeRuntime
	peers       *fakePeers
	gateway     string
	subnet      string
	subnetGate  chan struct{}
	subnetIn    chan struct{}
	subnetReads int
}

func (p *peerRuntime) NetworkSubnets(ctx context.Context, _ string) ([]string, error) {
	p.mu.Lock()
	p.subnetReads++
	gate, in := p.subnetGate, p.subnetIn
	p.mu.Unlock()
	if in != nil {
		select {
		case in <- struct{}{}:
		default:
		}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.subnet {
	case "":
		return []string{testEdge.String()}, nil
	case "none":
		return nil, nil
	}
	return strings.Split(p.subnet, ","), nil
}

func (p *peerRuntime) EdgeAddress(ctx context.Context, name string) (netip.Addr, error) {
	return p.peers.EdgeAddress(ctx, name)
}

func (p *peerRuntime) NetworkGateway(context.Context, string) (string, error) { return p.gateway, nil }

// verifyAsg is generation gen with one container and the verifier's table,
// its key sealed to k.
func verifyAsg(t *testing.T, gen int64, k *seal.KeyPair) *model.Assignment {
	t.Helper()
	as := asg(gen, "sg-caddy")
	as.Verify = table()
	sk, err := seal.Seal(k.Public, seal.VerifierBinding, seal.VerifierKeyName, hex.EncodeToString(vKey))
	if err != nil {
		t.Fatal(err)
	}
	as.Verify.Key, as.Verify.KeySealed, as.SealedTo = sk, true, k.KeyID()
	return as
}

// verifyAsgWith is generation gen with one container and the table tab,
// whose key key is sealed to k.
func verifyAsgWith(t *testing.T, gen int64, k *seal.KeyPair, key []byte, tab *model.VerifyTable) *model.Assignment {
	t.Helper()
	as := asg(gen, "sg-caddy")
	as.Verify = tab
	sk, err := seal.Seal(k.Public, seal.VerifierBinding, seal.VerifierKeyName, hex.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	as.Verify.Key, as.Verify.KeySealed, as.SealedTo = sk, true, k.KeyID()
	return as
}

// checkWith is the text of a check from the entry for routeA, from
// 198.51.100.7, with the headers h set over those.
func checkWith(h map[string]string) string {
	base := map[string]string{"Sg-Route": routeA, "Sg-Via": "entry", "Sg-Client": "198.51.100.7"}
	maps.Copy(base, h)
	var b strings.Builder
	b.WriteString("GET /v1/check HTTP/1.1\r\nHost: verifier\r\n")
	for _, k := range slices.Sorted(maps.Keys(base)) {
		fmt.Fprintf(&b, "%s: %s\r\n", k, base[k])
	}
	b.WriteString("Connection: close\r\n\r\n")
	return b.String()
}

// applyRig runs an agent whose peer sg-caddy is 127.0.0.1, whose verifier
// listens where addr says, through the assignments as; the apply of
// generation blocked waits until the returned release is called.
func applyRig(t *testing.T, blocked int64, as func(k *seal.KeyPair) []*model.Assignment) (a *Agent, addr func() string, applying <-chan struct{}, release func()) {
	t.Helper()
	dir := t.TempDir()
	k := nodeKey(t, dir)
	p := newPeers()
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	rt := &peerRuntime{peers: p, gateway: "127.0.0.1"}
	in, out := make(chan struct{}), make(chan struct{})
	rt.onApply = func(as *model.Assignment) {
		if as.Generation == blocked {
			close(in)
			<-out
		}
	}
	list := as(k)
	fs := newFakeServer(t, list...)
	a = newTestAgent(t, fs.srv.URL, dir, rt)
	a.verifyClock = clock.NewFake(vStart)
	port, addr := verifierPort(t, a)
	for _, x := range list {
		x.Verify.Port = port
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	release = sync.OnceFunc(func() { close(out) })
	t.Cleanup(func() { release(); cancel(); <-done })
	return a, addr, in, release
}

// listenerCode is the answer to the check text through the listener at
// addr, once one comes (a connection closed before the peers are read is
// tried again).
func listenerCode(t *testing.T, addr func() string, text string) int {
	t.Helper()
	got := 0
	testwait.For(t, "an answer through the listener", func() bool { got = rawCheck(t, addr(), text); return got != 0 })
	return got
}

// An unchanged token is admitted all through an apply, whatever changed
// beside it: the key, the other headers of its route, the order of its
// address ranges.
func TestUnchangedTokenAdmittedDuringApply(t *testing.T) {
	key2 := func() []byte { k := sha256.Sum256([]byte("the verifier's next key")); return k[:] }()
	for what, c := range map[string]struct {
		before, after func(key []byte) *model.VerifyTable
		key2          bool
		h             map[string]string
	}{
		"the key changed": {
			before: func(key []byte) *model.VerifyTable {
				t := table()
				t.Routes = map[string][]model.VerifyEntry{routeA: {{Header: "Authorization", Bearer: true, MAC: mac(key, routeA, "Authorization", tokA)}}}
				return t
			},
			after: func(key []byte) *model.VerifyTable {
				t := table()
				t.Routes = map[string][]model.VerifyEntry{routeA: {{Header: "Authorization", Bearer: true, MAC: mac(key, routeA, "Authorization", tokA)}}}
				return t
			},
			key2: true,
			h:    map[string]string{"Sg-Token-Authorization": "Bearer " + tokA},
		},
		"another header came before its own": {
			before: func(key []byte) *model.VerifyTable {
				t := table()
				t.Routes = map[string][]model.VerifyEntry{routeA: {{Header: "X-Gate", MAC: mac(key, routeA, "X-Gate", tokX)}}}
				return t
			},
			after: func(key []byte) *model.VerifyTable {
				t := table()
				t.Routes = map[string][]model.VerifyEntry{routeA: {
					{Header: "Authorization", Bearer: true, MAC: mac(key, routeA, "Authorization", tokA)},
					{Header: "X-Gate", MAC: mac(key, routeA, "X-Gate", tokX)},
				}}
				return t
			},
			h: map[string]string{"Sg-Token-X-Gate": tokX},
		},
		"its ranges reordered": {
			before: func(key []byte) *model.VerifyTable {
				t := table()
				t.Routes = map[string][]model.VerifyEntry{routeA: {{Header: "X-Gate", Prefixes: []string{"198.51.100.0/24", "203.0.113.0/24"}, MAC: mac(key, routeA, "X-Gate", tokX)}}}
				return t
			},
			after: func(key []byte) *model.VerifyTable {
				t := table()
				t.Routes = map[string][]model.VerifyEntry{routeA: {{Header: "X-Gate", Prefixes: []string{"203.0.113.0/24", "198.51.100.0/24"}, MAC: mac(key, routeA, "X-Gate", tokX)}}}
				return t
			},
			h: map[string]string{"Sg-Token-X-Gate": tokX},
		},
	} {
		t.Run(what, func(t *testing.T) {
			k2 := vKey
			if c.key2 {
				k2 = key2
			}
			_, addr, applying, release := applyRig(t, 2, func(k *seal.KeyPair) []*model.Assignment {
				return []*model.Assignment{verifyAsgWith(t, 1, k, vKey, c.before(vKey)), verifyAsgWith(t, 2, k, k2, c.after(k2))}
			})
			<-applying
			if got := listenerCode(t, addr, checkWith(c.h)); got != 200 {
				t.Errorf("during the apply: %d, want 200", got)
			}
			release()
		})
	}
}

func TestKeyNeverInAgentState(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	var seen atomic.Pointer[model.Assignment]
	rt := &peerRuntime{peers: newPeers()}
	rt.onApply = func(as *model.Assignment) { seen.Store(as) }
	cp := newFakeServer(t, verifyAsg(t, 1, k))
	a := newTestAgent(t, cp.srv.URL, dir, rt)
	a.verifyClock = clock.NewFake(vStart)
	good := map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}
	runFor(t, a, func() bool { return code(a.theVerifier(), req(caddyIP, good)) == 200 })

	clearHex := hex.EncodeToString(vKey)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(clearHex)) || bytes.Contains(b, vKey) || bytes.Contains(bytes.ToLower(b), []byte(clearHex)) {
			t.Errorf("%s holds the verifier's key in the clear", filepath.Base(p))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, AssignmentFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"key":"`+seal.Prefix) || !strings.Contains(string(raw), `"key_sealed":true`) {
		t.Errorf("assignment.json does not hold the sealed key: %s", raw)
	}
	if got := seen.Load(); got == nil || got.Verify == nil || !strings.HasPrefix(got.Verify.Key, seal.Prefix) {
		t.Error("the runtime was handed the verifier's key opened")
	}
	if !strings.HasPrefix(a.current.Verify.Key, seal.Prefix) {
		t.Error("the agent's kept assignment holds the key opened")
	}
	for _, r := range cp.rawReports() {
		if strings.Contains(r, clearHex) || strings.Contains(r, a.current.Verify.Key) {
			t.Error("a report carries the verifier's key")
		}
	}
}

// An assignment whose verifier key is not sealed, or can't be opened, is
// refused whole and never persisted: the key is never kept in the clear.
func TestUnsealedVerifierKeyRefused(t *testing.T) {
	for what, f := range map[string]func(*model.VerifyTable, *seal.KeyPair){
		"in the clear": func(v *model.VerifyTable, _ *seal.KeyPair) { v.Key, v.KeySealed = hex.EncodeToString(vKey), false },
		"none":         func(v *model.VerifyTable, _ *seal.KeyPair) { v.Key, v.KeySealed = "", false },
		"sealed to another key": func(v *model.VerifyTable, _ *seal.KeyPair) {
			other, _ := seal.GenerateKey()
			v.Key, _ = seal.Seal(other.Public, seal.VerifierBinding, seal.VerifierKeyName, hex.EncodeToString(vKey))
		},
		"bound to another name": func(v *model.VerifyTable, k *seal.KeyPair) {
			v.Key, _ = seal.Seal(k.Public, seal.VerifierBinding, "other", hex.EncodeToString(vKey))
		},
		"not 32 bytes": func(v *model.VerifyTable, k *seal.KeyPair) {
			v.Key, _ = seal.Seal(k.Public, seal.VerifierBinding, seal.VerifierKeyName, hex.EncodeToString(vKey[:16]))
		},
		"not hex": func(v *model.VerifyTable, k *seal.KeyPair) {
			v.Key, _ = seal.Seal(k.Public, seal.VerifierBinding, seal.VerifierKeyName, strings.Repeat("z", 64))
		},
		"all zero": func(v *model.VerifyTable, k *seal.KeyPair) {
			v.Key, _ = seal.Seal(k.Public, seal.VerifierBinding, seal.VerifierKeyName, strings.Repeat("0", 64))
		},
		"bound to another container": func(v *model.VerifyTable, k *seal.KeyPair) {
			v.Key, _ = seal.Seal(k.Public, seal.ChallengeBinding("n-1"), seal.VerifierKeyName, hex.EncodeToString(vKey))
		},
	} {
		t.Run(what, func(t *testing.T) {
			dir := t.TempDir()
			k := nodeKey(t, dir)
			as := verifyAsg(t, 1, k)
			f(as.Verify, k)
			rt := &peerRuntime{peers: newPeers()}
			cp := newFakeServer(t, as)
			a := newTestAgent(t, cp.srv.URL, dir, rt)
			a.verifyClock = clock.NewFake(vStart)
			runFor(t, a, func() bool {
				for _, e := range cp.events() {
					if e.Kind == EventRejected {
						return true
					}
				}
				return false
			})
			if len(rt.appliedGens()) != 0 {
				t.Error("applied")
			}
			if _, err := os.Stat(filepath.Join(dir, AssignmentFile)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("persisted: %v", err)
			}
			for _, e := range cp.events() {
				if strings.Contains(e.Message, hex.EncodeToString(vKey)) || strings.Contains(e.Message, as.Verify.Key) && as.Verify.Key != "" {
					t.Errorf("the event names the key: %q", e.Message)
				}
			}
			wantCode(t, a.theVerifier(), "a check", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 403)
		})
	}
}

// The verifier logs no header value, and keeps none: a marked token, route
// and client go through every path (admitted, refused, a stranger, over
// the rate, malformed, too large) and no log holds the mark.
func TestVerifierLogsNoValue(t *testing.T) {
	const mark = "MARK-7f3a9c"
	var logs bytes.Buffer
	var mu sync.Mutex
	logf := func(f string, args ...any) { mu.Lock(); fmt.Fprintf(&logs, f+"\n", args...); mu.Unlock() }
	var std lockedBuffer
	log.SetOutput(&std) // what net/http would log without the server's own logger
	defer log.SetOutput(os.Stderr)

	tab := loopbackTable()
	tab.Routes[routeA] = append(tab.Routes[routeA], model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: mac(vKey, routeA, "Authorization", mark)})
	tab.Peers = append(tab.Peers, "sg-caddytailnet")
	p := newPeers()
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	p.failed = map[string]error{"sg-caddytailnet": errors.New("engine trouble " + mark)}
	clk := clock.NewFake(vStart)
	v := NewVerifier(clk, p)
	v.logf = logf
	v.Update(tab, vKey)
	v.refresh(context.Background())
	v.setEdge(testEdge)
	// A check that panics with a value of the request: net/http logs the
	// panic, the value with it, unless the server's logger discards it.
	var panicNext atomic.Bool
	v.inCheck = func() {
		if panicNext.CompareAndSwap(true, false) {
			panic("a check of " + mark)
		}
	}
	addr := serveVerifier(t, v)
	marked := func(extra string) string {
		return "GET /v1/check HTTP/1.1\r\nHost: " + mark + "\r\nSg-Route: " + routeA + "\r\nSg-Via: entry\r\nSg-Client: 198.51.100.7\r\n" +
			"Sg-Token-Authorization: Bearer " + mark + "\r\n" + extra + "Connection: close\r\n\r\n"
	}
	if c := rawCheck(t, addr, marked("")); c != 200 {
		t.Fatalf("the marked token: %d", c)
	}
	for _, text := range []string{
		strings.Replace(marked(""), "Bearer "+mark, "Bearer "+mark+"x", 1),
		strings.Replace(marked(""), routeA, mark, 1),
		strings.Replace(marked(""), "198.51.100.7", mark, 1),
		strings.Replace(marked(""), "/v1/check", "/v1/check?"+mark, 1),
		strings.Replace(marked(""), "/v1/check", "/"+mark, 1),
		strings.Replace(marked(""), "GET", "POST", 1),
		marked("X-Pad: " + mark + strings.Repeat("p", 3*verifyMaxHeaderBytes) + "\r\n"),
		marked("Bad Header: " + mark + "\r\n"),
		"GET /v1/check?" + mark + " HTTP/9.9\r\n\r\n",
		mark + "\r\n\r\n",
		marked("Content-Length: 40\r\n") + mark,
	} {
		rawCheck(t, addr, text)
	}
	panicNext.Store(true)
	if c := rawCheck(t, addr, marked("")); c != 0 {
		t.Errorf("a check that panicked was answered %d", c)
	}
	if l := v.server().ErrorLog; l == nil || l.Writer() != io.Discard {
		t.Error("the verifier's server logs: net/http's own lines would quote a request")
	}
	// From a stranger: a refresh that fails for sg-caddytailnet, and logs.
	p.set("sg-caddy", caddyIP)
	code(v, req(strangeIP, map[string]string{"Sg-Token-Authorization": "Bearer " + mark, "Sg-Route": mark}))
	// Over the rate, and in flight.
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	clk.Advance(verifyRefreshEvery)
	for range verifyBurst + 5 {
		code(v, req(netip.MustParseAddr("127.0.0.1"), map[string]string{"Sg-Token-Authorization": "Bearer " + mark}))
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "sg-caddytailnet") {
		t.Errorf("the failed lookup was not logged: %q", logs.String())
	}
	for what, s := range map[string]string{"the verifier's log": logs.String(), "the standard log": std.String()} {
		if strings.Contains(s, mark) {
			t.Errorf("%s holds the mark: %q", what, s)
		}
		if strings.Contains(s, hex.EncodeToString(vKey)) || strings.Contains(s, mac(vKey, routeA, "Authorization", mark)) {
			t.Errorf("%s holds the key or a MAC", what)
		}
	}
}

// lockedBuffer is a bytes.Buffer safe from many goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The verifier listens only on a port below 1024 of an IPv4 gateway.
func TestVerifierRefusesAPortAnyoneCouldBind(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	for _, c := range []struct {
		gw   netip.Addr
		port int
	}{
		{gw, 0}, {gw, 1024}, {gw, 8080}, {gw, -1}, {gw, 65536}, {gw, 65536 + 853},
		{netip.IPv4Unspecified(), 853}, {netip.IPv6Loopback(), 853}, {netip.Addr{}, 853},
		{netip.MustParseAddr("224.0.0.1"), 853}, {netip.MustParseAddr("255.255.255.255"), 853},
	} {
		if ap, err := verifierListenAddr(c.gw, c.port); err == nil {
			t.Errorf("verifierListenAddr(%s, %d) = %s", c.gw, c.port, ap)
		}
	}
	if ap, err := verifierListenAddr(netip.MustParseAddr("172.18.0.1"), 853); err != nil || ap.String() != "172.18.0.1:853" {
		t.Errorf("the edge gateway: %s, %v", ap, err)
	}
	a := newTestAgent(t, "http://127.0.0.1:1", t.TempDir(), &fakeRuntime{})
	a.verifyListen = func(context.Context, netip.AddrPort) (net.Listener, error) {
		t.Error("a refused port was opened")
		return nil, errors.New("refused")
	}
	if l, err := a.listenVerifierAt(context.Background(), gw, 8080); err == nil {
		l.Close()
		t.Error("listenVerifierAt opened port 8080")
	}
}

// verifierPort is where the agents' verifier listens in a test, and addr
// where it listens now: the table's port below 1024 where the test may
// bind one, else (Linux without root, which CI is) the port the address
// was checked for, opened as an ephemeral one through verifyListen.
func verifierPort(t *testing.T, agents ...*Agent) (port int, addr func() string) {
	t.Helper()
	if canBindLow() {
		port = freeLowPort(t)
		return port, func() string { return fmt.Sprintf("127.0.0.1:%d", port) }
	}
	var at atomic.Pointer[string]
	for _, a := range agents {
		a.verifyListen = func(ctx context.Context, ap netip.AddrPort) (net.Listener, error) {
			if ap.Port() != 853 || ap.Addr() != netip.MustParseAddr("127.0.0.1") {
				t.Errorf("the verifier was opened at %s", ap)
			}
			var lc net.ListenConfig
			l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			if err == nil {
				s := l.Addr().String()
				at.Store(&s)
			}
			return l, err
		}
	}
	return 853, func() string {
		if s := at.Load(); s != nil {
			return *s
		}
		return "127.0.0.1:1"
	}
}

// freeLowPort is a port below 1024 that 127.0.0.1 can bind now.
func freeLowPort(t *testing.T) int {
	t.Helper()
	for p := 990; p > 600; p-- {
		l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			l.Close()
			return p
		}
	}
	t.Skip("no port below 1024 can be bound here")
	return 0
}

// canBindLow: binding below 1024 needs root on Linux; Windows has no such
// ports.
func canBindLow() bool { return goruntime.GOOS == "windows" || os.Geteuid() == 0 }

// The agent opens the verifier on sg-edge's gateway at the table's port
// after an apply, and closes it when an assignment has no table.
func TestVerifierOpensAndClosesWithTheTable(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	p := newPeers()
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	rt := &peerRuntime{peers: p, gateway: "127.0.0.1"}
	one := verifyAsg(t, 1, k)
	one.Verify.Proxies = nil
	fs := newFakeServer(t, one)
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.verifyClock = clock.NewFake(vStart)
	a2 := newTestAgent(t, fs.srv.URL, dir, rt)
	a2.verifyClock = clock.NewFake(vStart)
	port, addrNow := verifierPort(t, a, a2)
	one.Verify.Port = port
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			<-done
		}
	}()
	testwait.For(t, "the verifier to answer", func() bool { return dialCheck(addrNow()) == 200 })
	// The next assignment has no table: the port closes.
	fs.mu.Lock()
	fs.queue = append(fs.queue, asg(2, "sg-caddy"))
	fs.mu.Unlock()
	testwait.For(t, "the verifier to close", func() bool { return dialCheck(addrNow()) == 0 })
	// And a restarted agent opens it again from its persisted assignment
	// before it applies.
	fs.mu.Lock()
	fs.queue = append(fs.queue, func() *model.Assignment {
		as := verifyAsg(t, 3, k)
		as.Verify.Port, as.Verify.Proxies = port, nil
		return as
	}())
	fs.mu.Unlock()
	testwait.For(t, "the verifier to open again", func() bool { return dialCheck(addrNow()) == 200 })
	cancel()
	<-done
	stopped = true
	if c := dialCheck(addrNow()); c != 0 {
		t.Fatalf("the verifier answers after Run ended: %d", c)
	}
	block := make(chan struct{})
	rt.mu.Lock()
	rt.onApply = func(*model.Assignment) { <-block }
	rt.mu.Unlock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- a2.Run(ctx2) }()
	defer func() { close(block); cancel2(); <-done2 }()
	testwait.For(t, "the restarted verifier to answer during its first apply", func() bool { return dialCheck(addrNow()) == 200 })
}

// The agent gives the verifier sg-edge's subnets from the runtime: a client
// there is refused while the table names no entry proxy, and while the
// runtime tells none every connection is closed at Accept.
func TestAgentReadsTheEdgeSubnet(t *testing.T) {
	for _, c := range []struct {
		subnet, client string
		want           int
	}{
		{"", "198.51.100.7", 200},
		{"", "10.9.0.9", 403},
		{"10.20.0.0/16", "10.9.0.9", 200},
		{"10.20.0.0/16", "10.20.30.40", 403},
		{"10.20.0.0/16,fd00:9::/64", "fd00:9::5", 403},
		{"10.20.0.0/16,fd00:9::/64", "2001:db8::5", 200},
		{"none", "198.51.100.7", 0}, // closed at Accept: Caddy dials again
	} {
		dir := t.TempDir()
		k := nodeKey(t, dir)
		p := newPeers()
		p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
		rt := &peerRuntime{peers: p, gateway: "127.0.0.1", subnet: c.subnet}
		one := verifyAsg(t, 1, k)
		one.Verify.Proxies = nil
		fs := newFakeServer(t, one)
		a := newTestAgent(t, fs.srv.URL, dir, rt)
		a.verifyClock = clock.NewFake(vStart)
		port, addrNow := verifierPort(t, a)
		one.Verify.Port = port
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		// The peers are read once the port is open, and the subnets before:
		// from then on every answer is the subnets' own.
		testwait.For(t, "the peers read", func() bool { return p.count() > 0 })
		text := strings.Replace(checkText(""), "Sg-Client: 198.51.100.7", "Sg-Client: "+c.client, 1)
		got := 0
		if c.want == 0 {
			got = rawCheck(t, addrNow(), text)
		} else {
			testwait.For(t, "an answer", func() bool { got = rawCheck(t, addrNow(), text); return got != 0 })
		}
		if got != c.want {
			t.Errorf("subnet %q, client %s: %d, want %d", c.subnet, c.client, got, c.want)
		}
		cancel()
		<-done
	}
}

// After a restart no check is refused for want of sg-edge's subnets: they
// are read before the port opens, and while they can't be read every
// connection is closed at Accept (Caddy dials again within its
// try_duration), never answered 403. A read that failed is tried again
// each second on the verifier's clock.
func TestNoRefusalWhileTheSubnetIsUnknown(t *testing.T) {
	text := checkWith(map[string]string{"Sg-Token-Authorization": "Bearer " + tokA})
	start := func(t *testing.T, rt *peerRuntime) (addr func() string, clk *clock.Fake) {
		dir := t.TempDir()
		k := nodeKey(t, dir)
		one := verifyAsg(t, 1, k)
		one.Verify.Proxies = nil
		fs := newFakeServer(t, one)
		a := newTestAgent(t, fs.srv.URL, dir, rt)
		clk = clock.NewFake(vStart)
		a.verifyClock = clk
		port, addr := verifierPort(t, a)
		one.Verify.Port = port
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		return addr, clk
	}
	peer := func() *fakePeers {
		p := newPeers()
		p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
		return p
	}
	t.Run("the read is slow", func(t *testing.T) {
		gate, in := make(chan struct{}), make(chan struct{}, 1)
		rt := &peerRuntime{peers: peer(), gateway: "127.0.0.1", subnetGate: gate, subnetIn: in}
		addr, _ := start(t, rt)
		select {
		case <-in:
		case <-time.After(testwait.Ceiling):
			t.Fatal("the subnets were never read")
		}
		for i := range 5 {
			if c := rawCheck(t, addr(), text); c != 0 {
				t.Fatalf("check %d while the subnets are read: %d, want no answer", i, c)
			}
		}
		close(gate)
		if c := listenerCode(t, addr, text); c != 200 {
			t.Errorf("once they are read: %d", c)
		}
	})
	t.Run("the read fails", func(t *testing.T) {
		p := peer()
		rt := &peerRuntime{peers: p, gateway: "127.0.0.1", subnet: "none"}
		addr, clk := start(t, rt)
		testwait.For(t, "the peers read", func() bool { return p.count() > 0 })
		for i := range 5 {
			if c := rawCheck(t, addr(), text); c != 0 {
				t.Fatalf("check %d with no subnet known: %d, want no answer", i, c)
			}
		}
		rt.mu.Lock()
		rt.subnet = ""
		rt.mu.Unlock()
		testwait.For(t, "the subnets read again", func() bool {
			clk.Advance(time.Second)
			return rawCheck(t, addr(), text) == 200
		})
	})
}

// A subnet read that keeps failing is said once, in the verifier's own
// words, then at most once a minute.
func TestSubnetFailureSaidOncePerMinute(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	p := newPeers()
	p.set("sg-caddy", netip.MustParseAddr("127.0.0.1"))
	rt := &peerRuntime{peers: p, gateway: "127.0.0.1", subnet: "none"}
	one := verifyAsg(t, 1, k)
	one.Verify.Proxies = nil
	fs := newFakeServer(t, one)
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	var mu sync.Mutex
	var said []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if s := fmt.Sprintf(f, args...); strings.Contains(s, "subnet") {
			said = append(said, s)
		}
	}
	clk := clock.NewFake(vStart)
	a.verifyClock = clk
	port, _ := verifierPort(t, a)
	one.Verify.Port = port
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	lines := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(said) }
	// The first read, then a timer for the next: each second one more.
	clk.BlockUntil(1)
	if got := len(lines()); got != 1 {
		t.Fatalf("after the first read: %d lines, want 1: %q", got, lines())
	}
	again := func() {
		m := clk.Mark()
		clk.Advance(time.Second)
		clk.BlockUntilNew(m, 1) // read, and the next one's timer set
	}
	for i := range 59 {
		again()
		if got := len(lines()); got != 1 {
			t.Fatalf("after %d more reads: %d lines, want 1: %q", i+1, got, lines())
		}
	}
	again()
	got := lines()
	if len(got) != 2 {
		t.Fatalf("a minute on: %d lines, want 2: %q", len(got), got)
	}
	const want = "sheerglass-agent: the verifier cannot read sg-edge's subnets; while its table names no entry proxy, it closes every connection, and gated routes answer 403 once Caddy's retries end"
	for _, l := range got {
		if l != want {
			t.Errorf("said %q, want %q", l, want)
		}
	}
}

// The verifier's engine calls (its peers' addresses, sg-edge's gateway)
// are its own goroutine's: lookups that never end hold neither Run's loop
// after an apply nor the port's opening on a restart.
func TestVerifierEngineCallsOffRunsLoop(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	p := newPeers()
	p.hang = true // every lookup waits for its context
	rt := &peerRuntime{peers: p, gateway: "127.0.0.1"}
	fs := newFakeServer(t, verifyAsg(t, 1, k), verifyAsg(t, 2, k))
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.verifyClock = clock.NewFake(vStart)
	a.engineTimeout = time.Hour
	a2 := newTestAgent(t, fs.srv.URL, dir, rt)
	a2.verifyClock = clock.NewFake(vStart)
	a2.engineTimeout = time.Hour
	port, addrNow := verifierPort(t, a, a2)
	for _, as := range fs.queue {
		as.Verify.Port, as.Verify.Proxies = port, nil
	}
	listening := func() bool {
		c, err := net.DialTimeout("tcp", addrNow(), testwait.Ceiling)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	testwait.For(t, "generation 2 applied while the lookups hang", func() bool { return slices.Contains(rt.appliedGens(), 2) })
	testwait.For(t, "the port open while the lookups hang", listening)
	cancel()
	<-done
	// Restarted, from generation 2 persisted: the port opens during the
	// first apply, the lookups hanging.
	block := make(chan struct{})
	rt.mu.Lock()
	rt.onApply = func(*model.Assignment) { <-block }
	rt.mu.Unlock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- a2.Run(ctx2) }()
	defer func() { close(block); cancel2(); <-done2 }()
	testwait.For(t, "the restarted verifier's port open while the lookups hang", listening)
}

// dialCheck sends a good check to addr; 0 when nothing listens.
func dialCheck(addr string) int {
	c, err := net.DialTimeout("tcp", addr, testwait.Ceiling)
	if err != nil {
		return 0
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(testwait.Ceiling))
	io.WriteString(c, checkText(""))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// A verifier that can't listen for verifierQuietFor says so in the node's
// report (the server's gate word verifier-not-listening), and once it
// listens again it no longer does.
func TestReportSaysTheVerifierCannotListen(t *testing.T) {
	rt := &peerRuntime{peers: newPeers(), gateway: "127.0.0.1"}
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	clk := clock.NewFake(vStart)
	a.verifyClock = clk
	var listens atomic.Bool
	var opened atomic.Int32
	a.verifyListen = func(ctx context.Context, _ netip.AddrPort) (net.Listener, error) {
		if !listens.Load() {
			return nil, errors.New("the port is taken")
		}
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		if err == nil {
			opened.Add(1)
		}
		return l, err
	}
	reports := func() []api.Report { fs.mu.Lock(); defer fs.mu.Unlock(); return slices.Clone(fs.reports) }
	said := func() bool {
		t.Helper()
		before := len(reports())
		a.report(context.Background(), nil)
		reps := reports()
		if len(reps) != before+1 {
			t.Fatalf("no report reached the server")
		}
		return reps[len(reps)-1].VerifierNotListening
	}
	if said() {
		t.Error("a node with no verifier says it can't listen")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.listenVerifier(ctx, 853)
	defer a.stopVerifier()
	clk.BlockUntil(1) // tried, and waits a second to try again
	if said() {
		t.Error("said at once: a moment's refusal is no outage")
	}
	m := clk.Mark()
	clk.Advance(verifierQuietFor)
	clk.BlockUntilNew(m, 1)
	if !said() {
		t.Errorf("not said after %s of a verifier that can't listen", verifierQuietFor)
	}
	listens.Store(true)
	clk.Advance(time.Second)
	testwait.For(t, "the verifier to listen", func() bool { return opened.Load() > 0 })
	testwait.For(t, "the report to say it listens", func() bool { return !said() })
}

// A server older than verifier_not_listening (one rolled back below
// v0.21.0) refuses it: the report still arrives, without it, and it is not
// sent again.
func TestAnOlderServerRefusingVerifierNotListeningStillGetsReports(t *testing.T) {
	var mu sync.Mutex
	var raw []string
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(b), `"verifier_not_listening"`) {
			refused++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "verifier_not_listening"`})
			return
		}
		raw = append(raw, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &peerRuntime{peers: newPeers(), gateway: "127.0.0.1"})
	clk := clock.NewFake(vStart)
	a.verifyClock = clk
	a.verifyListen = func(context.Context, netip.AddrPort) (net.Listener, error) {
		return nil, errors.New("the port is taken")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.listenVerifier(ctx, 853)
	defer a.stopVerifier()
	clk.BlockUntil(1)
	clk.Advance(verifierQuietFor)
	a.report(context.Background(), nil)
	a.report(context.Background(), nil)
	mu.Lock()
	defer mu.Unlock()
	if len(raw) != 2 || refused != 1 || !a.verifierRefused {
		t.Fatalf("%d reports arrived, %d refused, verifierRefused %v; want 2, 1, true", len(raw), refused, a.verifierRefused)
	}
}
