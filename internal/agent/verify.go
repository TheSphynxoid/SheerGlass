package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// The verifier (v0.21.0) decides the entries of an allow list that Caddy
// can't: those with a token, and those with tailnet. sg-caddy (and
// sg-caddypublic, and sg-caddytailnet from sg-tailnet's namespace) asks it
// with a subrequest of its own making (ingress.listRoutes): GET
// ingress.VerifierPath with Sg-Route (the route id), Sg-Via (entry or
// other), Sg-Client (Caddy's client address), Sg-Token-<H> for each header
// H a route's tokens come in, and from the tailnet edge Sg-Peer (the
// device's address, which sg-tailnet's tailscaled is asked about:
// tailnet.go). It answers 200
// to admit, 403 to refuse and 429 when a peer asks too often or too many
// checks are under way; Caddy admits on 200 alone, so anything else, or no
// answer, is the list's 403.
//
// It runs as root, in the agent, on sg-edge's gateway at a port below
// 1024, which only root can bind. Who may ask: only the containers the
// table names as peers, by their addresses on sg-edge, read from Docker
// (EdgeAddress: a managed container only); anybody else's connection is
// closed at Accept, before anything is read (door). It holds, per route,
// each token's MAC (model.VerifyMAC: bound to the route and the header)
// under the node's verifier key, which arrives sealed in the assignment and
// is opened in memory only. It compares in constant time, logs no header
// value and keeps nothing of a request: its counters are in memory.
//
// It runs beside the work: its own goroutines, a table under an atomic
// pointer, no lock an apply holds (neither a.mu nor the work lock), and no
// engine call on Run's goroutine, so an apply never stops it answering.
// During an apply it decides by what both the old and the new table admit
// (verifyDuringApply).

// The verifier's limits (Decision 1, and the rulings on the reviews' I1
// and N1). Every request of the tunnel comes from one peer, sg-caddy, so
// checks are limited by route and by client prefix (clientPrefix): a
// flood on one route, from one /24 (or /48), leaves every other route,
// and that route for every other prefix, answered. There is no ceiling
// over all routes: one bucket every route shares would let anybody who
// can spend it refuse everybody, and what it would bound is bounded
// already. Memory by the connections (verifyMaxConns) and the checks in
// flight; time by Caddy, which spends far more on a request than the
// verifier's one HMAC-SHA-256 of a short value, about a microsecond, so
// Caddy is saturated first.
const (
	verifyRate, verifyBurst = 500, 1000 // checks a second, per route and client prefix
	verifyMaxInFlight       = 64
	verifyMaxHeaderBytes    = 8 << 10
	verifyDeadline          = time.Second // bounds a check's wait (a refresh)
	// verifyRefreshEvery is how often an unknown peer may make the
	// verifier read its peers' addresses again.
	verifyRefreshEvery = time.Second
	// verifyKeyLen is the HMAC key's length.
	verifyKeyLen = 32
	// verifyMaxConns bounds the connections open at once: peers' alone (a
	// stranger's is closed at Accept). Caddy keeps a small idle pool for
	// each upstream.
	verifyMaxConns = 512
	// verifyMaxPeerConns bounds one peer's (by address) of them: a third,
	// so that a peer that holds connections open (a broken or taken-over
	// sg-tailnet) leaves the others theirs.
	verifyMaxPeerConns = verifyMaxConns / 3
	// verifyMaxBuckets bounds the rate limiter's memory: past it, the
	// buckets that refilled are dropped, and when none did, all.
	verifyMaxBuckets = 4096
)

// The server's own timeouts (net/http's real time; a check's own wait is
// bounded by verifyDeadline on the verifier's clock). Caddy keeps its
// connections to the verifier idle for up to two minutes: an idle timeout
// longer than that leaves the closing to Caddy.
const (
	verifyReadHeaderTimeout = 2 * time.Second
	verifyReadTimeout       = 5 * time.Second
	verifyWriteTimeout      = 5 * time.Second
	verifyIdleTimeout       = 3 * time.Minute
)

// verifyMACLen is the length of a MAC: SHA-256's.
const verifyMACLen = sha256.Size

// PeerAddrs tells a container's address on sg-edge. The docker runtime's
// EdgeAddress is this: an error wrapping runtime.ErrNoContainer says the
// container is not there to ask (or not SheerGlass's, or not on sg-edge).
type PeerAddrs interface {
	EdgeAddress(ctx context.Context, container string) (netip.Addr, error)
}

// noPeers is the PeerAddrs of a runtime that can't tell: every peer is
// unknown, and every check refused.
type noPeers struct{}

func (noPeers) EdgeAddress(context.Context, string) (netip.Addr, error) {
	return netip.Addr{}, runtime.ErrNoContainer
}

// Verifier answers the checks. Its table is replaced whole (Update), never
// changed in place; nil refuses every check.
type Verifier struct {
	clk   clock.Clock
	peers PeerAddrs
	// logf logs what the verifier can't do (a peer it can't look up), by
	// container name only; nil logs nothing.
	logf func(format string, args ...any)

	table atomic.Pointer[verifyState]
	known atomic.Pointer[peerAddrs]
	// edge is sg-edge's subnets (IPv4 and IPv6) as last read (nil: never
	// read). While
	// a table names no entry proxy's address, no client address in it is
	// admitted.
	edge atomic.Pointer[[]netip.Prefix]

	// refreshMu is held by the refresh under way; a check that finds it
	// held does not wait for it. lastRefresh and said are under it.
	refreshMu   sync.Mutex
	lastRefresh time.Time
	said        string

	limitMu sync.Mutex
	buckets map[bucketKey]*bucket

	slots chan struct{} // the checks in flight

	// conns counts the connections the door let in and that are open, at
	// most maxConns. refreshing is set while a refresh a stranger's
	// connection asked for runs (refreshSoon).
	conns    atomic.Int64
	maxConns int64
	// maxPeerConns: verifyMaxPeerConns.
	maxPeerConns int64
	// peerConns counts them by the peer's address, at most perPeerConns
	// each (peerMu).
	peerMu     sync.Mutex
	peerConns  map[netip.Addr]int
	refreshing atomic.Bool

	// Counted in memory only, never logged with anything of a request.
	admitted, refused, limited atomic.Int64

	// tailnet asks the box's tailnet who a device is (sg-tailnet's
	// tailscaled): nil while the node runs no sg-tailnet, when no tailnet
	// entry holds. tailnetSaid is set once its failure was logged, until it
	// answers again.
	tailnet     atomic.Pointer[tailnetSource]
	tailnetSaid atomic.Bool
	// asks are the checks asking tailscaled now, of the box, of each
	// route and of each organisation (tailnetMaxAsks,
	// tailnetMaxAsksPerRoute, tailnetMaxAsksPerOrg), under asksMu, and
	// busySaid whether the log said a bound was reached since none was.
	asksMu    sync.Mutex
	asks      int
	asksOf    map[string]int
	asksOfOrg map[string]int
	busySaid  bool

	// inCheck, when set, runs while a check holds its slot (tests).
	inCheck func()
}

// verifyState is a table as the verifier decides by: parsed and checked
// once, at Update.
type verifyState struct {
	key     []byte
	routes  map[string]*verifyRoute
	peers   []string     // container names
	proxies []netip.Addr // never a client's address
	// refused are the routes refused whole (compileRoute), by id.
	refused []string
	// orgs is each route's organisation (VerifyTable.Orgs).
	orgs map[string]string
	// before, during an apply, is the table before it, under its own key:
	// a check of a route it holds is admitted only when both admit it
	// (verifyDuringApply).
	before *verifyState
}

// verifyRoute is a route's entries, and the distinct headers they read.
type verifyRoute struct {
	entries []verifyEntry
	headers []string
}

type verifyEntry struct {
	prefixes []netip.Prefix
	header   int // in verifyRoute.headers; -1: no token (a tailnet entry's)
	bearer   bool
	mac      []byte
	// tailnet: the check must come from the tailnet edge for a device of
	// the box's tailnet (tailnetCheck): with tags, one tagged with one of
	// them; without, an untagged one.
	tailnet bool
	tags    []string
}

// peerAddrs are the peers' addresses as last read, by container name. A
// name the current table does not list admits nothing (isPeer).
type peerAddrs struct {
	byName map[string]netip.Addr
}

// bucketKey is the bucket of a route for a client prefix.
type bucketKey struct {
	route  string
	client netip.Prefix
}

// clientPrefix is the prefix a's checks are limited by: its /24, or its
// /48 for IPv6 (an address mapped is its IPv4 one).
func clientPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

type bucket struct {
	tokens float64
	at     time.Time
}

// NewVerifier is a verifier with no table: it refuses every check until
// Update gives it one.
func NewVerifier(clk clock.Clock, peers PeerAddrs) *Verifier {
	if clk == nil {
		clk = clock.Real
	}
	if peers == nil {
		peers = noPeers{}
	}
	v := &Verifier{clk: clk, peers: peers, buckets: map[bucketKey]*bucket{}, slots: make(chan struct{}, verifyMaxInFlight), maxConns: verifyMaxConns, maxPeerConns: verifyMaxPeerConns,
		asksOf: map[string]int{}, asksOfOrg: map[string]int{}}
	v.known.Store(&peerAddrs{})
	return v
}

// Update makes t, with key (opened), the table the verifier decides by; a
// nil t, a key that is not verifyKeyLen bytes or a table it can't read
// refuses everything. The verifier keeps its own copy of key. A peer's
// address already read is kept while t still lists its name; a new name
// is read at the next refresh (the agent's after an apply, or an unknown
// peer's).
func (v *Verifier) Update(t *model.VerifyTable, key []byte) {
	st := compileTable(t, key)
	v.sayRefused(st)
	if st == nil {
		v.table.Store(nil)
		return
	}
	v.table.Store(st)
}

// updateDuring makes next, with key, the table the verifier decides by,
// and old, with oldKey, the table before it (decides): during an apply.
// The peers and the entry proxies are both tables'. A table it can't use
// refuses everything, as Update's.
func (v *Verifier) updateDuring(next *model.VerifyTable, key []byte, old *model.VerifyTable, oldKey []byte) {
	both := *next
	if old != nil {
		both.Peers = append(slices.Clone(next.Peers), old.Peers...)
		both.Proxies = append(slices.Clone(next.Proxies), old.Proxies...)
	}
	st := compileTable(&both, key)
	v.sayRefused(st)
	if st != nil && old != nil {
		if st.before = compileTable(old, oldKey); st.before == nil {
			st = nil
		}
	}
	v.table.Store(st)
}

// compileTable is t as the verifier decides by, nil when nothing of it may
// be used: no table, a key that is not verifyKeyLen bytes or is all zero,
// or an address of an entry proxy that does not parse (one it can't read
// could be a client's). An entry it can't read whole admits nothing: no
// part of one is read alone.
func compileTable(t *model.VerifyTable, key []byte) *verifyState {
	if t == nil || !usableKey(key) {
		return nil
	}
	st := &verifyState{key: bytes.Clone(key), routes: map[string]*verifyRoute{}, orgs: maps.Clone(t.Orgs)}
	for _, n := range t.Peers {
		if n != "" && !slices.Contains(st.peers, n) {
			st.peers = append(st.peers, n)
		}
	}
	for _, s := range t.Proxies {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil
		}
		st.proxies = append(st.proxies, a.Unmap())
	}
	for _, id := range slices.Sorted(maps.Keys(t.Routes)) {
		rt, ok := compileRoute(id, t.Routes[id])
		if !ok {
			st.refused = append(st.refused, id)
			continue
		}
		if rt != nil {
			st.routes[id] = rt
		}
	}
	return st
}

// sayRefused logs each route st refuses whole, by its id alone (a domain
// the server chose).
func (v *Verifier) sayRefused(st *verifyState) {
	if st == nil || v.logf == nil {
		return
	}
	for _, id := range st.refused {
		v.logf("sheerglass-agent: the verifier refuses every check of route %s: its entries read more than %d token headers", id, spec.MaxAllowTokens)
	}
}

// usableKey reports whether key may be the HMAC key: verifyKeyLen bytes,
// not all zero (a key never filled in would make each MAC a plain hash).
func usableKey(key []byte) bool {
	return len(key) == verifyKeyLen && slices.ContainsFunc(key, func(b byte) bool { return b != 0 })
}

// compileRoute is the entries es of the route id as the verifier decides
// them; nil when none admits anything. false for a route whose entries read
// more than spec.MaxAllowTokens headers, which no list has (each header is
// a MAC for each check): that route alone is refused, never another, whose
// organisation may be another.
func compileRoute(id string, es []model.VerifyEntry) (*verifyRoute, bool) {
	if id == "" || strings.ContainsRune(id, 0) {
		return nil, true
	}
	rt := &verifyRoute{}
	for _, e := range es {
		ce, ok := compileEntry(e)
		if !ok {
			continue
		}
		if e.Header == "" {
			rt.entries = append(rt.entries, ce) // a tailnet entry without a token
			continue
		}
		ce.header = slices.Index(rt.headers, e.Header)
		if ce.header < 0 {
			if len(rt.headers) == spec.MaxAllowTokens {
				return nil, false
			}
			ce.header = len(rt.headers)
			rt.headers = append(rt.headers, e.Header)
		}
		rt.entries = append(rt.entries, ce)
	}
	if len(rt.entries) == 0 {
		return nil, true
	}
	return rt, true
}

// compileEntry is e as the verifier decides it; false for an entry it can't
// read, or one it does not decide (no token and no tailnet: Caddy decides
// an entry of addresses alone). A tailnet entry may have no token; tags
// are a tailnet entry's alone.
func compileEntry(e model.VerifyEntry) (verifyEntry, bool) {
	if len(e.Prefixes) > spec.MaxAllowPrefixes {
		return verifyEntry{}, false
	}
	if len(e.TailnetTags) > 0 && !e.Tailnet || !tailnetTags(e.TailnetTags) {
		return verifyEntry{}, false
	}
	ce := verifyEntry{header: -1, tailnet: e.Tailnet, tags: slices.Clone(e.TailnetTags)}
	if e.Header != "" || e.MAC != "" || e.Bearer || !e.Tailnet {
		if !tokenHeader(e.Header) || e.Bearer != (e.Header == "Authorization") {
			return verifyEntry{}, false
		}
		m, err := hex.DecodeString(e.MAC)
		if err != nil || len(m) != verifyMACLen {
			return verifyEntry{}, false
		}
		ce.bearer, ce.mac = e.Bearer, m
	}
	for _, s := range e.Prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return verifyEntry{}, false
		}
		ce.prefixes = append(ce.prefixes, p)
	}
	return ce, true
}

// tokenHeader reports whether h is a header a token may come in, as a list
// writes it: canonical, letters and digits in parts joined by single
// hyphens (so never a NUL, which VerifyMAC's framing needs).
func tokenHeader(h string) bool {
	if h == "" || spec.CanonicalHeader(h) != h || strings.Count(h, "-") > spec.MaxGateHeaderHyphens {
		return false
	}
	for _, part := range strings.Split(h, "-") {
		if part == "" {
			return false
		}
		for _, c := range part {
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
				return false
			}
		}
	}
	return true
}

// ServeHTTP answers one check: 200, 403 or 429, with no body. A refusal
// closes the connection (Connection: close): only an admission keeps one.
func (v *Verifier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := v.decide(r)
	switch c {
	case http.StatusOK:
		v.admitted.Add(1)
	case http.StatusTooManyRequests:
		v.limited.Add(1)
	default:
		c = http.StatusForbidden
		v.refused.Add(1)
	}
	if c != http.StatusOK {
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(c)
}

// door is l behind the verifier's door: a connection from an address that
// is no peer's is closed at Accept, before anything is read from it or
// net/http gives it a goroutine, and so is a peer's past maxConns open. A
// stranger makes the peers' addresses be read again soon (refreshSoon), as
// a check of its own would have: a peer just made again with a new address
// is let in on its next connection. ctx bounds those refreshes.
func (v *Verifier) door(ctx context.Context, l net.Listener) net.Listener {
	return &doorListener{Listener: l, v: v, ctx: ctx}
}

type doorListener struct {
	net.Listener
	v   *Verifier
	ctx context.Context
}

func (l *doorListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.v.letInSafely(l.ctx, c.RemoteAddr()) {
			a, _ := connAddr(c.RemoteAddr())
			return &doorConn{Conn: c, v: l.v, from: a}, nil
		}
		shut(c)
	}
}

// letInSafely is letIn, refusing when it panics: the door's loop, which
// net/http runs, goes on.
func (v *Verifier) letInSafely(ctx context.Context, addr net.Addr) (in bool) {
	defer v.survive("the door")
	return v.letIn(ctx, addr)
}

// survive, deferred in what the verifier runs on goroutines of its own,
// ends a panic there with a line in the log, so that the agent goes on.
func (v *Verifier) survive(what string) {
	if r := recover(); r != nil {
		if v.logf != nil {
			v.logf("agent: verifier: %s stopped on a fault of its own; it goes on", what)
		}
	}
}

// letIn reports whether a connection from addr may be served, and counts
// it when it may.
func (v *Verifier) letIn(ctx context.Context, addr net.Addr) bool {
	a, ok := connAddr(addr)
	st := v.table.Load()
	if !ok || st == nil {
		return false
	}
	if len(st.proxies) == 0 && v.edge.Load() == nil {
		// sg-edge's subnets are not known yet, and admits would refuse
		// every client: closed, Caddy dials again within its try_duration,
		// rather than a 403 it would pass on.
		return false
	}
	if !v.isPeer(st, a) {
		v.refreshSoon(ctx)
		return false
	}
	v.peerMu.Lock()
	defer v.peerMu.Unlock()
	if v.peerConns[a] >= v.perPeerConns() {
		return false
	}
	if v.conns.Add(1) > v.maxConns {
		v.conns.Add(-1)
		return false
	}
	if v.peerConns == nil {
		v.peerConns = map[netip.Addr]int{}
	}
	v.peerConns[a]++
	return true
}

// letOut counts out a connection from a that letIn let in.
func (v *Verifier) letOut(a netip.Addr) {
	v.peerMu.Lock()
	defer v.peerMu.Unlock()
	if v.peerConns[a]--; v.peerConns[a] <= 0 {
		delete(v.peerConns, a)
	}
	v.conns.Add(-1)
}

// connAddr is the address a connection comes from, unmapped.
func connAddr(addr net.Addr) (netip.Addr, bool) {
	if t, ok := addr.(*net.TCPAddr); ok {
		a := t.AddrPort().Addr()
		return a.Unmap(), a.IsValid()
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// shut closes c at once: a TCP connection with a reset, so that nothing of
// it is kept (no TIME_WAIT on the verifier's side).
func shut(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		t.SetLinger(0)
	}
	c.Close()
}

// doorConn is a connection the door let in: it is counted until closed.
type doorConn struct {
	net.Conn
	v    *Verifier
	from netip.Addr
	once sync.Once
}

func (c *doorConn) Close() error {
	c.once.Do(func() { c.v.letOut(c.from) })
	return c.Conn.Close()
}

// perPeerConns is the most connections one peer (by address) may hold
// open of maxConns (verifyMaxPeerConns).
func (v *Verifier) perPeerConns() int { return int(v.maxPeerConns) }

// openConns is how many connections the door let in are open.
func (v *Verifier) openConns() int { return int(v.conns.Load()) }

// refreshSoon reads the peers' addresses again beside the caller, which
// never waits for it: one at a time, within refreshFor's bounds.
func (v *Verifier) refreshSoon(ctx context.Context) {
	if !v.refreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer v.refreshing.Store(false)
		defer v.survive("a refresh of the peers")
		v.refreshFor(ctx, netip.Addr{})
	}()
}

// decide is the answer to r: who asks first (a peer, within its rate and
// the checks in flight), then what it asks.
func (v *Verifier) decide(r *http.Request) int {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return http.StatusForbidden
	}
	peer := ap.Addr().Unmap()
	st := v.table.Load()
	if st == nil {
		return http.StatusForbidden
	}
	if !v.isPeer(st, peer) && !v.refreshFor(r.Context(), peer) {
		return http.StatusForbidden
	}
	// The route's rate for the client's prefix: a route the table does not
	// hold, or a client that does not parse, has no bucket (it is refused
	// below).
	if k, ok := limitKey(st, r); ok && !v.take(k) {
		return http.StatusTooManyRequests
	}
	select {
	case v.slots <- struct{}{}:
	default:
		return http.StatusTooManyRequests
	}
	defer func() { <-v.slots }()
	if v.inCheck != nil {
		v.inCheck()
	}
	known := v.known.Load()
	tc := v.tailnetCheck(r, st, known, peer)
	defer tc.done()
	if st.decides(r, known, v.edge.Load(), tc) {
		return http.StatusOK
	}
	if tc.limited {
		return http.StatusTooManyRequests // too many tailnet checks at once
	}
	return http.StatusForbidden
}

// decides reports whether st admits r and, during an apply, whether the
// table before it does too when it holds r's route: a route only the new
// table holds is one only the new config asks for. Both ask the tailnet
// through tc, once.
func (st *verifyState) decides(r *http.Request, known *peerAddrs, edge *[]netip.Prefix, tc *tailnetCheck) bool {
	if !st.admits(r, known, edge, tc) {
		return false
	}
	if b := st.before; b != nil {
		if route, _ := one(r.Header, "Sg-Route"); b.routes[route] != nil && !b.admits(r, known, edge, tc) {
			return false
		}
	}
	return true
}

// setEdge makes ps sg-edge's subnets, as read from the runtime.
func (v *Verifier) setEdge(ps ...netip.Prefix) {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = p.Masked()
	}
	v.edge.Store(&out)
}

// isPeer reports whether a is the address last read of a container st
// names as a peer.
func (v *Verifier) isPeer(st *verifyState, a netip.Addr) bool {
	known := v.known.Load()
	for _, n := range st.peers {
		if pa, ok := known.byName[n]; ok && pa == a {
			return true
		}
	}
	return false
}

// refreshFor reads the peers' addresses again for a check from a, which is
// none of them, at most once each verifyRefreshEvery and never while
// another refresh is under way; it reports whether a is a peer then.
func (v *Verifier) refreshFor(parent context.Context, a netip.Addr) bool {
	if !v.refreshMu.TryLock() {
		return false
	}
	defer v.refreshMu.Unlock()
	now := v.clk.Now()
	if !v.lastRefresh.IsZero() && now.Sub(v.lastRefresh) < verifyRefreshEvery {
		return false
	}
	v.lastRefresh = now
	ctx, cancel := v.withDeadline(parent)
	defer cancel()
	v.resolve(ctx)
	st := v.table.Load()
	return st != nil && v.isPeer(st, a)
}

// refresh reads the peers' addresses again now, whatever the time since
// the last (the agent's, after an Update), waiting for a refresh under
// way. ctx bounds it.
func (v *Verifier) refresh(ctx context.Context) {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	v.lastRefresh = v.clk.Now()
	v.resolve(ctx)
}

// withDeadline is parent, ended after verifyDeadline on the verifier's
// clock.
func (v *Verifier) withDeadline(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	t := v.clk.NewTimer(verifyDeadline)
	go func() {
		defer v.survive("a check's deadline")
		defer t.Stop()
		select {
		case <-t.C():
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// resolve reads the address of each peer the table names; the caller
// holds refreshMu. A lookup that says the container is not there to ask
// drops its address; one that fails otherwise (the engine slow or in
// trouble) keeps the address read before, so that trouble reading is no
// outage. What it can't read is logged by name, once per change.
func (v *Verifier) resolve(ctx context.Context) {
	st := v.table.Load()
	if st == nil {
		return
	}
	old := v.known.Load()
	next := &peerAddrs{byName: map[string]netip.Addr{}}
	var missing []string
	for _, n := range st.peers {
		var a netip.Addr
		var err error
		if ctx.Err() != nil {
			err = ctx.Err()
		} else {
			a, err = v.peers.EdgeAddress(ctx, n)
		}
		switch {
		case err == nil && a.IsValid():
			next.byName[n] = a.Unmap()
		case err != nil && !errors.Is(err, runtime.ErrNoContainer):
			if pa, ok := old.byName[n]; ok {
				next.byName[n] = pa
			}
			missing = append(missing, n)
		default:
			missing = append(missing, n)
		}
	}
	v.known.Store(next)
	said := strings.Join(missing, ", ")
	if said != v.said {
		v.said = said
		if said != "" && v.logf != nil {
			v.logf("sheerglass-agent: the verifier cannot tell the address on %s of %s; it answers no check from there", ingress.EdgeNetwork, said)
		}
	}
}

// limitKey is the bucket r is counted in: its route, which st holds, and
// its client's prefix; false when it has none.
func limitKey(st *verifyState, r *http.Request) (bucketKey, bool) {
	route, ok := one(r.Header, "Sg-Route")
	if !ok || st.routes[route] == nil {
		return bucketKey{}, false
	}
	cs, ok := one(r.Header, "Sg-Client")
	if !ok {
		return bucketKey{}, false
	}
	a, err := netip.ParseAddr(cs)
	if err != nil || a.Zone() != "" {
		return bucketKey{}, false
	}
	return bucketKey{route: route, client: clientPrefix(a)}, true
}

// take spends one check of k's bucket (verifyRate a second, verifyBurst at
// most), and reports whether it had one. Past verifyMaxBuckets, the
// buckets that refilled are dropped (they start full anyway), and when
// none did, every bucket starts full again: memory stays bounded, and an
// overflow only ever lets more through.
func (v *Verifier) take(k bucketKey) bool {
	now := v.clk.Now()
	v.limitMu.Lock()
	defer v.limitMu.Unlock()
	b := v.buckets[k]
	if b == nil {
		if len(v.buckets) >= verifyMaxBuckets {
			maps.DeleteFunc(v.buckets, func(_ bucketKey, b *bucket) bool {
				return b.tokens+now.Sub(b.at).Seconds()*verifyRate >= verifyBurst
			})
			if len(v.buckets) >= verifyMaxBuckets {
				clear(v.buckets)
			}
		}
		b = &bucket{tokens: verifyBurst, at: now}
		v.buckets[k] = b
	}
	if d := now.Sub(b.at); d > 0 {
		b.tokens = min(verifyBurst, b.tokens+d.Seconds()*verifyRate)
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (v *Verifier) bucketCount() int {
	v.limitMu.Lock()
	defer v.limitMu.Unlock()
	return len(v.buckets)
}

// admits reports whether some entry of r's route admits r. r must be the
// one request Caddy builds: GET of exactly VerifierPath, no body, one
// route, one via, one client address that parses and is no entry proxy's
// own (a proxy that sent no client address leaves its own as the client's).
// While st names no entry proxy's address, that is every address in
// sg-edge's subnet edge (none known: every address): no client has one.
func (st *verifyState) admits(r *http.Request, known *peerAddrs, edge *[]netip.Prefix, tc *tailnetCheck) bool {
	if r.Method != http.MethodGet || r.RequestURI != ingress.VerifierPath {
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	if headerBytes(r.Header) > verifyMaxHeaderBytes {
		return false
	}
	route, ok := one(r.Header, "Sg-Route")
	if !ok {
		return false
	}
	rt := st.routes[route]
	if rt == nil {
		return false
	}
	via, ok := one(r.Header, "Sg-Via")
	if !ok || via != "entry" && via != "other" {
		return false
	}
	cs, ok := one(r.Header, "Sg-Client")
	if !ok {
		return false
	}
	client, err := netip.ParseAddr(cs)
	if err != nil || client.Zone() != "" {
		return false
	}
	if u := client.Unmap(); slices.Contains(st.proxies, u) || slices.ContainsFunc(st.peers, func(n string) bool {
		a, ok := known.byName[n]
		return ok && a == u
	}) {
		return false
	} else if len(st.proxies) == 0 && (edge == nil || slices.ContainsFunc(*edge, func(p netip.Prefix) bool { return p.Contains(u) })) {
		return false
	}
	// The MAC of each header's token, made once for the request (Bearer
	// goes with the header: compileEntry).
	macs := make([][]byte, len(rt.headers))
	for _, e := range rt.entries {
		if len(e.prefixes) > 0 {
			// A mapped client is in no IPv4 range: compileEntry refuses
			// mapped ranges, and Contains compares families.
			if via != "entry" || !slices.ContainsFunc(e.prefixes, func(p netip.Prefix) bool { return p.Contains(client) }) {
				continue
			}
		}
		if i := e.header; i >= 0 {
			if macs[i] == nil {
				tok, ok := headerToken(r.Header, rt.headers[i], e.bearer)
				if !ok {
					macs[i] = []byte{} // no token: matches no MAC
				} else {
					macs[i] = model.VerifyMAC(st.key, route, rt.headers[i], tok)
				}
			}
			if len(macs[i]) != verifyMACLen || !hmac.Equal(macs[i], e.mac) {
				continue
			}
		}
		// The tailnet last, once the entry's other conditions hold: it
		// asks tailscaled (once for the check, whatever the entries).
		if e.tailnet && (via != "entry" || !tc.holds(e.tags)) {
			continue
		}
		return true
	}
	return false
}

// one is the single value of header k; false when there is none or more
// than one.
func one(h http.Header, k string) (string, bool) {
	vs := h.Values(k)
	if len(vs) != 1 {
		return "", false
	}
	return vs[0], true
}

// headerToken is the token that came in header, as Caddy sends it
// (Sg-Token-<header>): its one value, never empty, with no comma (Caddy
// joins two headers with one). For Authorization (bearer) the value is
// "Bearer <token>": the scheme in any case, one space, a token that does
// not begin with a space.
func headerToken(h http.Header, header string, bearer bool) (string, bool) {
	s, ok := one(h, "Sg-Token-"+header)
	if !ok || s == "" || strings.Contains(s, ",") {
		return "", false
	}
	if !bearer {
		return s, true
	}
	scheme, tok, ok := strings.Cut(s, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || tok[0] == ' ' || tok[0] == '\t' {
		return "", false
	}
	return tok, true
}

// headerBytes is about what h took on the wire: each name and value, and
// ": " and CRLF for each.
func headerBytes(h http.Header) int {
	n := 0
	for k, vs := range h {
		for _, v := range vs {
			n += len(k) + len(v) + 4
		}
	}
	return n
}

// server is the http.Server the verifier runs in: bounded headers, bounded
// reads and writes, and no log of its own (net/http's would quote a
// request).
func (v *Verifier) server() *http.Server {
	return &http.Server{
		Handler:           v,
		ReadHeaderTimeout: verifyReadHeaderTimeout,
		ReadTimeout:       verifyReadTimeout,
		WriteTimeout:      verifyWriteTimeout,
		IdleTimeout:       verifyIdleTimeout,
		MaxHeaderBytes:    verifyMaxHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

// verifierListenAddr is where the verifier listens: gw, sg-edge's IPv4
// gateway, at port, below 1024 so that only root can bind it.
func verifierListenAddr(gw netip.Addr, port int) (netip.AddrPort, error) {
	if !gw.Is4() || gw.IsUnspecified() || gw.IsMulticast() || gw == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.AddrPort{}, errors.New("the verifier listens on an IPv4 gateway only")
	}
	if port < 1 || port > 1023 {
		return netip.AddrPort{}, fmt.Errorf("the verifier's port %d is not below 1024", port)
	}
	return netip.AddrPortFrom(gw, uint16(port)), nil
}

// listenVerifierAt opens <gw>:<port>, port below 1024 (verifierListenAddr).
// The socket is SO_REUSEADDR (verifyControl), so a restarted agent binds it
// again at once, and, on Linux, bound to the interface that holds gw,
// sg-edge's bridge (SO_BINDTODEVICE): Linux answers for a local address on
// any interface, so without it a container of any network, or a process of
// the host, could connect. No such interface, or two, and it does not
// listen. verifyListen, when set (tests), opens it in place of the system,
// once the address was checked.
func (a *Agent) listenVerifierAt(ctx context.Context, gw netip.Addr, port int) (net.Listener, error) {
	ap, err := verifierListenAddr(gw, port)
	if err != nil {
		return nil, err
	}
	if a.verifyListen != nil {
		return a.verifyListen(ctx, ap)
	}
	dev, err := bindDevice(gw)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: verifyControl(dev)}
	return lc.Listen(ctx, "tcp4", ap.String())
}

// ifaceAddrs is a host interface's name and addresses.
type ifaceAddrs struct {
	name  string
	addrs []net.Addr
}

// hostInterfaces are the host's interfaces with their addresses.
func hostInterfaces() ([]ifaceAddrs, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]ifaceAddrs, 0, len(ifs))
	for _, i := range ifs {
		as, err := i.Addrs()
		if err != nil {
			return nil, fmt.Errorf("the addresses of %s: %w", i.Name, err)
		}
		out = append(out, ifaceAddrs{name: i.Name, addrs: as})
	}
	return out, nil
}

// gatewayInterface is the one interface of ifs that holds gw.
func gatewayInterface(gw netip.Addr, ifs []ifaceAddrs) (string, error) {
	var found []string
	for _, i := range ifs {
		for _, a := range i.addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == gw {
				found = append(found, i.name)
				break
			}
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("sg-edge's gateway %s is on %d interfaces of the host, not one", gw, len(found))
	}
	return found[0], nil
}

// theVerifier is the agent's verifier, made on first use with the
// runtime's PeerAddrs (none: every check refused).
func (a *Agent) theVerifier() *Verifier {
	a.verifierOnce.Do(func() {
		var p PeerAddrs = noPeers{}
		if pa, ok := a.Runtime.(PeerAddrs); ok {
			p = pa
		}
		clk := a.verifyClock
		if clk == nil {
			clk = clock.Real
		}
		v := NewVerifier(clk, p)
		v.logf = a.logf
		a.verifierV = v
	})
	return a.verifierV
}

// verifierRun is the goroutine that keeps the verifier listening at port
// (verifierLoop). A send on kick (it holds one) tells it the table changed:
// it reads the peers' addresses and sg-edge's gateway again.
type verifierRun struct {
	port int
	// quietSince is when the loop last stopped listening (its start, or a
	// failed listener), in Unix nanoseconds on the verifier's clock; 0
	// while it listens. Read by the report (verifierNotListening).
	quietSince atomic.Int64
	// subnetSaid is when the loop last said it can't read sg-edge's
	// subnets (zero: not since they were known).
	subnetSaid time.Time
	kick       chan struct{}
	cancel     context.CancelFunc
	done       chan struct{}
}

// syncVerifier makes the verifier as's: its table, and a listener at its
// port while it has one; none closes it. It runs in Run's goroutine, before
// the first apply (so that a restarted agent answers while it applies) and
// after each apply. It makes no engine call and never waits on the
// verifier's checks: Update is a swap, and the verifier's own goroutine
// reads the peers and the gateway, so a wedged engine never holds Run's
// loop after an apply.
func (a *Agent) syncVerifier(ctx context.Context, as *model.Assignment) {
	a.syncTailnet(as)
	var t *model.VerifyTable
	if as != nil {
		t = as.Verify
	}
	a.verifySynced = t
	v := a.theVerifier()
	if t == nil {
		v.Update(nil, nil)
		a.stopVerifier()
		return
	}
	key, err := a.openVerifierKey(t)
	if err != nil {
		// handle refused such an assignment; one persisted by an older
		// agent can still hold it. Names only.
		a.logf("sheerglass-agent: generation %d: %v; the verifier refuses every check", as.Generation, err)
		v.Update(nil, nil)
	} else {
		v.Update(t, key)
		clear(key)
	}
	a.listenVerifier(ctx, t.Port)
}

// verifyDuringApply makes the verifier decide, for the length of the
// apply of as, by both its tables, each under its own key: the runtime
// reloads Caddy at the start of an apply (and a Caddy that rolls keeps the
// old config a while), and the table is as's alone only once the apply
// returned (syncVerifier). A check of a route the old table holds is
// admitted only when both admit it, so a token taken away is refused from
// now on and an unchanged one, whatever changed beside it (the key, the
// other entries), is admitted throughout; one added to a route waits for
// the apply's end. A route only the new table holds is decided by it
// alone. A listener the new table needs is opened now. It runs before the
// runtime, while the node is shown alive, and makes no engine call.
func (a *Agent) verifyDuringApply(ctx context.Context, as *model.Assignment) {
	old, next := a.verifySynced, as.Verify
	if old == nil && next == nil {
		return
	}
	v := a.theVerifier()
	if next == nil {
		// The new config asks no verifier: nothing is admitted meanwhile,
		// and the listener closes after the apply.
		v.Update(nil, nil)
		return
	}
	key, err := a.openVerifierKey(next)
	if err != nil {
		v.Update(nil, nil)
		return
	}
	defer clear(key)
	var oldKey []byte
	if old != nil {
		if oldKey, err = a.openVerifierKey(old); err != nil {
			// What the old table admits can't be told: nothing is.
			v.Update(nil, nil)
			return
		}
		defer clear(oldKey)
	}
	v.updateDuring(next, key, old, oldKey)
	a.listenVerifier(ctx, next.Port)
}

// listenVerifier keeps a verifierLoop at port: it kicks the one there is,
// or starts one (closing one at another port).
func (a *Agent) listenVerifier(ctx context.Context, port int) {
	if r := a.verifyRun; r != nil && r.port == port {
		select {
		case r.kick <- struct{}{}:
		default: // one is waiting already
		}
		return
	}
	a.stopVerifier()
	rctx, cancel := context.WithCancel(ctx)
	r := &verifierRun{port: port, kick: make(chan struct{}, 1), cancel: cancel, done: make(chan struct{})}
	r.quietSince.Store(a.theVerifier().clk.Now().UnixNano())
	a.verifyRun = r
	go a.verifierLoop(rctx, r)
}

// verifierQuietFor is how long the verifier, with a table, has not
// listened before the report says so (Report.VerifierNotListening): the
// loop tries again each second, and a gateway that moved is listened on
// again at once, so a moment's refusal is no outage.
const verifierQuietFor = 10 * time.Second

// verifierNotListening says the verifier has a table and has not listened
// at its port for verifierQuietFor. It runs in Run's goroutine, as
// listenVerifier does.
func (a *Agent) verifierNotListening() bool {
	r := a.verifyRun
	if r == nil {
		return false
	}
	since := r.quietSince.Load()
	return since != 0 && a.theVerifier().clk.Now().Sub(time.Unix(0, since)) >= verifierQuietFor
}

// stopVerifier closes the verifier's listener and waits until it is: every
// wait of the loop ends with its context.
func (a *Agent) stopVerifier() {
	if r := a.verifyRun; r != nil {
		r.cancel()
		<-r.done
		a.verifyRun = nil
	}
}

// errEdgeMoved is a listener closed because sg-edge's gateway is no longer
// the address it listens on.
var errEdgeMoved = errors.New("sg-edge's gateway changed")

// verifierLoop listens at r.port on sg-edge's gateway until ctx ends,
// trying again each second while it can't (no gateway yet, the port
// taken), and at once when the gateway moved. What it can't do is logged
// once per change.
func (a *Agent) verifierLoop(ctx context.Context, r *verifierRun) {
	defer close(r.done)
	clk := a.theVerifier().clk
	said := ""
	for {
		err := a.serveVerifier(ctx, r)
		if ctx.Err() != nil {
			return
		}
		r.quietSince.CompareAndSwap(0, clk.Now().UnixNano())
		if errors.Is(err, errEdgeMoved) {
			continue
		}
		if err == nil {
			err = errors.New("the listener ended")
		}
		if msg := err.Error(); msg != said {
			said = msg
			a.logf("sheerglass-agent: the verifier cannot listen at port %d: %v; trying again", r.port, err)
		}
		if clk.Sleep(ctx, time.Second) != nil {
			return
		}
	}
}

// serveVerifier opens r.port on sg-edge's gateway and answers checks there
// until ctx ends (nil then), the listener fails, or a kick finds the
// gateway moved, or now on another interface (errEdgeMoved). sg-edge's subnets are read before the
// port opens, so that no check is answered for want of them; subnets that
// could not be read are read again each second on the verifier's clock,
// and meanwhile every connection is closed at Accept (letIn). The peers'
// addresses are read once it listens: a restarted agent's port is open at
// once, and a peer's first connection meanwhile is closed (Caddy dials
// again). Each engine call is bounded by engineWait.
func (a *Agent) serveVerifier(ctx context.Context, r *verifierRun) error {
	v := a.theVerifier()
	gw, ok := a.readEdgeGateway(ctx)
	if !ok {
		return fmt.Errorf("%s's gateway is not known", ingress.EdgeNetwork)
	}
	// The subnets before the port opens: a check is never answered for want
	// of them (and while they are not known, letIn closes every connection).
	a.readEdgeSubnetOrSay(ctx, r)
	l, err := a.listenVerifierAt(ctx, gw, r.port)
	if err != nil {
		return err
	}
	r.quietSince.Store(0)
	// The interface the socket is bound to: sg-edge made again on the same
	// gateway is another bridge, which the socket would never hear from.
	dev, _ := bindDevice(gw)
	srv := v.server()
	srv.BaseContext = func(net.Listener) context.Context { return ctx }
	served := make(chan error, 1)
	go func() { served <- srv.Serve(v.door(ctx, l)) }()
	defer func() {
		srv.Close()
		if served != nil {
			<-served
		}
	}()
	a.refreshPeers(ctx)
	var again clock.Timer // while the subnets are not known
	defer func() {
		if again != nil {
			again.Stop()
		}
	}()
	for {
		var retry <-chan time.Time
		if again == nil && v.edge.Load() == nil {
			again = v.clk.NewTimer(time.Second)
		}
		if again != nil {
			retry = again.C()
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-served:
			served = nil
			return err
		case <-retry:
			again = nil
			a.readEdgeSubnetOrSay(ctx, r)
		case <-r.kick:
			a.refreshPeers(ctx)
			a.readEdgeSubnetOrSay(ctx, r)
			if now, ok := a.readEdgeGateway(ctx); ok && now != gw {
				return errEdgeMoved
			}
			if now, err := bindDevice(gw); err == nil && now != dev {
				return errEdgeMoved
			}
		}
	}
}

// refreshPeers reads the peers' addresses again, within engineWait.
func (a *Agent) refreshPeers(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, a.engineWait())
	defer cancel()
	a.theVerifier().refresh(rctx)
}

// edgeSubnetter is a runtime that can read a managed network's subnets.
type edgeSubnetter interface {
	NetworkSubnets(ctx context.Context, name string) ([]string, error)
}

// readEdgeSubnetOrSay reads sg-edge's subnets (readEdgeSubnet). While they
// are not known, it says so in words of its own, never the engine's: at
// the first read that fails, then at most once a minute.
func (a *Agent) readEdgeSubnetOrSay(ctx context.Context, r *verifierRun) {
	v := a.theVerifier()
	a.readEdgeSubnet(ctx)
	if v.edge.Load() != nil || ctx.Err() != nil {
		r.subnetSaid = time.Time{}
		return
	}
	if now := v.clk.Now(); r.subnetSaid.IsZero() || now.Sub(r.subnetSaid) >= time.Minute {
		r.subnetSaid = now
		a.logf("sheerglass-agent: the verifier cannot read %s's subnets; while its table names no entry proxy, it closes every connection, and gated routes answer 403 once Caddy's retries end", ingress.EdgeNetwork)
	}
}

// readEdgeSubnet gives the verifier sg-edge's subnets, IPv4 and IPv6, read
// within the engine's timeout. What it can't read (an error, no subnet, one
// that does not parse) leaves what was read before (none: while the table
// names no entry proxy, every connection is closed at Accept).
func (a *Agent) readEdgeSubnet(ctx context.Context) {
	g, ok := a.Runtime.(edgeSubnetter)
	if !ok {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, a.engineWait())
	defer cancel()
	ss, err := g.NetworkSubnets(sctx, ingress.EdgeNetwork)
	if err != nil || len(ss) == 0 {
		return
	}
	ps := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return
		}
		ps = append(ps, p)
	}
	a.theVerifier().setEdge(ps...)
}

// readEdgeGateway is sg-edge's IPv4 gateway, read within the engine's
// timeout; false when the runtime can't tell. Safe from any goroutine
// (edgeGateway, the report's, keeps state of Run's loop).
func (a *Agent) readEdgeGateway(ctx context.Context) (netip.Addr, bool) {
	g, ok := a.Runtime.(edgeGatewayer)
	if !ok {
		return netip.Addr{}, false
	}
	gctx, cancel := context.WithTimeout(ctx, a.engineWait())
	defer cancel()
	s, err := g.NetworkGateway(gctx, ingress.EdgeNetwork)
	if err != nil {
		return netip.Addr{}, false
	}
	gw, err := netip.ParseAddr(s)
	if err != nil || !gw.Is4() {
		return netip.Addr{}, false
	}
	return gw, true
}
