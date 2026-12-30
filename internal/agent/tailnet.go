package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// The tailnet (v0.21.0). A tailnet entry of a list holds for a device of
// the box's own tailnet: sg-caddytailnet, in sg-tailnet's namespace, sends
// the device's address as Sg-Peer, and the verifier asks sg-tailnet's
// tailscaled who it is (WhoIs) through its LocalAPI socket, which
// sg-tailnet's run volume holds on the host.
//
// The client makes three requests and no other, each a GET: whois for one
// address, and, for Self, status without peers and prefs (of which only the
// control server's hash is kept; tailscaled leaves its keys out of that
// answer), with no body and no header but the Host the LocalAPI wants. What tailscaled answers is read
// within tailnetMaxBody and never leaves the agent: the verifier keeps a
// yes or a no, the report the device's addresses (in the tailnet's ranges)
// and one word of tailnetStates, and the log says what failed in words of
// its own.
//
// tailscaled lets a root caller change its settings (prefs, serve), and
// any other uid only read: on Linux as root, the client connects as
// tailnetUID (dialTailnet), so that the agent's connection can't.

const (
	tailnetHost       = "local-tailscaled.sock"
	tailnetWhoIsPath  = "/localapi/v0/whois"
	tailnetStatusPath = "/localapi/v0/status"
	tailnetPrefsPath  = "/localapi/v0/prefs"
	// tailnetMaxBody bounds what is read of an answer.
	tailnetMaxBody = 256 << 10
	// tailnetUID is who the agent asks tailscaled as: no root, so the
	// connection reads only. nobody's uid on most systems; it owns
	// nothing the agent uses.
	tailnetUID = 65534
	// tailnetSelfFor is how long what Self read is used; an apply reads it
	// again (setTailnet).
	tailnetSelfFor = 30 * time.Second
	// tailnetRetryAfter is how long a Self that failed is not asked again.
	tailnetRetryAfter = time.Second
	// tailnetMaxAsks bounds the checks that ask tailscaled at once, a
	// quarter of verifyMaxInFlight: one that does not answer holds no more
	// of the verifier's checks than these, and the public edge's tokens are
	// answered meanwhile. A check past them is refused without asking.
	tailnetMaxAsks = 16
	// tailnetMaxAsksPerRoute bounds those of one route, and
	// tailnetMaxAsksPerOrg those of one organisation's routes (as the
	// table names it, VerifyTable.Orgs), half the box's: one organisation
	// can't use up the box's bound for another.
	tailnetMaxAsksPerRoute = 4
	tailnetMaxAsksPerOrg   = 8
)

// tailnetStates are the words of a device's state the report may carry,
// by tailscaled's BackendState; any other is unknown.
var tailnetStates = map[string]string{
	"Running":          "running",
	"NeedsLogin":       "needs-login",
	"NeedsMachineAuth": "needs-machine-auth",
	"Stopped":          "stopped",
	"Starting":         "starting",
}

const tailnetUnknown = "unknown"

// tailnetNotAnswering is the report's word for a tailscaled that took a
// check's wait (verifyDeadline) without answering: the reports of the
// next tailnetStuckFor say it without asking.
const tailnetNotAnswering = "not-answering"

// tailnetStuckFor is how long the reports ask a tailscaled that did not
// answer no more (a check still asks, within its own wait).
const tailnetStuckFor = 2 * time.Minute

// tailnetV4 and tailnetV6 are the ranges a device of a tailnet has its
// addresses in (Tailscale's, and Headscale's within them).
var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// tailnetAddr reports whether a is a tailnet device's address, unmapped
// and without a zone.
func tailnetAddr(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && (tailnetV4.Contains(a) || tailnetV6.Contains(a))
}

// Errors of the client. They are its own words: nothing tailscaled
// answered is in them.
var (
	errTailnetNoPeer    = errors.New("tailscaled knows no device at that address")
	errTailnetAnswer    = errors.New("tailscaled's answer was not one the agent reads")
	errTailnetUnreached = errors.New("tailscaled's socket can't be reached")
	errTailnetSocket    = errors.New("sg-tailnet's run volume holds no socket the agent may connect to")
)

// tailnetPeer is what WhoIs tells of a device.
type tailnetPeer struct {
	// ID is the device's stable id.
	ID string
	// Shared is set for a device that is in the box's device's netmap
	// because it was shared (Hostinfo.ShareeNode, or a Sharer).
	Shared bool
	// Tailnet is the device's name with its first label left out, lower
	// case (the tailnet's MagicDNS suffix, for a device of it).
	Tailnet string
	// Tags are the device's tags; a person's has none.
	Tags []string
	// Addrs are its addresses.
	Addrs []netip.Addr
}

// tailnetSelf is what status tells of the box's own device.
type tailnetSelf struct {
	IPv4, IPv6 netip.Addr // in the tailnet's ranges, else none
	// Tailnet is its tailnet's MagicDNS suffix, lower case ("" when it
	// can't be read).
	Tailnet string
	// State is one word of tailnetStates, or unknown.
	State string
	// ID is its stable id.
	ID string
	// Server is the hash of the control server it is on
	// (ingress.TailnetServer of tailscaled's ControlURL), "" when it can't
	// be read: the server counts a join only on the server it composed.
	Server string
}

// tailnetAsker asks a device's tailscaled: tailnetClient, or a test's.
type tailnetAsker interface {
	WhoIs(ctx context.Context, peer netip.Addr) (tailnetPeer, error)
	Self(ctx context.Context) (tailnetSelf, error)
}

// tailnetClient asks the tailscaled whose socket is in dir, the directory
// of sg-tailnet's run volume as its record names it (volume.Dir), under
// dataRoot.
type tailnetClient struct {
	dataRoot, dir string
	hc            *http.Client
}

func newTailnetClient(dataRoot, dir string) *tailnetClient {
	c := &tailnetClient{dataRoot: dataRoot, dir: dir}
	c.hc = &http.Client{
		Transport: &http.Transport{
			// The socket, whatever the URL says; no proxy.
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialTailnet(ctx, c.dataRoot, c.dir)
			},
			Proxy:                  nil,
			DisableCompression:     true, // no Accept-Encoding
			MaxIdleConns:           4,
			MaxIdleConnsPerHost:    4,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
		},
		// A redirect is an answer that is not 200: never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// close drops c's idle connections.
func (c *tailnetClient) close() { c.hc.CloseIdleConnections() }

// get is the body of a 200 answer to GET path?query, read within
// tailnetMaxBody; errTailnetNoPeer for a 404 of whois.
func (c *tailnetClient) get(ctx context.Context, path, query string) ([]byte, error) {
	u := url.URL{Scheme: "http", Host: tailnetHost, Path: path, RawQuery: query}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errTailnetAnswer
	}
	// Present and empty: Go then sends no User-Agent of its own.
	req.Header["User-Agent"] = []string{""}
	res, err := c.hc.Do(req)
	if err != nil {
		if errors.Is(err, errTailnetSocket) {
			return nil, errTailnetSocket
		}
		return nil, errTailnetUnreached
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, tailnetMaxBody+1))
	switch {
	case path == tailnetWhoIsPath && res.StatusCode == http.StatusNotFound:
		return nil, errTailnetNoPeer
	case res.StatusCode != http.StatusOK, err != nil, len(body) > tailnetMaxBody:
		return nil, errTailnetAnswer
	}
	return body, nil
}

// WhoIs is what tailscaled tells of the device at peer.
func (c *tailnetClient) WhoIs(ctx context.Context, peer netip.Addr) (tailnetPeer, error) {
	if !tailnetAddr(peer) {
		return tailnetPeer{}, errTailnetNoPeer
	}
	body, err := c.get(ctx, tailnetWhoIsPath, "addr="+url.QueryEscape(peer.String()))
	if err != nil {
		return tailnetPeer{}, err
	}
	return readWhoIs(body)
}

// Self is what tailscaled tells of the box's own device.
func (c *tailnetClient) Self(ctx context.Context) (tailnetSelf, error) {
	body, err := c.get(ctx, tailnetStatusPath, "peers=false")
	if err != nil {
		return tailnetSelf{}, err
	}
	s, err := readStatus(body)
	if err != nil {
		return s, err
	}
	// The control server, from the prefs (read only): what can't be read
	// names none, and the rest stands.
	if body, err := c.get(ctx, tailnetPrefsPath, ""); err == nil {
		s.Server = readPrefsServer(body)
	}
	return s, nil
}

// readPrefsServer is the hash of the control server prefs (ipn.Prefs)
// name: their ControlURL, tailscaled's default when it is empty; "" when
// they can't be read. Nothing else of them is kept.
func readPrefsServer(body []byte) string {
	var p struct{ ControlURL *string }
	if err := json.Unmarshal(body, &p); err != nil {
		return ""
	}
	u := ""
	if p.ControlURL != nil {
		u = *p.ControlURL
	}
	return ingress.TailnetServer(u)
}

// readWhoIs reads a WhoIs answer (apitype.WhoIsResponse): its node, whose
// Hostinfo must be there (a sharee's says so), and whose name must be a
// label then a suffix.
func readWhoIs(body []byte) (tailnetPeer, error) {
	var w struct {
		Node *struct {
			StableID  string
			Name      string
			Sharer    int64
			Addresses []string
			Tags      []string
			Hostinfo  *struct{ ShareeNode bool }
		}
	}
	if err := json.Unmarshal(body, &w); err != nil || w.Node == nil || w.Node.Hostinfo == nil || w.Node.StableID == "" {
		return tailnetPeer{}, errTailnetAnswer
	}
	n := w.Node
	name, ok := strings.CutSuffix(strings.ToLower(n.Name), ".")
	label, rest, cut := strings.Cut(name, ".")
	if !ok || !cut || label == "" || !dnsName(rest) {
		return tailnetPeer{}, errTailnetAnswer
	}
	p := tailnetPeer{ID: n.StableID, Shared: n.Hostinfo.ShareeNode || n.Sharer != 0, Tailnet: rest, Tags: slices.Clone(n.Tags)}
	for _, s := range n.Addresses {
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			return tailnetPeer{}, errTailnetAnswer
		}
		p.Addrs = append(p.Addrs, pf.Addr())
	}
	return p, nil
}

// readStatus reads status?peers=false (ipnstate.Status): the state, the
// device's addresses and id, and its tailnet's suffix.
func readStatus(body []byte) (tailnetSelf, error) {
	var st struct {
		BackendState string
		Self         *struct {
			ID           string
			TailscaleIPs []string
		}
		CurrentTailnet *struct{ MagicDNSSuffix string }
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return tailnetSelf{}, errTailnetAnswer
	}
	s := tailnetSelf{State: tailnetUnknown}
	if w, ok := tailnetStates[st.BackendState]; ok {
		s.State = w
	}
	if st.CurrentTailnet != nil {
		if sfx := strings.ToLower(st.CurrentTailnet.MagicDNSSuffix); dnsName(sfx) {
			s.Tailnet = sfx
		}
	}
	if st.Self != nil {
		s.ID = st.Self.ID
		for _, ip := range st.Self.TailscaleIPs {
			a, err := netip.ParseAddr(ip)
			if err != nil || !tailnetAddr(a) {
				continue
			}
			if a.Is4() && !s.IPv4.IsValid() {
				s.IPv4 = a
			} else if a.Is6() && !s.IPv6.IsValid() {
				s.IPv6 = a
			}
		}
	}
	return s, nil
}

// dnsName reports whether s is a DNS name: labels of letters, digits and
// inner hyphens, at most 253 bytes.
func dnsName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// tailnetSource is the verifier's way to ask the box's tailnet: an asker,
// and what Self read last, kept for tailnetSelfFor on the verifier's clock.
type tailnetSource struct {
	ask tailnetAsker
	clk clock.Clock

	mu       sync.Mutex
	self     *tailnetSelf
	at       time.Time
	keep     time.Duration // how long self is used: tailnetSelfFor, or tailnetRetryAfter for one not running
	failedAt time.Time
	stuckAt  time.Time     // a report's read was cut short by its wait
	fetching chan struct{} // closed when the read under way ends
}

// stuck reports whether a report's read was cut short within
// tailnetStuckFor and no read has answered since.
func (s *tailnetSource) stuck() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.stuckAt.IsZero() && s.clk.Now().Sub(s.stuckAt) < tailnetStuckFor
}

func (s *tailnetSource) markStuck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stuckAt = s.clk.Now()
}

// selfFor is the box's device as last read, read again when older than
// tailnetSelfFor, or tailnetRetryAfter when it was not running (once at a
// time; a check waits for it within ctx); false when it can't be read, and
// then for tailnetRetryAfter.
func (s *tailnetSource) selfFor(ctx context.Context) (tailnetSelf, bool) {
	for {
		s.mu.Lock()
		now := s.clk.Now()
		if s.self != nil && now.Sub(s.at) < s.keep {
			v := *s.self
			s.mu.Unlock()
			return v, true
		}
		if ch := s.fetching; ch != nil {
			s.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return tailnetSelf{}, false
			}
		}
		if !s.failedAt.IsZero() && now.Sub(s.failedAt) < tailnetRetryAfter {
			s.mu.Unlock()
			return tailnetSelf{}, false
		}
		ch := make(chan struct{})
		s.fetching = ch
		s.mu.Unlock()
		v, err := s.ask.Self(ctx)
		s.mu.Lock()
		s.fetching = nil
		close(ch)
		switch {
		case err != nil && ctx.Err() == nil:
			// tailscaled can't be reached, or answered not as it should:
			// not asked again for a while. A read cut short by its check's
			// deadline, or its client, is tried again by the next check.
			s.self, s.failedAt = nil, s.clk.Now()
		case err != nil:
			s.self = nil
		default:
			s.self, s.at, s.failedAt, s.stuckAt = &v, s.clk.Now(), time.Time{}, time.Time{}
			// A device not running yet (tailscaled starting after a new
			// image or a restart) refuses every check while it is used:
			// read again as soon as a failed read would be, so its routes
			// answer once it runs.
			s.keep = tailnetSelfFor
			if v.State != "running" || v.Tailnet == "" {
				s.keep = tailnetRetryAfter
			}
		}
		s.mu.Unlock()
		return v, err == nil
	}
}

// tailnetCheck is one check's question to the tailnet: the device Sg-Peer
// names, asked once whatever how many entries (and, during an apply,
// tables) need it, within verifyDeadline on the verifier's clock.
type tailnetCheck struct {
	v    *Verifier
	src  *tailnetSource // nil: no entry of the tailnet holds
	req  context.Context
	peer netip.Addr

	asked  bool
	ok     bool
	tags   []string // the device's
	cancel context.CancelFunc
	// failed is set when tailscaled could not be asked, or its answer
	// read (not for a device it does not know); limited when it was not
	// asked, as too many checks of the box, the route or its organisation
	// (org) were asking.
	failed  bool
	limited bool
	route   string
	org     string
}

// tailnetCheck is the tailnet's question of r, a check from peer under st.
// The device may be asked of only when r comes from the tailnet edge
// (sg-tailnet's address as last read, sg-tailnet a peer st names, which
// sg-caddytailnet asks from: it shares sg-tailnet's namespace), and names
// it alike as Sg-Peer and Sg-Client, once each, as an address of the
// tailnet's ranges; otherwise no tailnet entry holds.
func (v *Verifier) tailnetCheck(r *http.Request, st *verifyState, known *peerAddrs, peer netip.Addr) *tailnetCheck {
	route, _ := one(r.Header, "Sg-Route")
	org, named := st.orgs[route]
	if !named || org == "" {
		org = "\x00" + route // an organisation of its own
	}
	c := &tailnetCheck{v: v, req: r.Context(), route: route, org: org}
	src := v.tailnet.Load()
	if src == nil || !slices.Contains(st.peers, ingress.TailnetName) {
		return c
	}
	if a, ok := known.byName[ingress.TailnetName]; !ok || a != peer {
		return c
	}
	ps, ok := one(r.Header, "Sg-Peer")
	cs, ok2 := one(r.Header, "Sg-Client")
	if !ok || !ok2 {
		return c
	}
	a, err := netip.ParseAddr(ps)
	b, err2 := netip.ParseAddr(cs)
	if err != nil || err2 != nil || a != b || !tailnetAddr(a) {
		return c
	}
	c.src, c.peer = src, a
	return c
}

// holds reports whether the device is a member of the box's tailnet that
// an entry with tags lets in: neither shared nor of another tailnet, not
// the box's own device; with tags, tagged with one of them (a person's
// device, untagged, is not let in); without, untagged (a server's device
// needs its tag named).
func (c *tailnetCheck) holds(tags []string) bool {
	if c.src == nil {
		return false
	}
	if !c.asked {
		c.asked = true
		c.ask()
	}
	if !c.ok {
		return false
	}
	if len(tags) == 0 {
		return len(c.tags) == 0
	}
	return slices.ContainsFunc(c.tags, func(t string) bool { return slices.Contains(tags, t) })
}

// ask asks Self, then WhoIs, and keeps whether the device is a member,
// within tailnetMaxAsks.
func (c *tailnetCheck) ask() {
	if !c.v.takeAsk(c.route, c.org) {
		c.limited = true
		return
	}
	defer c.v.endAsk(c.route, c.org)
	var ctx context.Context
	ctx, c.cancel = c.v.withDeadline(c.req)
	self, ok := c.src.selfFor(ctx)
	if !ok {
		c.failed = c.req.Err() == nil // not when the check's own client left
		return
	}
	if self.State != "running" || self.Tailnet == "" {
		return
	}
	if self.ID == "" {
		// A running device always has an id: an answer without one can't
		// tell the box's own device from the one asked of.
		c.failed = true
		return
	}
	who, err := c.src.ask.WhoIs(ctx, c.peer)
	if err != nil {
		c.failed = !errors.Is(err, errTailnetNoPeer)
		return
	}
	c.tags = who.Tags
	c.ok = !who.Shared && who.Tailnet == self.Tailnet && slices.Contains(who.Addrs, c.peer) &&
		self.ID != "" && who.ID != self.ID &&
		!slices.ContainsFunc(who.Addrs, func(a netip.Addr) bool { return a == self.IPv4 || a == self.IPv6 })
}

// takeAsk takes a place among the checks asking tailscaled, of the box, of
// route and of org (route's organisation); false when any has none left.
func (v *Verifier) takeAsk(route, org string) bool {
	v.asksMu.Lock()
	defer v.asksMu.Unlock()
	if v.asks >= tailnetMaxAsks || v.asksOf[route] >= tailnetMaxAsksPerRoute || v.asksOfOrg[org] >= tailnetMaxAsksPerOrg {
		return false
	}
	v.asks++
	v.asksOf[route]++
	v.asksOfOrg[org]++
	return true
}

// endAsk gives back the place takeAsk took. Once no check asks, the log
// may say the bound again.
func (v *Verifier) endAsk(route, org string) {
	v.asksMu.Lock()
	defer v.asksMu.Unlock()
	v.asks--
	if v.asksOf[route]--; v.asksOf[route] <= 0 {
		delete(v.asksOf, route)
	}
	if v.asksOfOrg[org]--; v.asksOfOrg[org] <= 0 {
		delete(v.asksOfOrg, org)
	}
	if v.asks == 0 {
		v.busySaid = false
	}
}

// done ends the check's question: what it could not ask is logged once, in
// the verifier's words, until tailscaled answers again.
func (c *tailnetCheck) done() {
	if c.cancel != nil {
		c.cancel()
	}
	if !c.asked || c.src == nil {
		return
	}
	if c.limited {
		c.v.asksMu.Lock()
		say := !c.v.busySaid
		c.v.busySaid = true
		c.v.asksMu.Unlock()
		if say && c.v.logf != nil {
			c.v.logf("sheerglass-agent: the verifier has too many tailnet checks at once; it answers 429 to more of a route, an organisation or the box until some end")
		}
		return
	}
	switch {
	case c.failed && c.v.tailnetSaid.CompareAndSwap(false, true) && c.v.logf != nil:
		c.v.logf("sheerglass-agent: the verifier cannot ask %s's tailscaled who a device is; the tailnet's entries admit nobody until it can", ingress.TailnetName)
	case !c.failed:
		c.v.tailnetSaid.Store(false)
	}
}

// setTailnet makes ask the way the verifier asks the box's tailnet (nil:
// no tailnet entry holds), read anew: what Self read before is dropped.
func (v *Verifier) setTailnet(ask tailnetAsker) {
	var src *tailnetSource
	if ask != nil {
		src = &tailnetSource{ask: ask, clk: v.clk}
	}
	if old := v.tailnet.Swap(src); old != nil {
		if c, ok := old.ask.(*tailnetClient); ok && (src == nil || src.ask != old.ask) {
			c.close()
		}
	}
}

// tailnetTags reports whether tags are tags a tailnet entry may name.
func tailnetTags(tags []string) bool {
	return len(tags) <= spec.MaxTailnetTags && !slices.ContainsFunc(tags, func(t string) bool { return !spec.TailnetTag(t) })
}

// tailnetOf is sg-tailnet's run volume as as records it, where its
// tailscaled's socket is; nil when as has no sg-tailnet, or no such volume.
func tailnetOf(as *model.Assignment) *model.VolumeSpec {
	if as == nil || !slices.ContainsFunc(as.Containers, func(c model.Container) bool { return c.Name == ingress.TailnetName }) {
		return nil
	}
	i := slices.IndexFunc(as.Volumes, func(v model.VolumeSpec) bool { return v.Name == ingress.TailnetRunVolume })
	if i < 0 {
		return nil
	}
	v := as.Volumes[i]
	return &v
}

// syncTailnet gives the verifier, and the report, the box's tailnet as as
// has it: a client of the tailscaled whose socket is in sg-tailnet's run
// volume, whose directory is read from the volume's record (volume.Dir),
// never from what a container wrote; none when as has no sg-tailnet. It
// runs where syncVerifier does, and makes no call to tailscaled.
func (a *Agent) syncTailnet(as *model.Assignment) {
	v := a.theVerifier()
	vol := tailnetOf(as)
	if vol == nil {
		v.setTailnet(nil)
		return
	}
	dir, err := volume.Dir(a.DataRoot, *vol)
	if err != nil {
		// The record's words: a volume's name and path, the server's.
		a.logf("sheerglass-agent: %v; the tailnet's entries admit nobody", err)
		v.setTailnet(nil)
		return
	}
	v.AskTailnet(a.DataRoot, dir)
}

// AskTailnet makes v ask the tailscaled whose socket is in dir,
// sg-tailnet's run volume's directory under dataRoot (volume.Dir of the
// volume's record), who a device is; dir "" asks none, and no tailnet
// entry holds.
func (v *Verifier) AskTailnet(dataRoot, dir string) {
	if dir == "" {
		v.setTailnet(nil)
		return
	}
	v.setTailnet(newTailnetClient(dataRoot, dir))
}

// tailnetFacts are what the box's tailnet device tells of itself, for the
// report, within a check's wait (verifyDeadline, on the verifier's clock);
// nil on a node without sg-tailnet. What can't be read is the state
// unknown, without an address; a tailscaled that did not answer in time
// is not-answering, and is not asked by the reports of the next
// tailnetStuckFor, so that a stuck one slows the node's loop once.
func (a *Agent) tailnetFacts(ctx context.Context) *api.TailnetFacts {
	return a.theVerifier().tailnetFacts(ctx)
}

func (v *Verifier) tailnetFacts(ctx context.Context) *api.TailnetFacts {
	src := v.tailnet.Load()
	if src == nil {
		return nil
	}
	f := &api.TailnetFacts{State: tailnetUnknown}
	if src.stuck() {
		f.State = tailnetNotAnswering
		return f
	}
	sctx, cancel := v.withDeadline(ctx)
	defer cancel()
	self, ok := src.selfFor(sctx)
	if !ok {
		if sctx.Err() != nil && ctx.Err() == nil {
			src.markStuck()
			f.State = tailnetNotAnswering
		}
		return f
	}
	f.State, f.Server = self.State, self.Server
	if self.IPv4.IsValid() {
		f.IPv4 = self.IPv4.String()
	}
	if self.IPv6.IsValid() {
		f.IPv6 = self.IPv6.String()
	}
	return f
}
