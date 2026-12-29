package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Direct mode's app domains (design: "Direct mode for apps").
//
// sg-caddypublic serves an app domain only while every address the name
// resolves to is one of public.hostname's (the box's): Caddy orders a
// certificate only for a name whose challenge reaches the box. Two limits
// keep one organisation from using up the box's one ACME account for the
// others: at most directCap of its names are served at once (the names
// served already rank first, so a new one never pushes a live one out: it
// waits, over-cap), and at most directWeekly are newly served in any
// directWindow (the rest wait, weekly-limit). Cloudflare does not decide
// it: a name whose record points at the tunnel is not served directly, and
// one whose record its owner points at the box is, whether Cloudflare is
// on or off. So turning Cloudflare on or off leaves every name served
// where it was until its record moves: on, the save publishes each name's
// tunnel route and tagged record (never over a record it did not write);
// off, cloudflared keeps its token and the tunnel its routes.
//
// A deploy looks its own domains up before it composes; the watch
// (watchDirect, every directEvery) looks every hosted name up again,
// checks the certificate of each name served (not in the pass that first
// serves it), and recomposes the ingress node when the names served
// change: that changes the two Caddys' Reload files alone, and recreates
// no container. Each address family is looked up apart, and one that
// fails tells nothing; the hostname's addresses only grow from one look.
// A served name is dropped only at the second look in a row that misses
// it and, when the box had its certificate, not before directGrace after
// the first, as resolvers keep the old record for its time to live; a
// second miss counts only directMissGap after the first. A name not looked
// up since sheerglassd started is served as the stored sg-caddypublic
// serves it, and a look that misses it is its first miss. A name is never silent: status gives each app
// domain that is not served as it should be one of the words below.

// directEvery is how often the watch looks the names up again.
const directEvery = 5 * time.Minute

// directGrace is how long a served name that has its certificate stays
// served after its records left the box: a record's time to live, an hour
// at most.
const directGrace = time.Hour

// directMissGap is how long after a served name's first miss a second one
// counts: a deploy's look and the watch's seconds later are one failure.
const directMissGap = directEvery / 2

// directWindow is the window of the weekly limit.
const directWindow = 7 * 24 * time.Hour

// defaultDirectCap is how many app domains of one organisation
// sg-caddypublic serves at most; defaultDirectWeekly how many of them are
// newly served in any directWindow.
const (
	defaultDirectCap    = 25
	defaultDirectWeekly = 10
)

// directLookTimeout bounds each lookup; directLookers is how many names
// are looked up at once.
const (
	directLookTimeout = 5 * time.Second
	directLookers     = 8
)

// The words of a WarnDirectRoute warning, in parentheses in its message.
const (
	// DirectWaitingForRecord: the name does not resolve to the box alone,
	// and (with Cloudflare on) no record SheerGlass writes holds it either.
	DirectWaitingForRecord = "waiting-for-record"
	// DirectServedDirectly: Cloudflare is on and the name's record, which
	// SheerGlass did not write, points at the box, which serves it.
	DirectServedDirectly = "served-directly"
	// DirectRecordNotOurs: Cloudflare is on and a record SheerGlass did not
	// write (a proxied one too) points the name somewhere other than the box.
	DirectRecordNotOurs = "record-not-ours"
	// DirectOverCap: the organisation has more names that point at the box
	// than the box serves for one organisation.
	DirectOverCap = "over-cap"
	// DirectWeeklyLimit: the organisation's names newly served in the last
	// 7 days reached the weekly limit; the name waits for room.
	DirectWeeklyLimit = "weekly-limit"
	// DirectCertificateMissing: the box serves the name but presented no
	// valid certificate for it when last checked.
	DirectCertificateMissing = "certificate-missing"
	// DirectEntryHeld: the name points at the box but sg-caddypublic is
	// held back (gatePublic: sg-edge's gateway is not public_listen's).
	DirectEntryHeld = "public-entry-held"
)

// directMode reports whether sg-caddypublic runs under snap, the default
// organisation's settings: public.mode is direct, with a hostname, and
// this server has a public_listen. It builds no client.
func (s *Service) directMode(snap *settings.Snapshot) bool {
	return snap != nil && snap.Public.Mode == settings.PublicDirect && snap.Public.Hostname != "" && s.publicListen != ""
}

// directOn reports whether sg-caddypublic runs now (directMode of the
// default organisation's settings; false when they can't be read).
func (s *Service) directOn(ctx context.Context) bool {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	return err == nil && s.directMode(snap)
}

// cloudflareOn reports whether the default organisation's Cloudflare is
// on under snap, without building its client.
func (s *Service) cloudflareOn(snap *settings.Snapshot) bool {
	return s.cfOverride != nil || (snap != nil && snap.Cloudflare.Enabled && s.newCF != nil)
}

// directCapOf and directWeeklyOf are the limits (tests lower them).
func (s *Service) directCapOf() int {
	if s.directCap > 0 {
		return s.directCap
	}
	return defaultDirectCap
}

func (s *Service) directWeeklyOf() int {
	if s.directWeekly > 0 {
		return s.directWeekly
	}
	return defaultDirectWeekly
}

// lookupHost resolves host's addresses of network, "ip4" or "ip6" (the
// resolver tests replace).
func (s *Service) lookupHost(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if s.directLookup != nil {
		return s.directLookup(ctx, network, host)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, err
}

// family is one address family's answer: told is false when the lookup
// failed (it tells nothing); a name with no address of the family is told
// and empty.
type family struct {
	addrs []netip.Addr
	told  bool
}

// lookFamilies looks host's IPv4 and IPv6 addresses up apart, at once.
func (s *Service) lookFamilies(ctx context.Context, host string) (v4, v6 family) {
	one := func(network string) family {
		lctx, cancel := context.WithTimeout(ctx, directLookTimeout)
		defer cancel()
		addrs, err := s.lookupHost(lctx, network, host)
		var dnsErr *net.DNSError
		switch {
		case err == nil:
			return family{addrs: addrs, told: true}
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			return family{told: true}
		}
		return family{}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		v6 = one("ip6")
	}()
	v4 = one("ip4")
	wg.Wait()
	return v4, v6
}

// verdict is what a name's families tell against box, the hostname's
// addresses: any address told that is not the box's is a miss; addresses
// told that are all the box's a hit; both families told and empty a miss
// (empty); anything else, nothing.
func verdict(v4, v6 family, box []netip.Addr) (directVerdict, bool) {
	var addrs []netip.Addr
	for _, f := range []family{v4, v6} {
		if f.told {
			addrs = append(addrs, f.addrs...)
		}
	}
	switch {
	case !v4.told && !v6.told:
		return lookNothing, false
	case slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !slices.Contains(box, a.Unmap()) }):
		return lookMiss, false
	case len(addrs) > 0:
		return lookHit, false
	case v4.told && v6.told:
		return lookMiss, true
	}
	return lookNothing, false
}

// checkCert reports whether the box presents a certificate for host that
// the system's roots trust, read over loopback (watchCert's address).
func (s *Service) checkCert(ctx context.Context, host string) error {
	if s.directCert != nil {
		return s.directCert(ctx, host)
	}
	addr := s.watch.certAddr
	if addr == "" {
		addr = defaultCertAddr
	}
	ctx, cancel := context.WithTimeout(ctx, certDialTimeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: certDialTimeout}, Config: &tls.Config{ServerName: host}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

// directNames are the canonical app domains of hosted that sg-caddypublic
// may serve under snap: valid, never the public hostname
// (publicHostTaken), each once, sorted.
func directNames(snap *settings.Snapshot, hosted []hostedRoute) []string {
	pub := hostname.Canonical(snap.Public.Hostname)
	var out []string
	for _, h := range hosted {
		d := hostname.Canonical(h.route.Domain)
		if h.allTailnet {
			continue // served on the tailnet alone
		}
		if hostname.Valid(d) && d != pub && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// lookDirect looks public.hostname of snap and names up at now, and
// records what each look tells (directState.noteLook); stored is what the
// stored sg-caddypublic serves. Without any address of the hostname known,
// nothing is told.
func (s *Service) lookDirect(ctx context.Context, snap *settings.Snapshot, given, stored []string, now time.Time) {
	var names []string
	for _, h := range given {
		if h = hostname.Canonical(h); hostname.Valid(h) && !slices.Contains(names, h) {
			names = append(names, h)
		}
	}
	if len(names) == 0 {
		return
	}
	b4, b6 := s.lookFamilies(ctx, snap.Public.Hostname)
	box := s.direct.noteBox(hostname.Canonical(snap.Public.Hostname), b4.addrs, b6.addrs)
	s.direct.mu.Lock()
	failed := !b4.told || !b6.told
	if failed && !s.direct.quiet {
		log.Printf("sheerglassd: api: direct mode: public.hostname %s could not be looked up in full; its addresses known stay as they are", snap.Public.Hostname)
	}
	s.direct.quiet = failed
	s.direct.mu.Unlock()
	if len(box) == 0 {
		return
	}
	type result struct {
		host   string
		v4, v6 family
	}
	work, results := make(chan string), make(chan result, len(names))
	var wg sync.WaitGroup
	for range min(directLookers, len(names)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range work {
				v4, v6 := s.lookFamilies(ctx, h)
				results <- result{h, v4, v6}
			}
		}()
	}
	for _, h := range names {
		work <- h
	}
	close(work)
	wg.Wait()
	close(results)
	for r := range results {
		v, empty := verdict(r.v4, r.v6, box)
		s.direct.noteLook(r.host, v, empty, slices.Contains(stored, r.host), now)
	}
}

// directServe is what sg-caddypublic serves of hosted, the routes of every
// organisation's apps on the ingress node, under snap at now: each
// organisation's names the looks serve (or, not looked up since
// sheerglassd started, that stored, the names the stored sg-caddypublic
// serves, holds), those served already first, then the others in sorted
// order, at most directCapOf in all, and of the others at most
// directWeeklyOf newly served in the window; sorted. why is the word of
// each name a limit left out.
func (s *Service) directServe(snap *settings.Snapshot, hosted []hostedRoute, stored []string, now time.Time) (served []string, why map[string]string) {
	if !s.directMode(snap) {
		return nil, nil
	}
	byOrg := map[string][]hostedRoute{}
	var orgs []string
	for _, h := range hosted {
		if _, ok := byOrg[h.org]; !ok {
			orgs = append(orgs, h.org)
		}
		byOrg[h.org] = append(byOrg[h.org], h)
	}
	slices.Sort(orgs)
	why = map[string]string{}
	for _, o := range orgs {
		var live, fresh []string
		for _, d := range directNames(snap, byOrg[o]) {
			if slices.Contains(served, d) {
				continue // another organisation's name: never two
			}
			l, known := s.direct.get(d)
			inStored := slices.Contains(stored, d)
			switch {
			case known && !l.serve, !known && !inStored:
			case inStored:
				live = append(live, d)
			default:
				fresh = append(fresh, d)
			}
		}
		n, used := 0, s.direct.newlyServed(o, now, live)
		for _, d := range slices.Concat(live, fresh) {
			if n >= s.directCapOf() {
				why[d] = DirectOverCap
				continue
			}
			if !slices.Contains(live, d) && !s.direct.recent(o, d, now) {
				if used >= s.directWeeklyOf() {
					why[d] = DirectWeeklyLimit
					continue
				}
				used++
			}
			n++
			served = append(served, d)
		}
	}
	slices.Sort(served)
	return served, why
}

// directHosted is every organisation's routes on the ingress node ingID
// (tunnelHosts reads the same).
func (s *Service) directHosted(ctx context.Context, ingID string) ([]hostedRoute, error) {
	def := s.settings.DefaultOrg()
	grants, err := s.st.NodeGrants(ctx, ingID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(grants, def) {
		grants = append(grants, def)
	}
	var out []hostedRoute
	for _, o := range grants {
		routes, err := nodeRoutes(ctx, s.st, s.systemScope(o), ingID, "")
		if err != nil {
			return nil, fmt.Errorf("routes of organisation %s on %s: %w", o, ingID, err)
		}
		out = append(out, routes...)
	}
	return out, nil
}

// storedDirect is the app domains sg-caddypublic serves in body, the
// stored assignment of the ingress node (nil without one).
func storedDirect(body []byte) []string {
	var a model.Assignment
	if json.Unmarshal(body, &a) != nil {
		return nil
	}
	for _, c := range a.Containers {
		if c.Name == ingress.CaddyPublicName {
			return ingress.DirectServed(c)
		}
	}
	return nil
}

// storedDirectOf is storedDirect of nodeID's stored assignment; none when
// it has none or it can't be read (a name not looked up is then not kept).
func (s *Service) storedDirectOf(ctx context.Context, nodeID string) ([]string, error) {
	body, _, err := s.st.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) || unreadable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return storedDirect(body), nil
}

// directHeld reports whether gatePublic holds sg-caddypublic back on the
// ingress node ingID.
func (s *Service) directHeld(ctx context.Context, ingID string) (bool, error) {
	_, d, err := s.gatePublic(ctx, ingID, nil, &ingress.DirectEntry{})
	return d == nil, err
}

// watchDirect looks every app domain hosted on the ingress node up again
// (lookDirect), recomposes the node when what sg-caddypublic serves
// changes, records the names served for the weekly limit, and checks the
// certificate of each name it served before this pass. Outside direct mode
// it forgets what it learnt.
func (s *Service) watchDirect(ctx context.Context, now time.Time) error {
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		return err
	}
	if !s.directMode(snap) {
		s.direct.reset()
		return nil
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil {
		return err
	}
	if ingID == "" {
		s.direct.reset()
		return nil
	}
	hosted, err := s.directHosted(ctx, ingID)
	if err != nil {
		return err
	}
	names := directNames(snap, hosted)
	s.direct.keepOnly(names, now.Add(-directEvery))
	stored, err := s.storedDirectOf(ctx, ingID)
	if err != nil {
		return err
	}
	s.lookDirect(ctx, snap, names, stored, now)
	held, err := s.directHeld(ctx, ingID)
	if err != nil {
		return err
	}
	if held {
		return nil
	}
	served, _ := s.directServe(snap, hosted, stored, s.now())
	if !slices.Equal(served, stored) {
		if _, err := s.recompose(ctx, []string{ingID}, nil, false); err != nil {
			return fmt.Errorf("recompose %s for the app domains it serves directly: %w", ingID, err)
		}
	}
	byOrg := map[string][]string{}
	for _, h := range hosted {
		if d := hostname.Canonical(h.route.Domain); slices.Contains(served, d) && !slices.Contains(byOrg[h.org], d) {
			byOrg[h.org] = append(byOrg[h.org], d)
		}
	}
	for _, o := range slices.Sorted(maps.Keys(byOrg)) {
		s.direct.noteServed(o, byOrg[o], s.now())
	}
	s.direct.pruneServed(byOrg, s.now())
	for _, d := range served {
		if slices.Contains(stored, d) { // not in the pass that first serves it
			s.direct.setCert(d, s.checkCert(ctx, d) == nil)
		}
	}
	return nil
}

// directWarnings are the WarnDirectRoute warnings of sc's apps on the
// ingress node (app's alone when app is not ""): each app domain that the
// box does not serve directly as it should, with its word. The cap counts
// every app of sc's organisation; only the apps sc reads are named.
func (s *Service) directWarnings(ctx context.Context, sc *store.Scoped, app string) ([]Warning, error) {
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil || !s.directMode(snap) {
		return nil, err
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return nil, err
	}
	var rows []fragmentRow
	if app != "" {
		rows, err = appFragmentRows(ctx, sc, app)
	} else {
		rows, err = fragmentRows(ctx, sc)
	}
	if err != nil {
		return nil, err
	}
	reads := map[string]bool{}
	for _, r := range rows {
		if r.node == ingID {
			reads[r.app] = true
		}
	}
	if len(reads) == 0 {
		return nil, nil
	}
	hosted, err := nodeRoutes(ctx, s.st, s.systemScope(sc.Org()), ingID, "")
	if err != nil {
		return nil, err
	}
	stored, err := s.storedDirectOf(ctx, ingID)
	if err != nil {
		return nil, err
	}
	held, err := s.directHeld(ctx, ingID)
	if err != nil {
		return nil, err
	}
	_, why := s.directServe(snap, hosted, stored, s.now())
	cfOn := s.cloudflareOn(snap)
	pub := hostname.Canonical(snap.Public.Hostname)
	var out []Warning
	seen := map[string]bool{}
	for _, h := range hosted {
		d := hostname.Canonical(h.route.Domain)
		if !reads[h.app] || seen[d] || !hostname.Valid(d) || d == pub {
			continue
		}
		seen[d] = true
		l, known := s.direct.get(d)
		serving := l.serve || (!known && slices.Contains(stored, d))
		_, inZone := zoneFor(snap.Cloudflare.Zones, d)
		c := wordCase{app: h.app, host: d, assigned: sc.Org() != def, cfOn: cfOn, unmanaged: cfOn && !inZone,
			limit: s.directCapOf(), weekly: s.directWeeklyOf()}
		switch {
		case why[d] != "":
			c.word = why[d]
		case serving && held:
			c.word = DirectEntryHeld
		case serving && l.certKnown && !l.cert:
			c.word = DirectCertificateMissing
		case serving && cfOn && l.box:
			c.word = DirectServedDirectly
		case !known || serving:
		case !cfOn || c.unmanaged || l.empty:
			c.word = DirectWaitingForRecord
		case s.direct.recordNotOurs(d):
			c.word = DirectRecordNotOurs
		}
		if c.word != "" {
			out = append(out, Warning{Kind: WarnDirectRoute, Key: h.app, Message: c.message()})
		}
	}
	return out, nil
}

// wordCase is what a WarnDirectRoute message says of an app domain.
// assigned: the host is one an operator assigned to the organisation,
// whose record is in the box operator's zone; unmanaged: Cloudflare is on
// and the host is in no zone SheerGlass manages.
type wordCase struct {
	app, host, word           string
	assigned, cfOn, unmanaged bool
	limit, weekly             int
}

// dnsOnly is what each message that asks for a record says of proxying.
const dnsOnly = "DNS-only: a proxied (orange-cloud) record resolves to Cloudflare and never counts as the box"

func (c wordCase) message() string {
	d, app, word := c.host, c.app, c.word
	switch word {
	case DirectWaitingForRecord:
		what := "point an A (or AAAA) record for it at the box (" + dnsOnly + "); SheerGlass writes none in direct mode with Cloudflare off, and looks again every 5 minutes"
		switch {
		case c.assigned:
			what = "its record is in the box's operator's zone: ask the box's operator to point it at the box"
		case c.unmanaged:
			what = "it is in no zone SheerGlass manages (cloudflare.zones), so no tunnel record is written: point an A (or AAAA) record for it at the box (" + dnsOnly + "), or add its zone"
		case c.cfOn:
			what = "it has no record yet; SheerGlass writes its tunnel record at the app's deploy: deploy it again if none appears, or point an A (or AAAA) record at the box (" + dnsOnly + ")"
		}
		return fmt.Sprintf("%s of app %s is not served yet (%s): %s", d, app, word, what)
	case DirectServedDirectly:
		what := "its record points at the box and was not written by SheerGlass, which leaves it; to move it onto the tunnel, delete that record and deploy the app again"
		switch {
		case c.assigned:
			what = "its record points at the box and was not written by SheerGlass; the box's operator moves it onto the tunnel"
		case c.unmanaged:
			what = "it is in no zone SheerGlass manages (cloudflare.zones), so the box keeps serving it; add its zone to move it onto the tunnel"
		}
		return fmt.Sprintf("%s of app %s is served by the box itself, not the tunnel (%s): %s", d, app, word, what)
	case DirectRecordNotOurs:
		what := "a record SheerGlass did not write points it elsewhere, and SheerGlass leaves it: make it a DNS-only record at the box (a proxied record never counts as the box), or delete it and deploy the app again for the tunnel's"
		if c.assigned {
			what = "a record SheerGlass did not write points it elsewhere: ask the box's operator to fix it"
		}
		return fmt.Sprintf("%s of app %s is served by neither the box nor the tunnel (%s): %s", d, app, word, what)
	case DirectOverCap:
		return fmt.Sprintf("%s of app %s is not served by the box (%s): the box serves at most %d domains of one organisation itself, those it serves already first; this one waits until one goes", d, app, word, c.limit)
	case DirectWeeklyLimit:
		return fmt.Sprintf("%s of app %s is not served by the box yet (%s): the box newly serves at most %d domains of one organisation in any 7 days, as each needs a new certificate; this one waits for room", d, app, word, c.weekly)
	case DirectCertificateMissing:
		return fmt.Sprintf("the box serves %s of app %s but presented no valid certificate for it when last checked (%s): Caddy is getting one, or failing to; ports 80 and 443 must reach the box from the internet", d, app, word)
	}
	return fmt.Sprintf("%s of app %s points at the box, which does not serve it yet (%s): the public entry is held back; the box's operator sees why in sheerglass status", d, app, word)
}

// directDeployWarnings is what a deploy of app in org says of ds, its new
// domains, in direct mode with the box's Cloudflare off (snap, the
// default organisation's settings), once they were looked up: the box
// does not serve them while sg-caddypublic is held back, and each that
// does not point at the box needs its record (in the box operator's zone
// for an assigned host).
func (s *Service) directDeployWarnings(ctx context.Context, org, app string, ds []string, snap *settings.Snapshot) []string {
	def := s.settings.DefaultOrg()
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return nil
	}
	if held, err := s.directHeld(ctx, ingID); err == nil && held {
		why := "the public entry is held back; the box's operator sees why in sheerglass status"
		if org == def {
			if _, msg, err := s.publicGatewayProblem(ctx, def, snap); err == nil && msg != "" {
				why = msg
			}
		}
		return []string{fmt.Sprintf("app %s exposes %s, and the box does not serve it yet: %s", app, strings.Join(ds, ", "), why)}
	}
	var unpointed []string
	for _, d := range ds {
		if l, known := s.direct.get(hostname.Canonical(d)); !known || !l.serve {
			unpointed = append(unpointed, d)
		}
	}
	if len(unpointed) == 0 {
		return nil
	}
	if org != def {
		return []string{fmt.Sprintf("app %s exposes %s, which the box serves itself once its record points at the box; "+
			"that record is in the box's operator's zone: ask the box's operator to point it at the box", app, strings.Join(unpointed, ", "))}
	}
	return []string{directWarning(app, unpointed)}
}

// publishDirectTunnel publishes every app domain on the ingress node
// through the box's tunnel, as a deploy does, when the default
// organisation's Cloudflare is turned on in direct mode (cur, its saved
// settings): the tunnel is ensured, the node recomposed (cloudflared gets
// its token), the tunnel's routes set and each name's tagged record
// written, never over a record SheerGlass did not write. A name keeps
// being served by sg-caddypublic until its record resolves elsewhere.
func (s *Service) publishDirectTunnel(ctx context.Context, cur *settings.Snapshot) []string {
	def := s.settings.DefaultOrg()
	cf := s.cloudflare(def, cur)
	if cf == nil {
		return nil
	}
	internal := func(what string, err error) []string {
		log.Printf("sheerglassd: api: %s: %v", what, err)
		return []string{what + ": internal error (see the server log)"}
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil {
		return internal("tunnel routes and DNS", err)
	}
	if ingID == "" {
		return nil
	}
	hosted, err := s.directHosted(ctx, ingID)
	if err != nil {
		return internal("tunnel routes and DNS", err)
	}
	if len(hosted) == 0 {
		return nil
	}
	t, _, err := s.prepareTunnel(ctx, def, cur, cf, true)
	if err != nil {
		return internal("tunnel routes and DNS", err)
	}
	warnings := slices.Clone(t.warnings)
	if t.id == "" {
		return warnings
	}
	if _, err := s.recompose(ctx, []string{ingID}, nil, false); err != nil {
		return append(warnings, internal("recompose for the tunnel", err)...)
	}
	var own []string
	type orgApp struct{ org, app string }
	others := map[orgApp][]string{}
	var order []orgApp
	for _, h := range hosted {
		d := hostname.Canonical(h.route.Domain)
		if h.org == def {
			// A host in no managed zone gets no record (the box serves it
			// while it points there).
			if _, ok := zoneFor(cur.Cloudflare.Zones, d); ok && !slices.Contains(own, d) {
				own = append(own, d)
			}
			continue
		}
		k := orgApp{h.org, h.app}
		if _, ok := others[k]; !ok {
			order = append(order, k)
		}
		if !slices.Contains(others[k], d) {
			others[k] = append(others[k], d)
		}
	}
	warnings = append(warnings, s.publish(ctx, cf, def, cur.Cloudflare.Zones, ingID, t, own)...)
	for _, k := range order {
		warnings = append(warnings, s.publishAssigned(ctx, k.org, k.app, "", others[k], t)...)
	}
	return warnings
}

// boxNetRanges are the ranges of the app networks in a, the ingress node's
// assignment before the platform joins it (CaddyOptions.BoxRanges).
func boxNetRanges(a *model.Assignment) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range a.Networks {
		for _, s := range []string{n.IPv4Subnet, n.IPv6Subnet} {
			if p, err := netip.ParsePrefix(s); err == nil && p.Bits() > 0 && !slices.Contains(out, p.Masked()) {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// directStops are the app domains the box serves itself that a save of
// org's settings from cur to proposed stops (the default organisation's
// public entry): every one, when it turns direct mode off; when it moves
// public.hostname and stays in direct mode, each that does not resolve to
// the new hostname's addresses alone (all, when the hostname can't be
// looked up in full), as the watch then judges them. Nothing else can
// serve a name whose record points at the box, so the save needs
// accept_stop to name each (SettingsRequest.AcceptStop). kept is the
// served names the move keeps, for directStopsKept.
func (s *Service) directStops(ctx context.Context, org string, cur, proposed *settings.Snapshot) (stops, kept []string, err error) {
	can, moved := s.stopCase(org, cur, proposed)
	if !can {
		return nil, nil, nil
	}
	served, err := s.directServedNow(ctx)
	if err != nil || len(served) == 0 || !moved {
		return served, nil, err
	}
	stops, kept = s.hostnameStops(ctx, proposed.Public.Hostname, served)
	return stops, kept, nil
}

// directStopsKept is directStops without a lookup, under the save lock:
// a move of the hostname stops every served name but kept, which
// directStops found at the new hostname's addresses before the lock.
func (s *Service) directStopsKept(ctx context.Context, org string, cur, proposed *settings.Snapshot, kept []string) ([]string, error) {
	can, moved := s.stopCase(org, cur, proposed)
	if !can {
		return nil, nil
	}
	served, err := s.directServedNow(ctx)
	if err != nil || !moved {
		return served, err
	}
	return slices.DeleteFunc(served, func(d string) bool { return slices.Contains(kept, d) }), nil
}

// stopCase reports whether a save from cur to proposed of org's settings
// can stop app domains the box serves itself (can), and whether it does so
// by moving the hostname in direct mode (moved) rather than turning direct
// mode off.
func (s *Service) stopCase(org string, cur, proposed *settings.Snapshot) (can, moved bool) {
	if org != s.settings.DefaultOrg() || !s.directMode(cur) {
		return false, false
	}
	if !s.directMode(proposed) {
		return true, false
	}
	moved = hostname.Canonical(cur.Public.Hostname) != hostname.Canonical(proposed.Public.Hostname)
	return moved, moved
}

// hostnameStops splits served into the names that do not resolve to
// host's addresses alone (stops) and those that do (kept); every name
// stops when host can't be looked up in full or has no address, and a name
// stops when one of its own families can't be looked up.
func (s *Service) hostnameStops(ctx context.Context, host string, served []string) (stops, kept []string) {
	b4, b6 := s.lookFamilies(ctx, host)
	box := slices.Concat(b4.addrs, b6.addrs)
	if !b4.told || !b6.told || len(box) == 0 {
		return slices.Clone(served), nil
	}
	hit := make([]bool, len(served))
	sem := make(chan struct{}, directLookers)
	var wg sync.WaitGroup
	for i, d := range served {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			v4, v6 := s.lookFamilies(ctx, d)
			v, _ := verdict(v4, v6, box)
			// Kept only when both families were told: one that failed
			// may hold an address elsewhere, which the watch drops later.
			hit[i] = v == lookHit && v4.told && v6.told
		}()
	}
	wg.Wait()
	for i, d := range served {
		if hit[i] {
			kept = append(kept, d)
		} else {
			stops = append(stops, d)
		}
	}
	return stops, kept
}

// directServedNow is what sg-caddypublic serves in the ingress node's
// stored assignment (none outside direct mode).
func (s *Service) directServedNow(ctx context.Context) ([]string, error) {
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return nil, err
	}
	return s.storedDirectOf(ctx, ingID)
}

// stopsText is the refusal (and the dry run's warning) of a save that
// stops stops.
func stopsText(stops []string) string {
	return fmt.Sprintf("the save stops %s, which the box serves itself (turning direct mode off stops every one; a new public.hostname, each that does not resolve to its addresses alone): "+
		"nothing else can serve a name while its record points at the box; "+
		"save again with accept_stop naming each of them (sheerglass settings set --accept-stop=%s, or confirm the stop in the web UI) to stop them",
		strings.Join(stops, ", "), strings.Join(stops, ","))
}

// stopsAccepted reports whether accept names every domain of stops.
func stopsAccepted(stops, accept []string) bool {
	return !slices.ContainsFunc(stops, func(d string) bool {
		return !slices.ContainsFunc(accept, func(a string) bool { return hostname.Canonical(a) == d })
	})
}

// stopsRefusal is the refusal of a save that stops stops, which accept
// does not all name: the list as it is now (never accept's own text).
func stopsRefusal(stops, accept []string) error {
	if len(accept) == 0 {
		return serviceErr(KindInvalid, "%s", stopsText(stops))
	}
	return serviceErr(KindInvalid, "the stop accepted does not name every app domain the save stops now: %s", stopsText(stops))
}

// stopsEffect is what an accepted stop says.
func stopsEffect(stops []string) string {
	return "Stops serving " + strings.Join(stops, ", ") + ": the box no longer answers for them."
}

// stopsOfSave is directStops of a save of values to org's settings, as it
// would be proposed now (an agent's request, before it is held).
func (s *Service) stopsOfSave(ctx context.Context, org string, values map[string]json.RawMessage) ([]string, error) {
	_, mode := values["public.mode"]
	_, host := values["public.hostname"]
	if org != s.settings.DefaultOrg() || (!mode && !host) {
		return nil, nil
	}
	cur, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	sc := s.systemScope(org)
	proposed, _, err := s.ss.Propose(ctx, sc, values)
	if err != nil {
		return nil, nil // refused at the save itself, with its reason
	}
	stops, _, err := s.directStops(ctx, org, cur, proposed)
	return stops, err
}
