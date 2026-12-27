package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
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
// certificate only for a name whose challenge reaches the box, so no
// organisation spends the box's one ACME account on names that fail, and
// at most directCap names of each organisation are served (the rest say
// over-cap), so that none uses up its limits for another. Cloudflare does
// not decide it: a name whose record points at the tunnel is not served
// directly, and one whose record its owner points at the box is, whether
// Cloudflare is on or off. So turning Cloudflare on or off leaves every
// name served where it was until its record moves: on, the save publishes
// each name's tunnel route and tagged record (never over a record it did
// not write); off, cloudflared keeps its token and the tunnel its routes.
//
// A deploy looks its own domains up before it composes; the watch
// (watchDirect, every directEvery) looks every hosted name up again,
// checks the certificate of each name served, and recomposes the ingress
// node when the names served change: that changes the two Caddys' Reload
// files alone, and recreates no container. A lookup that fails keeps what
// was known, and a name not looked up since sheerglassd started is served
// as the stored sg-caddypublic serves it. A name is never silent: status
// gives each app domain that is not served directly as it should be one of
// the words below.

// directEvery is how often the watch looks the names up again.
const directEvery = 5 * time.Minute

// defaultDirectCap is how many app domains of one organisation
// sg-caddypublic serves at most.
const defaultDirectCap = 25

// directLookTimeout bounds each lookup; directLookers is how many run at
// once.
const (
	directLookTimeout = 5 * time.Second
	directLookers     = 8
)

// The words of a WarnDirectRoute warning, in parentheses in its message.
const (
	// DirectWaitingForRecord: Cloudflare is off and the name does not
	// resolve to the box alone.
	DirectWaitingForRecord = "waiting-for-record"
	// DirectServedDirectly: Cloudflare is on and the name's record, which
	// SheerGlass did not write, points at the box, which serves it.
	DirectServedDirectly = "served-directly"
	// DirectOverCap: the organisation has more names that point at the box
	// than the box serves for one organisation.
	DirectOverCap = "over-cap"
	// DirectCertificateMissing: the box serves the name but presented no
	// valid certificate for it when last checked.
	DirectCertificateMissing = "certificate-missing"
	// DirectEntryHeld: the name points at the box but sg-caddypublic is
	// held back (gatePublic: sg-edge's gateway is not public_listen's).
	DirectEntryHeld = "public-entry-held"
)

// directLook is what was last learnt of a name: whether it resolves to the
// box alone, and whether the box presented a valid certificate for it.
type directLook struct {
	box       bool
	certKnown bool
	cert      bool
}

// directState is what the lookups learnt, by canonical name. It lives in
// memory: after a restart a name is served as the stored sg-caddypublic
// served it until it is looked up again.
type directState struct {
	mu    sync.Mutex
	looks map[string]directLook
	// quiet: a failed lookup of public.hostname was logged.
	quiet bool
}

func (d *directState) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.looks = nil
}

func (d *directState) get(host string) (directLook, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l, ok := d.looks[host]
	return l, ok
}

// keepOnly forgets every name but names.
func (d *directState) keepOnly(names []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for h := range d.looks {
		if !slices.Contains(names, h) {
			delete(d.looks, h)
		}
	}
}

func (d *directState) setBox(host string, box bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.looks == nil {
		d.looks = map[string]directLook{}
	}
	l := d.looks[host]
	if l.box != box {
		l.certKnown = false
	}
	l.box = box
	d.looks[host] = l
}

func (d *directState) setCert(host string, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if l, found := d.looks[host]; found {
		l.certKnown, l.cert = true, ok
		d.looks[host] = l
	}
}

// directMode reports whether sg-caddypublic runs under snap, the default
// organisation's settings: public.mode is direct, with a hostname, and
// this server has a public_listen. It builds no client.
func (s *Service) directMode(snap *settings.Snapshot) bool {
	return snap != nil && snap.Public.Mode == settings.PublicDirect && snap.Public.Hostname != "" && s.publicListen != ""
}

// cloudflareOn reports whether the default organisation's Cloudflare is
// on under snap, without building its client.
func (s *Service) cloudflareOn(snap *settings.Snapshot) bool {
	return s.cfOverride != nil || (snap != nil && snap.Cloudflare.Enabled && s.newCF != nil)
}

// directCapOf is how many app domains of one organisation sg-caddypublic
// serves at most.
func (s *Service) directCapOf() int {
	if s.directCap > 0 {
		return s.directCap
	}
	return defaultDirectCap
}

// lookupHost resolves host (the resolver tests replace).
func (s *Service) lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if s.directLookup != nil {
		return s.directLookup(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, err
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
		if hostname.Valid(d) && d != pub && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// lookDirect resolves public.hostname of snap and names, and records for
// each name whether every address it resolves to is the hostname's. A name
// that does not exist resolves to nothing of the box's; any other failure
// keeps what was known of it, and a failed lookup of the hostname keeps
// everything.
func (s *Service) lookDirect(ctx context.Context, snap *settings.Snapshot, given []string) {
	var names []string
	for _, h := range given {
		if h = hostname.Canonical(h); hostname.Valid(h) && !slices.Contains(names, h) {
			names = append(names, h)
		}
	}
	if len(names) == 0 {
		return
	}
	lctx, cancel := context.WithTimeout(ctx, directLookTimeout)
	box, err := s.lookupHost(lctx, snap.Public.Hostname)
	cancel()
	if err != nil || len(box) == 0 {
		s.direct.mu.Lock()
		if !s.direct.quiet {
			log.Printf("sheerglassd: api: direct mode: public.hostname %s could not be looked up; the app domains served stay as they are", snap.Public.Hostname)
		}
		s.direct.quiet = true
		s.direct.mu.Unlock()
		return
	}
	s.direct.mu.Lock()
	s.direct.quiet = false
	s.direct.mu.Unlock()
	type result struct {
		host  string
		addrs []netip.Addr
		err   error
	}
	work, results := make(chan string), make(chan result, len(names))
	var wg sync.WaitGroup
	for range min(directLookers, len(names)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range work {
				lctx, cancel := context.WithTimeout(ctx, directLookTimeout)
				addrs, err := s.lookupHost(lctx, h)
				cancel()
				results <- result{h, addrs, err}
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
		var dnsErr *net.DNSError
		switch {
		case r.err == nil:
			s.direct.setBox(r.host, len(r.addrs) > 0 && !slices.ContainsFunc(r.addrs, func(a netip.Addr) bool {
				return !slices.Contains(box, a.Unmap())
			}))
		case errors.As(r.err, &dnsErr) && dnsErr.IsNotFound:
			s.direct.setBox(r.host, false)
		}
	}
}

// directServe is what sg-caddypublic serves of hosted, the routes of every
// organisation's apps on the ingress node, under snap: each organisation's
// names that resolve to the box (or, not looked up since sheerglassd
// started, that stored, the names the stored sg-caddypublic serves, holds),
// at most directCapOf of each in its sorted order; sorted. over is the
// names left out by the cap.
func (s *Service) directServe(snap *settings.Snapshot, hosted []hostedRoute, stored []string) (served []string, over map[string]bool) {
	if !s.directMode(snap) {
		return nil, nil
	}
	byOrg := map[string][]hostedRoute{}
	for _, h := range hosted {
		byOrg[h.org] = append(byOrg[h.org], h)
	}
	over = map[string]bool{}
	for _, hs := range byOrg {
		n := 0
		for _, d := range directNames(snap, hs) {
			if slices.Contains(served, d) {
				continue // another organisation's name: never two
			}
			l, known := s.direct.get(d)
			if !(known && l.box) && (known || !slices.Contains(stored, d)) {
				continue
			}
			if n++; n > s.directCapOf() {
				over[d] = true
				continue
			}
			served = append(served, d)
		}
	}
	slices.Sort(served)
	return served, over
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
// (lookDirect), recomposes the node when what sg-caddypublic serves changes,
// and checks the certificate of each name it serves. Outside direct mode it
// forgets what it learnt.
func (s *Service) watchDirect(ctx context.Context, _ time.Time) error {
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
	s.direct.keepOnly(names)
	s.lookDirect(ctx, snap, names)
	stored, err := s.storedDirectOf(ctx, ingID)
	if err != nil {
		return err
	}
	held, err := s.directHeld(ctx, ingID)
	if err != nil {
		return err
	}
	if held {
		return nil
	}
	served, _ := s.directServe(snap, hosted, stored)
	if !slices.Equal(served, stored) {
		if _, err := s.recompose(ctx, []string{ingID}, nil, false); err != nil {
			return fmt.Errorf("recompose %s for the app domains it serves directly: %w", ingID, err)
		}
	}
	for _, d := range served {
		s.direct.setCert(d, s.checkCert(ctx, d) == nil)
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
	_, over := s.directServe(snap, hosted, stored)
	cfOn, assigned := s.cloudflareOn(snap), sc.Org() != def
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
		word := ""
		switch {
		case over[d]:
			word = DirectOverCap
		case known && l.box && held:
			word = DirectEntryHeld
		case known && l.box && l.certKnown && !l.cert:
			word = DirectCertificateMissing
		case known && l.box && cfOn:
			word = DirectServedDirectly
		case known && !l.box && !cfOn:
			word = DirectWaitingForRecord
		}
		if word != "" {
			out = append(out, Warning{Kind: WarnDirectRoute, Key: h.app, Message: directWordMessage(h.app, d, word, assigned, s.directCapOf())})
		}
	}
	return out, nil
}

// directWordMessage is the message of app's domain d with word. assigned:
// d is a host an operator assigned to the organisation, whose record is in
// the box operator's zone.
func directWordMessage(app, d, word string, assigned bool, limit int) string {
	what := ""
	switch word {
	case DirectWaitingForRecord:
		what = "point an A (or AAAA) record for it at the box; SheerGlass writes none in direct mode, and looks again every 5 minutes"
		if assigned {
			what = "its record is in the box's operator's zone: ask the box's operator to point it at the box"
		}
		return fmt.Sprintf("%s of app %s is not served by the box yet (%s): %s", d, app, word, what)
	case DirectServedDirectly:
		what = "its record points at the box and was not written by SheerGlass, which leaves it; to move it onto the tunnel, delete that record and deploy the app again"
		if assigned {
			what = "its record points at the box and was not written by SheerGlass; the box's operator moves it onto the tunnel"
		}
		return fmt.Sprintf("%s of app %s is served by the box itself, not the tunnel (%s): %s", d, app, word, what)
	case DirectOverCap:
		return fmt.Sprintf("%s of app %s is not served by the box (%s): the box serves at most %d domains of one organisation itself; the others wait until one goes", d, app, word, limit)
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
		if l, known := s.direct.get(hostname.Canonical(d)); !known || !l.box {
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
			if !slices.Contains(own, d) {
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
