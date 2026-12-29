package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The box's public address, as public.hostname resolves in these tests,
// and an address of Cloudflare's, where a name with a tunnel record
// resolves.
var (
	boxAddr = netip.MustParseAddr("203.0.113.10")
	cfAddr  = netip.MustParseAddr("104.16.0.1")
)

// fakeDNS is the resolver the direct watch asks, one address family at a
// time ("ip4", "ip6"): a name with no address of a family does not exist
// there; a failing name (both families, or one) fails as a server that
// does not answer.
type fakeDNS struct {
	mu      sync.Mutex
	addrs   map[string][]netip.Addr
	failing map[string]bool // host, or host+" "+network
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{addrs: map[string][]netip.Addr{publicHost: {boxAddr}}, failing: map[string]bool{}}
}

// set gives host addrs; none: host does not exist.
func (d *fakeDNS) set(host string, addrs ...netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(addrs) == 0 {
		delete(d.addrs, host)
	} else {
		d.addrs[host] = addrs
	}
}

func (d *fakeDNS) fail(host string, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failing[host] = on
}

// failFamily makes host's lookups of network ("ip4" or "ip6") fail.
func (d *fakeDNS) failFamily(host, network string, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failing[host+" "+network] = on
}

func (d *fakeDNS) lookup(_ context.Context, network, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failing[host] || d.failing[host+" "+network] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	var out []netip.Addr
	for _, a := range d.addrs[host] {
		if a.Is4() == (network == "ip4") {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

// fakeCerts is the box's certificates as the direct watch checks them: a
// name in missing has none.
type fakeCerts struct {
	mu      sync.Mutex
	missing map[string]bool
}

func (c *fakeCerts) check(_ context.Context, host string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.missing[host] {
		return errors.New("no certificate")
	}
	return nil
}

func (c *fakeCerts) setMissing(host string, on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.missing == nil {
		c.missing = map[string]bool{}
	}
	c.missing[host] = on
}

// useDirectFakes points f's direct watch at a fake resolver and fake
// certificates.
func useDirectFakes(f *fixture) (*fakeDNS, *fakeCerts) {
	d, c := newFakeDNS(), &fakeCerts{}
	f.srv.Service().directLookup = d.lookup
	f.srv.Service().directCert = c.check
	return d, c
}

// directBox is a fixture in direct mode whose default organisation's
// Cloudflare is on or off (cloudflare), its client built from the saved
// settings, with the direct watch's fakes.
func directBox(t *testing.T, cloudflare bool) (*fixture, *fakeCloudflare, *fakeDNS, *fakeCerts) {
	t.Helper()
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.PublicListen = publicListen
		o.NewCloudflare = func(settings.Cloudflare, string) ingress.Cloudflare { return cf }
		o.Settings["cloudflare.zones"] = []config.ZoneConf{
			{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"}}
	})
	dns, certs := useDirectFakes(f)
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value"}, false)
	if cloudflare {
		mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	}
	if _, err := enablePublic(t, f, "direct"); err != nil {
		t.Fatal(err)
	}
	return f, cf, dns, certs
}

// directServed is the app domains the stored sg-caddypublic serves.
func directServed(t *testing.T, f *fixture) []string {
	t.Helper()
	a, _ := storedAssignment(t, f)
	c, ok := container(a, ingress.CaddyPublicName)
	if !ok {
		t.Fatalf("no sg-caddypublic in %v", containerNames(a))
	}
	return ingress.DirectServed(c)
}

// directWatch runs the direct watch at now, as the watcher does.
func directWatch(t *testing.T, f *fixture, now time.Time) {
	t.Helper()
	if err := f.srv.Service().watchDirect(context.Background(), now); err != nil {
		t.Fatal(err)
	}
}

// directWords are orgID's direct-route warnings in Status, by app: the
// word in parentheses of each.
func directWords(t *testing.T, f *fixture, orgID string) map[string][]string {
	t.Helper()
	st, err := f.srv.Service().Status(context.Background(), OwnerActor(orgID, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, w := range st.Warnings {
		if w.Kind != WarnDirectRoute {
			continue
		}
		i, j := strings.Index(w.Message, "("), strings.Index(w.Message, ")")
		if i < 0 || j < i {
			t.Fatalf("warning %q names no word", w.Message)
		}
		out[w.Key] = append(out[w.Key], w.Message[i+1:j])
	}
	return out
}

const blogSiteSpec = `name: blog
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: blog.example.test
`

// directProxyRange is sg-caddypublic's pinned address on the fixture's
// sg-edge, as sg-caddy's trusted proxies name it.
func directProxyRange(t *testing.T) string {
	t.Helper()
	_, pub, err := ingress.ProxyAddresses("10.254.254.0/24")
	if err != nil {
		t.Fatal(err)
	}
	return `"` + pub.String() + `/32"`
}

// publicOf is the stored sg-caddypublic of a and its config.
func publicOf(t *testing.T, a *model.Assignment) (model.Container, string) {
	t.Helper()
	c, ok := container(a, ingress.CaddyPublicName)
	if !ok || len(c.Files) != 1 {
		t.Fatalf("no sg-caddypublic in %v", containerNames(a))
	}
	return c, string(c.Files[0].Content)
}

// sg-caddypublic serves an app domain only while every address it resolves
// to is the box's (public.hostname's): Caddy then orders no certificate
// whose challenge would fail. A deploy looks its domains up; the watch
// looks every name up again; a name waiting for its record says so; a
// lookup that fails keeps what was known.
func TestDirectServesOnlyNamesThatPointAtTheBox(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	dns.set("mixed.example.test", boxAddr, netip.MustParseAddr("198.51.100.9"))
	for app, sp := range map[string]string{"shop": shopSpec, "blog": blogSiteSpec, "mixed": exposedSpec("mixed", "mixed.example.test")} {
		if _, err := f.owner.Deploy(ctx, app, sp, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := directServed(t, f); !slices.Equal(got, []string{"shop.example.test"}) {
		t.Errorf("served %v, want shop alone", got)
	}
	words := directWords(t, f, org)
	if !slices.Equal(words["blog"], []string{DirectWaitingForRecord}) || !slices.Equal(words["mixed"], []string{DirectWaitingForRecord}) || len(words["shop"]) != 0 {
		t.Errorf("words %v, want blog and mixed waiting for their record", words)
	}
	a, _ := storedAssignment(t, f)
	if _, caddy := caddyJSON(t, a); !strings.Contains(caddy, directProxyRange(t)) {
		t.Errorf("sg-caddy does not trust sg-caddypublic:\n%s", caddy)
	}
	now := time.Now()
	// blog's record now points at the box: the watch serves it.
	dns.set("blog.example.test", boxAddr)
	directWatch(t, f, now)
	if got := directServed(t, f); !slices.Equal(got, []string{"blog.example.test", "shop.example.test"}) {
		t.Errorf("served %v after blog's record, want blog and shop", got)
	}
	if words := directWords(t, f, org); len(words["blog"]) != 0 {
		t.Errorf("blog still has %v", words["blog"])
	}
	// A lookup that fails tells nothing: shop stays.
	dns.fail("shop.example.test", true)
	directWatch(t, f, now.Add(directEvery))
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("a failed lookup took shop away: %v", got)
	}
	// A record taken away: blog has its certificate, so it is kept for the
	// grace, and goes at the first look after.
	dns.set("blog.example.test")
	directWatch(t, f, now.Add(2*directEvery))
	directWatch(t, f, now.Add(3*directEvery))
	if got := directServed(t, f); !slices.Contains(got, "blog.example.test") {
		t.Errorf("blog dropped within its grace: %v", got)
	}
	directWatch(t, f, now.Add(2*directEvery+directGrace))
	if got := directServed(t, f); slices.Contains(got, "blog.example.test") {
		t.Errorf("blog served without a record after its grace: %v", got)
	}
}

// At most directCap names of each organisation are served directly, so
// that none spends the box's ACME account for another; the rest say
// over-cap. Two organisations on one node: an operator-assigned host of
// the other is served and routed to its own app, and neither organisation
// sees the other's names.
func TestDirectNamesCappedPerOrg(t *testing.T) {
	f, acme, dns := directTwoOrgs(t)
	f.srv.Service().directCap = 2
	for _, h := range []string{"a.example.test", "b.example.test", "c.example.test", "shop.acme.test"} {
		dns.set(h, boxAddr)
	}
	for _, app := range []string{"a", "b", "c"} {
		deployAs(t, f, org, app, exposedSpec(app, app+".example.test"), nil)
	}
	deployAs(t, f, acme.ID, "shop", exposedSpec("shop", "shop.acme.test"), nil)
	directWatch(t, f, time.Now())
	if got := directServed(t, f); !slices.Equal(got, []string{"a.example.test", "b.example.test", "shop.acme.test"}) {
		t.Errorf("served %v, want two of the default organisation's and acme's", got)
	}
	if words := directWords(t, f, org); !slices.Equal(words["c"], []string{DirectOverCap}) || len(words) != 1 {
		t.Errorf("the default organisation's words %v, want c over the cap and nothing else", words)
	}
	if words := directWords(t, f, acme.ID); len(words) != 0 {
		t.Errorf("acme's words %v, want none", words)
	}
	// acme's host goes to acme's container through sg-caddy.
	a, _ := storedAssignment(t, f)
	c, _ := caddyJSON(t, a)
	rs, err := ingress.StoredRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	frags, err := appFragments(context.Background(), allApps(f.st, acme.ID), "shop")
	if err != nil || len(frags) == 0 {
		t.Fatalf("acme's fragments %v, %v", frags, err)
	}
	var web string
	for _, fr := range frags {
		var fa model.Assignment
		if err := json.Unmarshal([]byte(fr.fragment), &fa); err != nil {
			t.Fatal(err)
		}
		if j := labelled(&fa, "sheerglass.service", "web"); j >= 0 {
			web = fa.Containers[j].Name
		}
	}
	i := slices.IndexFunc(rs, func(r ingress.Route) bool { return r.Domain == "shop.acme.test" })
	if i < 0 || web == "" || !rs[i].Dials(web) {
		t.Errorf("shop.acme.test routed %+v, want acme's %s", rs, web)
	}
}

// Turning Cloudflare on in direct mode, or off, leaves no app domain
// unserved at any point: a name the box serves directly stays until it no
// longer resolves to the box; the save that turns it on publishes the
// tunnel route and the tagged record of each name (never over a record it
// did not write), and a name whose owner keeps it at the box says so. Off,
// the tunnel keeps its routes, and a name moves to the box once it points
// there.
func TestCloudflareSwitchLeavesNoNameUnserved(t *testing.T) {
	ctx := context.Background()
	f, cf, dns, _ := directBox(t, true)
	const tunnelID = "tun-sheerglass-box"
	// blog: SheerGlass's record, at the tunnel. shop: its owner's A record,
	// at the box, which SheerGlass leaves alone.
	cf.mu.Lock()
	cf.dns["shop.example.test"] = ingress.ErrNotOurs
	cf.mu.Unlock()
	dns.set("blog.example.test", cfAddr)
	dns.set("shop.example.test", boxAddr)
	for app, sp := range map[string]string{"shop": shopSpec, "blog": blogSiteSpec} {
		if _, err := f.owner.Deploy(ctx, app, sp, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	served := func(when string, names ...string) {
		t.Helper()
		direct := directServed(t, f)
		a, _ := storedAssignment(t, f)
		_, caddy := caddyJSON(t, a)
		_, cfd := container(a, ingress.CloudflaredName)
		cf.mu.Lock()
		defer cf.mu.Unlock()
		for _, n := range names {
			tunnel := cfd && slices.Contains(cf.ingress[tunnelID], n) && cf.cnames[n] == tunnelID+".cfargotunnel.com" &&
				strings.Contains(caddy, `"`+n+`"`)
			if !slices.Contains(direct, n) && !tunnel {
				t.Errorf("%s: %s is served neither by the box nor by the tunnel (direct %v, tunnel %v)", when, n, direct, cf.ingress[tunnelID])
			}
		}
	}
	served("Cloudflare on", "shop.example.test", "blog.example.test")
	if words := directWords(t, f, org); !slices.Equal(words["shop"], []string{DirectServedDirectly}) || len(words["blog"]) != 0 {
		t.Errorf("words %v, want shop served-directly (its owner's record keeps it off the tunnel)", words)
	}

	res := mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": false}, false)
	if !slices.Contains(res.Effects, effectDirectCFOff) {
		t.Errorf("effects %q, want %q", res.Effects, effectDirectCFOff)
	}
	served("Cloudflare off", "shop.example.test", "blog.example.test")
	directWatch(t, f, now)
	served("Cloudflare off, watched", "shop.example.test", "blog.example.test")
	// blog's owner points it at the box with a record of their own.
	dns.set("blog.example.test", boxAddr)
	cf.mu.Lock()
	cf.dns["blog.example.test"] = ingress.ErrNotOurs
	cf.mu.Unlock()
	directWatch(t, f, now.Add(directEvery))
	served("blog repointed, watched", "shop.example.test", "blog.example.test")
	if got := directServed(t, f); !slices.Contains(got, "blog.example.test") {
		t.Errorf("blog points at the box and is not served by it: %v", got)
	}
	// news: deployed while Cloudflare is off, with no record yet.
	if _, err := f.owner.Deploy(ctx, "news", exposedSpec("news", "news.example.test"), nil); err != nil {
		t.Fatal(err)
	}

	res = mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true}, false)
	if !slices.Contains(res.Effects, effectDirectCFOn) {
		t.Errorf("effects %q, want %q", res.Effects, effectDirectCFOn)
	}
	served("Cloudflare on again", "shop.example.test", "blog.example.test", "news.example.test")
	cf.mu.Lock()
	newsRecord, blogTarget := cf.cnames["news.example.test"], cf.dns["blog.example.test"]
	cf.mu.Unlock()
	if newsRecord != tunnelID+".cfargotunnel.com" {
		t.Errorf("the save did not publish news's record: %q (warnings %q)", newsRecord, res.Warnings)
	}
	if !errors.Is(blogTarget, ingress.ErrNotOurs) {
		t.Error("blog's record changed hands")
	}
	directWatch(t, f, now.Add(2*directEvery))
	served("Cloudflare on again, watched", "shop.example.test", "blog.example.test", "news.example.test")
	// blog's owner deletes their record; its next deploy writes the tunnel's.
	cf.mu.Lock()
	delete(cf.dns, "blog.example.test")
	cf.mu.Unlock()
	if _, err := f.owner.Deploy(ctx, "blog", blogSiteSpec, nil); err != nil {
		t.Fatal(err)
	}
	served("blog's tunnel record written", "shop.example.test", "blog.example.test")
	dns.set("blog.example.test", cfAddr)
	directWatch(t, f, now.Add(3*directEvery))
	served("blog at the tunnel, watched", "shop.example.test", "blog.example.test")
	directWatch(t, f, now.Add(4*directEvery))
	served("blog at the tunnel, watched twice", "shop.example.test", "blog.example.test")
	directWatch(t, f, now.Add(3*directEvery+directGrace))
	served("blog at the tunnel, after its grace", "shop.example.test", "blog.example.test")
	if got := directServed(t, f); slices.Contains(got, "blog.example.test") {
		t.Errorf("blog resolves to the tunnel and the box still serves it after its grace: %v", got)
	}
}

// A deploy in direct mode with Cloudflare off whose domain does not point
// at the box says to point its record there, and nothing of Cloudflare;
// one that points there already says nothing of it; with Cloudflare on the
// tunnel's record is written and nothing is said of an A record.
func TestDirectWarnsToPointTheRecord(t *testing.T) {
	ctx := context.Background()
	f, _, _, _ := directBox(t, false)
	res, err := f.owner.DeployResult(ctx, "shop", shopSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "point an A (or AAAA) record for shop.example.test at the box; SheerGlass writes none in direct mode"
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, want) }) {
		t.Errorf("warnings = %q, want %q", res.Warnings, want)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "Cloudflare is off") }) {
		t.Errorf("warnings = %q: Cloudflare is not what serves the app", res.Warnings)
	}
	g, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if res, err = g.owner.DeployResult(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "A (or AAAA) record") }) {
		t.Errorf("warnings = %q for a name that points at the box", res.Warnings)
	}
	h, _, _, _ := directBox(t, true)
	if res, err = h.owner.DeployResult(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "A (or AAAA) record") }) {
		t.Errorf("warnings = %q with Cloudflare on", res.Warnings)
	}
}

// directTwoOrgs is a box in direct mode with Cloudflare off and a second
// organisation, acme, granted the node, with acme.test and every name
// under it assigned to it.
func directTwoOrgs(t *testing.T) (*fixture, store.Org, *fakeDNS) {
	t.Helper()
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "acme.test", Subtree: true, Org: acme.ID,
		CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	return f, acme, dns
}

// An assigned host's record is in the box operator's zone: its
// organisation is told the operator points it at the box, never to write
// it itself, in the deploy and in its status.
func TestDirectAssignedHostWarnsOfTheOperatorsRecord(t *testing.T) {
	f, acme, _ := directTwoOrgs(t)
	res := deployAs(t, f, acme.ID, "shop", exposedSpec("shop", "shop.acme.test"), nil)
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, "shop.acme.test") && strings.Contains(w, "the box's operator")
	}) {
		t.Errorf("warnings = %q, want the operator named", res.Warnings)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, ": point an A") }) {
		t.Errorf("warnings = %q tell a tenant to write in the operator's zone", res.Warnings)
	}
	st, err := f.srv.Service().Status(context.Background(), OwnerActor(acme.ID, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Warnings, func(w Warning) bool {
		return w.Kind == WarnDirectRoute && strings.Contains(w.Message, "the box's operator") && !strings.Contains(w.Message, "point an A")
	}) {
		t.Errorf("acme's status %+v, want the operator named", st.Warnings)
	}
}

// When sg-caddypublic is held back (sg-edge's gateway is not
// public_listen's), a deploy says the box does not serve the domain yet
// and why, and the app says public-entry-held.
func TestDirectHeldSaysTheDomainIsNotServed(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	f.srv.Service().edgeGW.note(f.nodeID, "10.254.254.128", edgeGatewaysOf(config.DefaultEdgeSubnet))
	res, err := f.owner.DeployResult(ctx, "shop", shopSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, "shop.example.test") && strings.Contains(w, "does not serve it yet") && strings.Contains(w, "public_listen")
	}) {
		t.Errorf("warnings = %q, want the domain said not served yet, and why", res.Warnings)
	}
	if words := directWords(t, f, org); !slices.Equal(words["shop"], []string{DirectEntryHeld}) {
		t.Errorf("words %v, want shop public-entry-held", words)
	}
	d, err := f.srv.Service().App(ctx, OwnerActor(org, SourceCLI), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(d.Warnings, func(w Warning) bool { return w.Kind == WarnDirectRoute && strings.Contains(w.Message, DirectEntryHeld) }) {
		t.Errorf("the app's warnings %+v, want public-entry-held", d.Warnings)
	}
}

// A served name whose certificate the box does not present says
// certificate-missing, until it does.
func TestDirectCertificateMissingIsSaid(t *testing.T) {
	ctx := context.Background()
	f, _, dns, certs := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	certs.setMissing("shop.example.test", true)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	directWatch(t, f, now)
	if words := directWords(t, f, org); !slices.Equal(words["shop"], []string{DirectCertificateMissing}) {
		t.Errorf("words %v, want shop certificate-missing", words)
	}
	certs.setMissing("shop.example.test", false)
	directWatch(t, f, now.Add(directEvery))
	if words := directWords(t, f, org); len(words["shop"]) != 0 {
		t.Errorf("words %v once the certificate is there", words)
	}
}

// After a restart, before a name is looked up again, it is served as the
// stored sg-caddypublic served it: a restart takes no name away.
func TestDirectRestartKeepsServedNames(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	f.srv.Service().direct.reset()
	dns.fail("shop.example.test", true)
	if _, err := f.owner.Deploy(ctx, "blog", blogSiteSpec, nil); err != nil {
		t.Fatal(err)
	}
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("a recompose after a restart took shop away: %v", got)
	}
}

// Names coming and going change only the two Caddys' Reload files: no
// container that serves is recreated.
func TestDirectAppRoutesRecreateNothing(t *testing.T) {
	ctx := context.Background()
	f, _, dns, certs := directBox(t, false)
	certs.setMissing("shop.example.test", true) // no grace: it goes at the second miss
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	pub0, _ := publicOf(t, a)
	caddy0, _ := caddyJSON(t, a)
	now := time.Now()
	for i, addrs := range [][]netip.Addr{{boxAddr}, nil} {
		dns.set("shop.example.test", addrs...)
		directWatch(t, f, now.Add(time.Duration(i)*directGrace))
		directWatch(t, f, now.Add(time.Duration(i)*directGrace+directEvery)) // a drop takes two misses
		a, _ := storedAssignment(t, f)
		pub, conf := publicOf(t, a)
		caddy, _ := caddyJSON(t, a)
		if pub.ConfigHash != pub0.ConfigHash || caddy.ConfigHash != caddy0.ConfigHash {
			t.Errorf("step %d: hashes %s %s, want %s %s: a container that serves is recreated", i, pub.ConfigHash, caddy.ConfigHash, pub0.ConfigHash, caddy0.ConfigHash)
		}
		if !slices.Equal(pub.Ports, pub0.Ports) || !slices.Equal(pub.Mounts, pub0.Mounts) || !slices.Equal(pub.Networks, pub0.Networks) || pub.MemoryMB != pub0.MemoryMB {
			t.Errorf("step %d: sg-caddypublic changed besides its config: %+v", i, pub)
		}
		if served := strings.Contains(conf, `"shop.example.test"`); served != (addrs != nil) {
			t.Errorf("step %d: shop served %v", i, served)
		}
	}
}

// In tunnel mode there is no sg-caddypublic, and sg-caddy trusts no
// second entry and marks no client.
func TestTunnelModeTrustsNoDirectProxy(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	if _, ok := container(a, ingress.CaddyPublicName); ok {
		t.Error("sg-caddypublic in tunnel mode")
	}
	if _, caddy := caddyJSON(t, a); strings.Contains(caddy, directProxyRange(t)) || strings.Contains(caddy, "sg_inside") {
		t.Errorf("sg-caddy trusts sg-caddypublic in tunnel mode:\n%s", caddy)
	}
}

// sg-caddy marks a client on the box in direct mode: sg-edge, Docker's
// pools, and the range of each app network on the node.
func TestDirectMarksAppNetworks(t *testing.T) {
	f, _, _, _ := directBox(t, false)
	sp := shopSpec + "networks:\n  default:\n    ipv4_subnet: 10.77.0.0/24\n"
	if _, err := f.owner.Deploy(context.Background(), "shop", sp, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	_, caddy := caddyJSON(t, a)
	for _, r := range []string{"10.254.254.0/24", "172.16.0.0/12", "192.168.0.0/16", "10.77.0.0/24"} {
		if !strings.Contains(caddy, `"`+r+`"`) {
			t.Errorf("sg-caddy does not mark %s as the box's:\n%s", r, caddy)
		}
	}
}

// The verifier counts sg-caddypublic as an entry proxy in direct mode: its
// pinned address is never a client's.
func TestDirectHopIsAVerifierProxy(t *testing.T) {
	f, _ := gateBox(t, func(o *fixtureConf) {
		o.Cloudflare = nil
		o.PublicListen = publicListen
		o.Settings["public.mode"] = "direct"
		o.Settings["public.hostname"] = publicHost
	})
	dns, _ := useDirectFakes(f)
	dns.set("gate.example.test", boxAddr)
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	vt := a.Verify
	if vt == nil {
		t.Fatal("no verifier table")
	}
	_, pub, _ := ingress.ProxyAddresses("10.254.254.0/24")
	if !slices.Contains(vt.Proxies, pub.String()) {
		t.Errorf("proxies %v do not hold sg-caddypublic's address %s", vt.Proxies, pub)
	}
	if !slices.Equal(vt.Peers, []string{ingress.CaddyName, ingress.CaddyPublicName}) {
		t.Errorf("peers %v", vt.Peers)
	}
	if _, conf := publicOf(t, a); !strings.Contains(conf, `"gate.example.test"`) {
		t.Errorf("sg-caddypublic does not serve the gated app:\n%s", conf)
	}
}

// Turning direct mode on builds no Cloudflare client: whether the box
// serves an app domain is the name's record, never Cloudflare's client.
func TestDirectModeBuildsNoCloudflareClient(t *testing.T) {
	cf := newFakeCloudflare()
	var built []settings.Cloudflare
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.PublicListen = publicListen
		o.NewCloudflare = func(c settings.Cloudflare, _ string) ingress.Cloudflare {
			built = append(built, c)
			return cf
		}
		o.Settings["cloudflare.zones"] = []config.ZoneConf{{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}}
	})
	useDirectFakes(f)
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value", "cloudflare.enabled": true,
		"cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	built = nil
	if _, err := enablePublic(t, f, "direct"); err != nil {
		t.Fatal(err)
	}
	if len(built) != 0 {
		t.Errorf("turning direct mode on built %d Cloudflare clients", len(built))
	}
}

// One look that finds no record is no drop: a served name goes only after
// two looks in a row miss it (and, with a certificate, after the grace).
func TestDirectDropNeedsTwoMisses(t *testing.T) {
	ctx := context.Background()
	f, _, dns, certs := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	certs.setMissing("shop.example.test", true) // no certificate: no grace
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dns.set("shop.example.test")
	directWatch(t, f, now)
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("one NXDOMAIN dropped shop: %v", got)
	}
	dns.set("shop.example.test", boxAddr)
	directWatch(t, f, now.Add(directEvery))
	dns.set("shop.example.test")
	directWatch(t, f, now.Add(2*directEvery))
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("two misses that were not in a row dropped shop: %v", got)
	}
	directWatch(t, f, now.Add(3*directEvery))
	if got := directServed(t, f); slices.Contains(got, "shop.example.test") {
		t.Errorf("two misses in a row kept shop: %v", got)
	}
}

// A lookup that answers one address family and fails the other is no miss
// for the family that answered: neither the box's addresses nor the
// name's shrink to what one lookup returned.
func TestDirectPartialLookupIsNoMiss(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	box6 := netip.MustParseAddr("2001:db8::10")
	dns.set(publicHost, boxAddr, box6)
	dns.set("shop.example.test", boxAddr, box6)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	directWatch(t, f, now)
	for _, host := range []string{publicHost, "shop.example.test"} {
		dns.failFamily(host, "ip6", true)
	}
	for i := 1; i <= 3; i++ {
		directWatch(t, f, now.Add(time.Duration(i)*directGrace))
		if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
			t.Fatalf("look %d with AAAA failing dropped shop: %v", i, got)
		}
	}
	// The hostname's AAAA failing alone: shop's AAAA is still the box's.
	dns.failFamily("shop.example.test", "ip6", false)
	directWatch(t, f, now.Add(4*directGrace))
	directWatch(t, f, now.Add(5*directGrace))
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("the hostname's AAAA failing dropped shop: %v", got)
	}
}

// A name with its certificate stays served for the grace after its records
// leave the box, as resolvers keep the old record for its time to live.
func TestDirectGraceKeepsACertifiedName(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	directWatch(t, f, now) // its certificate is checked
	dns.set("shop.example.test", cfAddr)
	for _, at := range []time.Duration{directEvery, 2 * directEvery, directGrace} {
		directWatch(t, f, now.Add(at))
		if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
			t.Fatalf("at %v after it moved: shop dropped within its grace: %v", at, got)
		}
	}
	directWatch(t, f, now.Add(directEvery+directGrace))
	if got := directServed(t, f); slices.Contains(got, "shop.example.test") {
		t.Errorf("shop still served after its grace: %v", got)
	}
}

// The cap ranks the names already served first: a new name, sorted before
// them or not, never pushes a live one out; it waits, over-cap.
func TestDirectCapKeepsServedNames(t *testing.T) {
	f, _, dns, _ := directBox(t, false)
	f.srv.Service().directCap = 2
	for _, h := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		dns.set(h, boxAddr)
	}
	deployAs(t, f, org, "b", exposedSpec("b", "b.example.test"), nil)
	deployAs(t, f, org, "c", exposedSpec("c", "c.example.test"), nil)
	deployAs(t, f, org, "a", exposedSpec("a", "a.example.test"), nil)
	if got := directServed(t, f); !slices.Equal(got, []string{"b.example.test", "c.example.test"}) {
		t.Errorf("served %v, want b and c, served first", got)
	}
	directWatch(t, f, time.Now())
	if got := directServed(t, f); !slices.Equal(got, []string{"b.example.test", "c.example.test"}) {
		t.Errorf("served %v after a look, want b and c", got)
	}
	if words := directWords(t, f, org); !slices.Equal(words["a"], []string{DirectOverCap}) {
		t.Errorf("words %v, want a over the cap", words)
	}
}

// At most directWeekly names of an organisation are newly served in any 7
// days: one more waits, weekly-limit, until the oldest leaves the window.
// A name served again within the window is not new.
func TestDirectWeeklyLimit(t *testing.T) {
	f, _, dns, _ := directBox(t, false)
	svc := f.srv.Service()
	svc.directWeekly = 2
	now := time.Now()
	svc.clock = func() time.Time { return now }
	for _, h := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		dns.set(h, boxAddr)
	}
	for _, app := range []string{"a", "b", "c"} {
		deployAs(t, f, org, app, exposedSpec(app, app+".example.test"), nil)
	}
	directWatch(t, f, now)
	if got := directServed(t, f); len(got) != 2 {
		t.Errorf("served %v, want two of the three", got)
	}
	words := directWords(t, f, org)
	waiting := 0
	for _, ws := range words {
		if slices.Equal(ws, []string{DirectWeeklyLimit}) {
			waiting++
		}
	}
	if waiting != 1 {
		t.Errorf("words %v, want one name at the weekly limit", words)
	}
	now = now.Add(directWindow + time.Hour)
	directWatch(t, f, now)
	if got := directServed(t, f); len(got) != 3 {
		t.Errorf("served %v a week later, want all three", got)
	}
}

// The names newly served are kept in a file beside the gateways', so that
// a restart does not open the window again.
func TestDirectWeeklyLimitSurvivesARestart(t *testing.T) {
	file := t.TempDir() + "/direct-names.json"
	now := time.Now()
	var a directState
	a.load(file)
	a.noteServed("org1", []string{"a.example.test", "b.example.test"}, now)
	var b directState
	b.load(file)
	if n := b.newlyServed("org1", now.Add(time.Hour), nil); n != 2 {
		t.Errorf("after a restart %d names newly served, want 2", n)
	}
	if n := b.newlyServed("org2", now, nil); n != 0 {
		t.Errorf("another organisation has %d", n)
	}
	if n := b.newlyServed("org1", now.Add(directWindow+time.Minute), nil); n != 0 {
		t.Errorf("%d after the window", n)
	}
}

// The first pass that serves a name checks no certificate (Caddy has not
// had it yet); the next does.
func TestDirectFirstPassChecksNoCertificate(t *testing.T) {
	ctx := context.Background()
	f, _, dns, certs := directBox(t, false)
	certs.setMissing("shop.example.test", true)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dns.set("shop.example.test", boxAddr)
	directWatch(t, f, now)
	if words := directWords(t, f, org); len(words["shop"]) != 0 {
		t.Errorf("words %v in the pass that first served shop", words)
	}
	directWatch(t, f, now.Add(directEvery))
	if words := directWords(t, f, org); !slices.Equal(words["shop"], []string{DirectCertificateMissing}) {
		t.Errorf("words %v, want certificate-missing at the next pass", words)
	}
}

// With Cloudflare on, a name that is neither at the box nor behind
// SheerGlass's record says so: record-not-ours when a record SheerGlass did
// not write holds it (a proxied record too), waiting-for-record when it
// has none.
func TestDirectCloudflareOnNamesEveryName(t *testing.T) {
	ctx := context.Background()
	f, cf, dns, _ := directBox(t, true)
	cf.mu.Lock()
	cf.dns["shop.example.test"] = ingress.ErrNotOurs
	cf.mu.Unlock()
	dns.set("shop.example.test", cfAddr) // a proxied record of the owner's
	for app, sp := range map[string]string{"shop": shopSpec, "blog": blogSiteSpec} {
		if _, err := f.owner.Deploy(ctx, app, sp, nil); err != nil {
			t.Fatal(err)
		}
	}
	directWatch(t, f, time.Now())
	words := directWords(t, f, org)
	if !slices.Equal(words["shop"], []string{DirectRecordNotOurs}) || !slices.Equal(words["blog"], []string{DirectWaitingForRecord}) {
		t.Errorf("words %v, want shop record-not-ours and blog waiting-for-record", words)
	}
}

// With Cloudflare on, an app the box serves directly in a zone SheerGlass
// does not manage deploys again: its domain stays served directly, with
// its word, and no record is written for it.
func TestDirectUnmanagedZoneRedeploys(t *testing.T) {
	ctx := context.Background()
	f, cf, dns, _ := directBox(t, false)
	sp := exposedSpec("site", "site.other.org")
	dns.set("site.other.org", boxAddr)
	if _, err := f.owner.Deploy(ctx, "site", sp, nil); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	res, err := f.owner.DeployResult(ctx, "site", sp, nil)
	if err != nil {
		t.Fatalf("redeploy of an app the box serves directly: %v", err)
	}
	if got := directServed(t, f); !slices.Contains(got, "site.other.org") {
		t.Errorf("served %v, want site", got)
	}
	cf.mu.Lock()
	_, written := cf.cnames["site.other.org"]
	cf.mu.Unlock()
	if written || slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "no managed zone") }) {
		t.Errorf("a record was tried for a host in no managed zone: %q", res.Warnings)
	}
	if words := directWords(t, f, org); !slices.Equal(words["site"], []string{DirectServedDirectly}) {
		t.Errorf("words %v, want site served-directly", words)
	}
}

// The box's own public addresses (the public hostname's) are marked as the
// box's: the host dialling its own public address passes no ips entry.
func TestDirectMarksTheBoxsOwnAddress(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set(publicHost, boxAddr, netip.MustParseAddr("2001:db8::10"))
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	_, caddy := caddyJSON(t, a)
	for _, r := range []string{boxAddr.String() + "/32", "2001:db8::10/128"} {
		if !strings.Contains(caddy, `"`+r+`"`) {
			t.Errorf("sg-caddy does not mark the box's own %s:\n%s", r, caddy)
		}
	}
}

// Turning direct mode off is a chosen stop: while the box serves any app
// domain itself, the save is refused unless accept_stop names each one it
// stops, and names them; with them named it goes ahead and says what stops.
// A box that serves none needs no acceptance.
func TestTurningDirectOffIsAChosenStop(t *testing.T) {
	ctx := context.Background()
	svc := func(f *fixture) *Service { return f.srv.Service() }
	off := func(t *testing.T) map[string]json.RawMessage {
		return settingsRequest(t, map[string]any{"public.mode": "off"}).Values
	}
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	owner := OwnerActor(org, SourceCLI)
	res, err := svc(f).SaveSettings(ctx, owner, SettingsRequest{Values: off(t)}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Stops, []string{"shop.example.test"}) ||
		!slices.ContainsFunc(res.Warnings, func(w string) bool {
			return strings.Contains(w, "shop.example.test") && strings.Contains(w, "accept_stop")
		}) {
		t.Errorf("dry run: stops %v, warnings %q; want shop named, and accept_stop", res.Stops, res.Warnings)
	}
	for _, accept := range [][]string{nil, {"blog.example.test"}} {
		_, err = svc(f).SaveSettings(ctx, owner, SettingsRequest{Values: off(t), AcceptStop: accept}, false)
		if err == nil || !strings.Contains(err.Error(), "shop.example.test") || !strings.Contains(err.Error(), "accept_stop") {
			t.Fatalf("a save accepting %v: %v, want refused naming shop and accept_stop", accept, err)
		}
	}
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("the refused save stopped shop: %v", got)
	}
	res, err = svc(f).SaveSettings(ctx, owner, SettingsRequest{Values: off(t), AcceptStop: res.Stops}, false)
	if err != nil {
		t.Fatalf("a save accepting what the dry run showed: %v", err)
	}
	if !slices.ContainsFunc(res.Effects, func(e string) bool { return strings.Contains(e, "shop.example.test") }) {
		t.Errorf("effects %q do not name what stops", res.Effects)
	}
	// Nothing served: nothing to accept.
	g, _, _, _ := directBox(t, false)
	if _, err := svc(g).SaveSettings(ctx, owner, SettingsRequest{Values: off(t)}, false); err != nil {
		t.Errorf("turning direct mode off with no app domain served: %v", err)
	}
}

// The acceptance is bound to the domains shown: a domain the box began
// serving between the dry run and the save is refused, and the refusal
// names the new list, which a save that accepts it then stops.
func TestAcceptedStopBindsTheDryRun(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	off := settingsRequest(t, map[string]any{"public.mode": "off"}).Values
	shown, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: off}, true)
	if err != nil {
		t.Fatal(err)
	}
	dns.set("blog.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "blog", blogSiteSpec, nil); err != nil {
		t.Fatal(err)
	}
	_, err = svc.SaveSettings(ctx, owner, SettingsRequest{Values: off, AcceptStop: shown.Stops}, false)
	if err == nil || !strings.Contains(err.Error(), "blog.example.test, shop.example.test") {
		t.Fatalf("a save accepting the dry run's %v after blog began: %v, want refused with the new list", shown.Stops, err)
	}
	if got := directServed(t, f); !slices.Equal(got, []string{"blog.example.test", "shop.example.test"}) {
		t.Errorf("served %v after the refusal, want both", got)
	}
	if _, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: off,
		AcceptStop: []string{"blog.example.test", "shop.example.test"}}, false); err != nil {
		t.Errorf("a save accepting the new list: %v", err)
	}
}

// An agent's save that turns direct mode off is held, its approval naming
// each app domain that stops, each on a line of its own; the approval is
// bound to them, so a domain served since is refused at its replay. One
// whose accept_stop does not name every domain it stops can never go
// through: it is refused at once, with the reason, and not held.
func TestAgentDirectOffHeldWithItsDomains(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	dns.set("blog.example.test", boxAddr)
	for app, sp := range map[string]string{"shop": shopSpec, "blog": blogSiteSpec} {
		if _, err := f.owner.Deploy(ctx, app, sp, nil); err != nil {
			t.Fatal(err)
		}
	}
	both := []string{"blog.example.test", "shop.example.test"}
	r := assess(t, f, agentOf("acct"), "SaveSettings", held(t, "PUT", "PUT /v1/settings", nil, nil,
		SettingsRequest{Values: settingsRequest(t, map[string]any{"public.mode": "off"}).Values, AcceptStop: both}))
	if !r.Risky {
		t.Fatal("not held")
	}
	text := holdSummary(r)
	for _, d := range both {
		if !slices.ContainsFunc(r.Lines, func(l string) bool { return strings.Contains(l, code(d)) }) {
			t.Errorf("the approval %q does not name %s on a line", text, d)
		}
	}
}

// Turning direct mode off is a system setting's save, which an agent never
// makes: its request is refused at once, whatever accept_stop names, and
// nothing is held or stopped. The rule itself refuses at once a request
// whose accept_stop does not name every domain it would stop, and checks
// that again at an approval's replay: a domain served since is refused.
func TestAgentDirectOffRefusedAtOnce(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	p := putMember(t, f.st, org, "dana", RoleOwner, true)
	h := &holdFixture{fixture: f, person: p, agent: putAgent(t, f.st, org, p.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})}
	off := settingsRequest(t, map[string]any{"public.mode": "off"}).Values
	for _, accept := range [][]string{nil, {"blog.example.test"}, {"shop.example.test"}} {
		code, _, out := h.call(t, h.agent.Token, "PUT", "/v1/settings", jsonBody(SettingsRequest{Values: off, AcceptStop: accept}), nil)
		if code < 400 || code >= 500 || strings.Contains(out, CodeApprovalRequired) {
			t.Errorf("an agent's save accepting %v = %d %s, want refused at once", accept, code, out)
		}
	}
	if hs, err := allApps(h.st, org).Holds(ctx, p.ID, "pending"); err != nil || len(hs) != 0 {
		t.Errorf("held: %+v, %v", hs, err)
	}
	if got := directServed(t, f); !slices.Equal(got, []string{"shop.example.test"}) {
		t.Errorf("served %v, want shop", got)
	}
	svc := f.srv.Service()
	rule := func(accept ...string) error {
		_, err := svc.assessRisk(ctx, agentOf("acct"), "SaveSettings", held(t, "PUT", "PUT /v1/settings", nil, nil,
			SettingsRequest{Values: off, AcceptStop: accept}))
		return err
	}
	for _, accept := range [][]string{nil, {"blog.example.test"}} {
		if err := rule(accept...); err == nil || !strings.Contains(err.Error(), "shop.example.test") || !strings.Contains(err.Error(), "accept_stop") {
			t.Errorf("the rule over accept_stop %v: %v, want refused at once naming shop", accept, err)
		}
	}
	if err := rule("shop.example.test"); err != nil {
		t.Errorf("the rule over accept_stop naming shop: %v", err)
	}
	dns.set("blog.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "blog", blogSiteSpec, nil); err != nil {
		t.Fatal(err)
	}
	if err := rule("shop.example.test"); err == nil || !strings.Contains(err.Error(), "blog.example.test") {
		t.Errorf("the rule at the replay after blog began: %v, want refused naming blog", err)
	}
}

// An accepted stop stops only what it named: a domain the box began
// serving after the check is refused under the save lock, named.
func TestAcceptedStopNamesWhatBeganMeanwhile(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	hook := func() {
		dns.set("blog.example.test", boxAddr)
		if _, err := f.owner.Deploy(ctx, "blog", blogSiteSpec, nil); err != nil {
			t.Error(err)
		}
	}
	svc.beforeSettingsSave.Store(&hook)
	defer svc.beforeSettingsSave.Store(nil)
	_, err := svc.SaveSettings(ctx, OwnerActor(org, SourceCLI), SettingsRequest{
		Values: settingsRequest(t, map[string]any{"public.mode": "off"}).Values, AcceptStop: []string{"shop.example.test"}}, false)
	if err == nil || !strings.Contains(err.Error(), "blog.example.test") {
		t.Fatalf("an accepted stop over a domain served meanwhile: %v, want refused naming blog", err)
	}
	if got := directServed(t, f); !slices.Contains(got, "blog.example.test") {
		t.Errorf("served %v, want blog still served", got)
	}
}

// After a restart a name the stored sg-caddypublic serves counts as served:
// one look that misses it is the first of two, and its certificate, checked
// in that pass, gives it the grace.
func TestDirectMissAfterARestartIsTheFirst(t *testing.T) {
	ctx := context.Background()
	for _, certified := range []bool{false, true} {
		f, _, dns, certs := directBox(t, false)
		certs.setMissing("shop.example.test", !certified)
		dns.set("shop.example.test", boxAddr)
		if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
			t.Fatal(err)
		}
		f.srv.Service().direct.reset() // a restart
		now := time.Now()
		dns.set("shop.example.test")
		directWatch(t, f, now)
		if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
			t.Errorf("certified %v: one NXDOMAIN after a restart dropped shop: %v", certified, got)
		}
		directWatch(t, f, now.Add(directEvery))
		if got := directServed(t, f); slices.Contains(got, "shop.example.test") == !certified {
			t.Errorf("certified %v: after the second miss served %v", certified, got)
		}
	}
}

// Two misses seconds apart (a deploy's look, then the watch's) are one
// brief failure, not two looks in a row: the second counts only once
// directMissGap has passed since the first.
func TestDirectMissesSecondsApartAreOne(t *testing.T) {
	ctx := context.Background()
	f, _, dns, certs := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	certs.setMissing("shop.example.test", true) // no certificate: no grace
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dns.set("shop.example.test")
	directWatch(t, f, now)
	directWatch(t, f, now.Add(time.Second))
	if got := directServed(t, f); !slices.Contains(got, "shop.example.test") {
		t.Errorf("two misses a second apart dropped shop: %v", got)
	}
	directWatch(t, f, now.Add(directMissGap))
	if got := directServed(t, f); slices.Contains(got, "shop.example.test") {
		t.Errorf("a miss directMissGap after the first kept shop: %v", got)
	}
}

// The names file keeps no entry older than the window but a name still
// served: an organisation that serves nothing now, or a name it no longer
// serves, is pruned once its 7 days are over, and an organisation with no
// entry left goes from the file.
func TestDirectNamesFileIsPruned(t *testing.T) {
	file := t.TempDir() + "/direct-names.json"
	now := time.Now()
	var d directState
	d.load(file)
	d.noteServed("org1", []string{"a.example.test", "b.example.test"}, now)
	d.noteServed("org2", []string{"c.example.test"}, now)
	d.noteServed("org3", []string{"d.example.test"}, now.Add(directWindow))
	d.pruneServed(map[string][]string{"org1": {"a.example.test"}}, now.Add(directWindow+time.Minute))
	var e directState
	e.load(file)
	want := map[string][]string{"org1": {"a.example.test"}, "org3": {"d.example.test"}}
	got := map[string][]string{}
	for o, m := range e.served {
		got[o] = slices.Sorted(maps.Keys(m))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the file keeps %v, want %v", got, want)
	}
}

// A name's IPv4 and IPv6 addresses are looked up at once, not one after
// the other: each lookup here answers only once the other has begun.
func TestDirectFamiliesLookedUpAtOnce(t *testing.T) {
	started := map[string]chan struct{}{"ip4": make(chan struct{}), "ip6": make(chan struct{})}
	other := map[string]string{"ip4": "ip6", "ip6": "ip4"}
	s := &Service{directLookup: func(ctx context.Context, network, _ string) ([]netip.Addr, error) {
		close(started[network])
		select {
		case <-started[other[network]]:
			return []netip.Addr{boxAddr}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	v4, v6 := s.lookFamilies(t.Context(), "shop.example.test")
	if !v4.told || !v6.told {
		t.Errorf("told %v and %v: the families were looked up one after the other", v4.told, v6.told)
	}
}

// Whether a name's record is SheerGlass's, as the last publish found it,
// is kept in the names file: after a restart a name held elsewhere by a
// record SheerGlass did not write still says record-not-ours. Turning
// direct mode off forgets it, there too.
func TestDirectRecordNotOursSurvivesARestart(t *testing.T) {
	file := t.TempDir() + "/direct-names.json"
	var a directState
	a.load(file)
	a.noteRecord("shop.example.test", false)
	a.noteRecord("blog.example.test", true)
	var b directState
	b.load(file)
	if !b.recordNotOurs("shop.example.test") || b.recordNotOurs("blog.example.test") {
		t.Errorf("after a restart: shop %v, blog %v; want shop's record not ours alone",
			b.recordNotOurs("shop.example.test"), b.recordNotOurs("blog.example.test"))
	}
	b.reset()
	var c directState
	c.load(file)
	if c.recordNotOurs("shop.example.test") {
		t.Error("kept after direct mode was turned off")
	}
}

// Changing public.hostname while staying in direct mode judges every app
// domain against the new hostname's addresses: a served domain that does
// not resolve to them alone would stop, so the save names it and needs it
// accepted, as turning direct mode off does. A new hostname at the box's
// addresses stops nothing and needs nothing. Under the save lock a domain
// served since the check is refused, named.
func TestHostnameChangeThatStopsIsAChosenStop(t *testing.T) {
	ctx := context.Background()
	other := netip.MustParseAddr("203.0.113.99")
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	move := func(host string) map[string]json.RawMessage {
		return settingsRequest(t, map[string]any{"public.hostname": host}).Values
	}
	// At the box's addresses: nothing stops, nothing to accept.
	dns.set("same.example.net", boxAddr)
	if res, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: move("same.example.net")}, true); err != nil || len(res.Stops) != 0 {
		t.Errorf("a dry run to a hostname at the box: stops %v, %v; want none", res.Stops, err)
	}
	// Elsewhere: shop would stop.
	dns.set("elsewhere.example.net", other)
	res, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: move("elsewhere.example.net")}, true)
	if err != nil || !slices.Equal(res.Stops, []string{"shop.example.test"}) {
		t.Fatalf("a dry run to a hostname elsewhere: stops %v, %v; want shop", res.Stops, err)
	}
	if _, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: move("elsewhere.example.net")}, false); err == nil ||
		!strings.Contains(err.Error(), "shop.example.test") || !strings.Contains(err.Error(), "accept_stop") {
		t.Fatalf("a save to a hostname elsewhere without accept_stop: %v, want refused naming shop", err)
	}
	// The lock: blog begins while a save to a hostname at the box is under way.
	hook := func() {
		dns.set("blog.example.test", boxAddr)
		if _, err := f.owner.Deploy(ctx, "blog", blogSiteSpec, nil); err != nil {
			t.Error(err)
		}
	}
	svc.beforeSettingsSave.Store(&hook)
	_, err = svc.SaveSettings(ctx, owner, SettingsRequest{Values: move("same.example.net")}, false)
	svc.beforeSettingsSave.Store(nil)
	if err == nil || !strings.Contains(err.Error(), "blog.example.test") {
		t.Fatalf("a save whose check came before blog was served: %v, want refused naming blog", err)
	}
	if _, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: move("same.example.net")}, false); err != nil {
		t.Fatalf("a save to a hostname at the box: %v", err)
	}
	if _, err := svc.SaveSettings(ctx, owner, SettingsRequest{Values: move("elsewhere.example.net"),
		AcceptStop: []string{"blog.example.test", "shop.example.test"}}, false); err != nil {
		t.Errorf("a save elsewhere accepting both: %v", err)
	}
}

// A served domain one of whose address families can't be looked up at the
// save is not kept unasked, though the family told is at the new
// hostname's addresses: the other may point elsewhere, so the move would
// stop it once the watch looks again. It is named, and needs accepting.
func TestHostnameChangeKeepsOnlyADomainToldInFull(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	dns.set("shop.example.test", boxAddr)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	dns.set("same.example.net", boxAddr)
	req := SettingsRequest{Values: settingsRequest(t, map[string]any{"public.hostname": "same.example.net"}).Values}
	if res, err := svc.SaveSettings(ctx, owner, req, true); err != nil || len(res.Stops) != 0 {
		t.Fatalf("both families told: stops %v, %v; want none", res.Stops, err)
	}
	dns.failFamily("shop.example.test", "ip6", true)
	res, err := svc.SaveSettings(ctx, owner, req, true)
	if err != nil || !slices.Equal(res.Stops, []string{"shop.example.test"}) {
		t.Errorf("its AAAA lookup failing: stops %v, %v; want shop named", res.Stops, err)
	}
	if _, err := svc.SaveSettings(ctx, owner, req, false); err == nil || !strings.Contains(err.Error(), "shop.example.test") {
		t.Errorf("a save with its AAAA lookup failing, without accept_stop: %v, want refused naming shop", err)
	}
}

// Outside direct mode a publish records nothing of whose record a name has:
// the names file is not written on each publish in tunnel mode.
func TestTunnelPublishWritesNoDirectNames(t *testing.T) {
	cf := newFakeCloudflare()
	cf.dns["shop.example.test"] = fmt.Errorf("shop.example.test (CNAME record): %w", ingress.ErrNotOurs)
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	file := t.TempDir() + "/direct-names.json"
	f.srv.Service().direct.load(file)
	if _, err := f.owner.DeployResult(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a publish in tunnel mode wrote the names file: %v", err)
	}
}
