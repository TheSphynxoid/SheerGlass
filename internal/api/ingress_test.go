package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

const tunnelToken = "tunn3l-t0ken-value"

// fakeCloudflare records calls; dns maps a host to the error EnsureCNAME
// returns for it.
type fakeCloudflare struct {
	mu        sync.Mutex
	tunnels   []string
	ingress   map[string][]string // tunnel id -> hosts
	cnames    map[string]string   // host -> target
	cnameZone map[string]string   // host -> zone id it was written in
	dns       map[string]error
	tunnelErr error
	// zones is what ListZones returns; check, when set, what VerifyToken
	// returns (an active token otherwise).
	zones []ingress.Zone
	check *ingress.TokenCheck
	// records is each zone's DNS records (ManagedRecords); routes the hosts
	// TunnelRoutes returns; deleted the "zone/id" of each DeleteRecord;
	// listErr fails ManagedRecords; hostErr fails HostRecords; hostCalls
	// is the "zone/host" of each HostRecords.
	records   map[string][]ingress.Record
	routes    []string
	deleted   []string
	listErr   error
	hostErr   error
	hostCalls []string
	// ensured is the host of each EnsureCNAME; reads counts the calls
	// that read the account (ListZones, VerifyToken, ManagedRecords,
	// HostRecords, TunnelRoutes).
	ensured []string
	reads   int
	// onEnsure and onHostRecords, when set, are called with the host of
	// each EnsureCNAME and HostRecords, outside mu.
	onEnsure, onHostRecords func(host string)
	// addrs is each host's DNS-only address records (EnsureAddresses),
	// addrZone the zone they were written in, addrsGone the hosts whose
	// were deleted (DeleteAddresses). dns[host] fails either.
	addrs      map[string][]netip.Addr
	addrZone   map[string]string
	addrsGone  []string
	addrWrites int
}

func newFakeCloudflare() *fakeCloudflare {
	return &fakeCloudflare{ingress: map[string][]string{}, cnames: map[string]string{}, cnameZone: map[string]string{}, dns: map[string]error{}}
}

func (f *fakeCloudflare) EnsureTunnel(_ context.Context, name string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tunnelErr != nil {
		return "", "", f.tunnelErr
	}
	f.tunnels = append(f.tunnels, name)
	return "tun-" + name, tunnelToken, nil
}

func (f *fakeCloudflare) PutTunnelIngress(_ context.Context, id string, hosts []string, service string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if service != ingress.CaddyService {
		return fmt.Errorf("service %q", service)
	}
	f.ingress[id] = slices.Clone(hosts)
	return nil
}

func (f *fakeCloudflare) ListZones(context.Context) ([]ingress.Zone, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.check != nil && slices.Contains(f.check.Missing, "Zone:Read") {
		return nil, errors.New("cloudflare: GET /zones: HTTP 403: 9109 Unauthorized to access requested resource")
	}
	return slices.Clone(f.zones), nil
}

func (f *fakeCloudflare) VerifyToken(context.Context) (ingress.TokenCheck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.check != nil {
		return *f.check, nil
	}
	return ingress.TokenCheck{Active: true}, nil
}

func (f *fakeCloudflare) ManagedRecords(_ context.Context, zoneID string) ([]ingress.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.listErr != nil {
		return nil, f.listErr
	}
	return slices.Clone(f.records[zoneID]), nil
}

func (f *fakeCloudflare) HostRecords(_ context.Context, zoneID, host string) ([]ingress.Record, error) {
	if f.onHostRecords != nil {
		f.onHostRecords(host)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	f.hostCalls = append(f.hostCalls, zoneID+"/"+host)
	if f.hostErr != nil {
		return nil, f.hostErr
	}
	var out []ingress.Record
	for _, r := range f.records[zoneID] {
		if r.Name == host {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeCloudflare) DeleteRecord(_ context.Context, zoneID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.records[zoneID] {
		if r.ID != id {
			continue
		}
		if !r.Managed {
			return fmt.Errorf("%s: %w", r.Name, ingress.ErrNotOurs)
		}
		f.deleted = append(f.deleted, zoneID+"/"+id)
		f.records[zoneID] = slices.DeleteFunc(slices.Clone(f.records[zoneID]), func(x ingress.Record) bool { return x.ID == id })
		return nil
	}
	return errors.New("cloudflare: no such record")
}

func (f *fakeCloudflare) TunnelRoutes(context.Context, string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	return slices.Clone(f.routes), nil
}

func (f *fakeCloudflare) EnsureAddresses(_ context.Context, zoneID, host string, addrs []netip.Addr) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.dns[host]; err != nil {
		return false, err
	}
	if f.addrs == nil {
		f.addrs, f.addrZone = map[string][]netip.Addr{}, map[string]string{}
	}
	_, cname := f.cnames[host]
	if slices.Equal(f.addrs[host], addrs) && f.addrZone[host] == zoneID && !cname {
		return false, nil
	}
	f.addrs[host], f.addrZone[host] = slices.Clone(addrs), zoneID
	f.addrWrites++
	delete(f.cnames, host) // a tagged CNAME of the host is replaced
	return true, nil
}

func (f *fakeCloudflare) DeleteAddresses(_ context.Context, zoneID, host string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.dns[host]; err != nil {
		return err
	}
	if _, ok := f.addrs[host]; ok {
		delete(f.addrs, host)
		f.addrsGone = append(f.addrsGone, host)
	}
	return nil
}

func (f *fakeCloudflare) EnsureCNAME(_ context.Context, zoneID, host, target string) error {
	if f.onEnsure != nil {
		f.onEnsure(host)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensured = append(f.ensured, host)
	if err := f.dns[host]; err != nil {
		return err
	}
	f.cnames[host] = target
	f.cnameZone[host] = zoneID
	return nil
}

func container(a *model.Assignment, name string) (model.Container, bool) {
	for _, c := range a.Containers {
		if c.Name == name {
			return c, true
		}
	}
	return model.Container{}, false
}

const shopSpec = `name: shop
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: shop.example.test
`

func TestDeployAddsPlatformIngress(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	res, err := f.owner.DeployResult(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	// Cloudflare unconfigured: containers still deploy, with a warning.
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "Cloudflare is off") ||
		!strings.Contains(res.Warnings[0], "galerie.example.net") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	caddy, ok := container(a, ingress.CaddyName)
	if !ok {
		t.Fatalf("no sg-caddy in %v", containerNames(a))
	}
	if !slices.Equal(caddy.Networks, []string{ingress.EdgeNetwork, objName(t, f.st, org, "galerie", "default")}) {
		t.Errorf("sg-caddy networks = %v", caddy.Networks)
	}
	if len(caddy.Files) != 1 || !strings.Contains(string(caddy.Files[0].Content), `"`+objName(t, f.st, org, "galerie", "caddy")+`:80"`) {
		t.Errorf("sg-caddy files = %+v", caddy.Files)
	}
	if _, ok := container(a, ingress.CloudflaredName); ok {
		t.Error("sg-cloudflared without a tunnel token")
	}
	if names := containerNames(a); names[len(names)-1] != ingress.CaddyName {
		t.Errorf("platform containers not after the apps': %v", names)
	}
	var edge bool
	for _, n := range a.Networks {
		edge = edge || n.Name == ingress.EdgeNetwork
	}
	if !edge {
		t.Errorf("no sg-edge network: %+v", a.Networks)
	}

	// Another app's deploy recomposes the node: Caddy keeps galerie's route
	// and gains shop's, and its config hash does not change.
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	b, err := f.node.Assignment(ctx, f.nodeID, a.Generation)
	if err != nil {
		t.Fatal(err)
	}
	caddy2, _ := container(b, ingress.CaddyName)
	conf := string(caddy2.Files[0].Content)
	if !strings.Contains(conf, "galerie.example.net") || !strings.Contains(conf, `"`+objName(t, f.st, org, "shop", "web")+`:8080"`) {
		t.Errorf("caddy.json lacks a route:\n%s", conf)
	}
	if !slices.Equal(caddy2.Networks, []string{ingress.EdgeNetwork, objName(t, f.st, org, "galerie", "default"), objName(t, f.st, org, "shop", "default")}) {
		t.Errorf("sg-caddy networks = %v", caddy2.Networks)
	}
	// Domains are unique across apps.
	_, err = f.owner.Deploy(ctx, "copy", strings.Replace(shopSpec, "name: shop", "name: copy", 1), nil)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "shop.example.test") || !strings.Contains(err.Error(), "shop") {
		t.Errorf("err = %v", err)
	}
}

func TestDeployExposedDomainNeedsIngressNode(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Settings["ingress.node"] = nil })
	ctx := context.Background()
	_, err := f.owner.Deploy(ctx, "shop", shopSpec, nil)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "ingress") || !strings.Contains(err.Error(), "shop.example.test") {
		t.Errorf("err = %v", err)
	}
	// Apps without domains deploy, with no platform containers.
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := container(a, ingress.CaddyName); ok {
		t.Error("sg-caddy without an ingress node")
	}
}

func TestDeployExposedServiceOffIngressNodeFails(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{
		Name: "laptop", Arch: "amd64", Location: "home", Availability: "best-effort", CPUs: 4, MemoryMB: 8192,
	}, ""); err != nil {
		t.Fatal(err)
	}
	_, err = f.owner.Deploy(ctx, "shop", shopSpec+"    placement:\n      node: laptop\n", nil)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "laptop") || !strings.Contains(err.Error(), "box") {
		t.Errorf("err = %v", err)
	}
}

func TestDeployWithCloudflare(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.DeployResult(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if !slices.Equal(cf.tunnels, []string{"sheerglass-box", "sheerglass-box"}) {
		t.Errorf("tunnels ensured = %v", cf.tunnels)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"galerie.example.net", "shop.example.test"}) {
		t.Errorf("tunnel hosts = %v", got)
	}
	if cf.cnames["galerie.example.net"] != "tun-sheerglass-box.cfargotunnel.com" || cf.cnames["shop.example.test"] == "" {
		t.Errorf("cnames = %v", cf.cnames)
	}
	// The token is in the vault and in cloudflared's env only.
	v, err := f.vault.Resolve(ctx, allApps(f.st, org), ingress.PlatformApp, ingress.TunnelTokenSecret)
	if err != nil || v != tunnelToken {
		t.Fatalf("vault token: err=%v match=%v", err, v == tunnelToken)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfd, ok := container(a, ingress.CloudflaredName)
	if !ok || cfd.Env["TUNNEL_TOKEN"] != tunnelToken {
		t.Fatalf("sg-cloudflared = %+v (found %v)", cfd.Name, ok)
	}
	for _, e := range f.auditActions(t) {
		if s := e.Action + e.Target + toJSON(t, e.Data); strings.Contains(s, tunnelToken) {
			t.Errorf("tunnel token in audit entry %s", e.Action)
		}
	}
	// One secret.set for the token: an unchanged token is not stored again.
	n := 0
	for _, e := range f.auditActions(t) {
		if e.Action == "secret.set" && e.Target == ingress.PlatformApp+"/"+ingress.TunnelTokenSecret {
			n++
		}
	}
	if n != 1 {
		t.Errorf("token stored %d times, want 1", n)
	}
}

func TestDNSRefusalIsAWarning(t *testing.T) {
	cf := newFakeCloudflare()
	cf.dns["shop.example.test"] = fmt.Errorf("shop.example.test (CNAME record): %w", ingress.ErrNotOurs)
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	res, err := f.owner.DeployResult(ctx, "shop", shopSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.DeploymentID == "" || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "not managed by SheerGlass") {
		t.Errorf("response = %+v", res)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil || !slices.Contains(containerNames(a), objName(t, f.st, org, "shop", "web")) {
		t.Fatalf("deploy rolled back: %v %v", err, a)
	}
	e, ok := findEntry(f.auditActions(t), "dns.change")
	if !ok || e.Data["outcome"] != "refused" || e.Data["host"] != "shop.example.test" || e.Actor != "sheerglass" {
		t.Errorf("dns.change = %+v (found %v)", e, ok)
	}

	// A failing tunnel is a warning too; containers still deploy.
	cf.tunnelErr = errors.New("cloudflare: boom")
	res, err = f.owner.DeployResult(ctx, "shop", strings.Replace(shopSpec, "1.27", "1.28", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "boom") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	e, ok = findEntry(f.auditActions(t), "tunnel.change")
	if !ok || e.Data["outcome"] != "failed" {
		t.Errorf("tunnel.change = %+v (found %v)", e, ok)
	}
}

// After the deploy is stored, internal errors become warnings, not a 500.
func TestPublishInternalErrorsAreWarnings(t *testing.T) {
	cf := newFakeCloudflare()
	cf.dns["shop.example.test"] = errors.New("cloudflare: boom")
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the store refuses every query: route listing and audit fail
	ws := f.srv.publish(ctx, cf, org, []config.ZoneConf{{ID: "zone-1", Name: "example.test"}}, f.nodeID, &tunnel{id: "tun-1"}, []string{"shop.example.test"})
	joined := strings.Join(ws, "\n")
	if !strings.Contains(joined, "tunnel routes: internal error") || !strings.Contains(joined, "dns shop.example.test: cloudflare: boom") ||
		!strings.Contains(joined, "audit dns.change shop.example.test: internal error") {
		t.Errorf("warnings = %q", ws)
	}
}

const (
	zoneIDTest    = "11111111111111111111111111111111"
	zoneIDGalerie = "22222222222222222222222222222222"
)

func TestPublishWritesEachHostIntoItsZone(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.DeployResult(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil || len(res.Warnings) != 0 {
		t.Fatalf("err=%v warnings=%q", err, res.Warnings)
	}
	if cf.cnameZone["shop.example.test"] != zoneIDTest || cf.cnameZone["galerie.example.net"] != zoneIDGalerie {
		t.Errorf("zones written = %v", cf.cnameZone)
	}
}

func TestDeployRefusesAHostInNoManagedZone(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	_, err := f.owner.Deploy(ctx, "shop", strings.Replace(shopSpec, "shop.example.test", "x.other.org", 1), nil)
	if err == nil {
		t.Fatal("deploy succeeded")
	}
	wantStatus(t, err, http.StatusBadRequest)
	for _, s := range []string{"x.other.org", "example.com", "example.test", "example.net"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q lacks %q", err, s)
		}
	}
	if len(cf.tunnels) != 0 || len(cf.cnames) != 0 {
		t.Errorf("cloudflare touched: %v %v", cf.tunnels, cf.cnames)
	}
	if _, _, err := allApps(f.st, org).LatestSpec(ctx, "shop"); err == nil {
		t.Error("spec was stored")
	}
}

func TestCloudflareOffStillDeploysWithAWarning(t *testing.T) {
	f := newFixture(t, time.Second)
	res, err := f.owner.DeployResult(context.Background(), "shop", strings.Replace(shopSpec, "shop.example.test", "x.other.org", 1), nil)
	if err != nil || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "cloudflare.zones") ||
		strings.Contains(res.Warnings[0], "zone_id") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestPublishWithoutAZoneRefuses(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ws := f.srv.publish(context.Background(), cf, org, nil, f.nodeID, &tunnel{id: "tun-1"}, []string{"x.other.org"})
	if len(ws) != 1 || !strings.Contains(ws[0], "x.other.org") || len(cf.cnames) != 0 {
		t.Errorf("warnings = %q, cnames = %v", ws, cf.cnames)
	}
	e, ok := findEntry(f.auditActions(t), "dns.change")
	if !ok || e.Data["outcome"] != "refused" || e.Data["host"] != "x.other.org" {
		t.Errorf("dns.change = %+v (found %v)", e, ok)
	}
}
