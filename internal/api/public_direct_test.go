package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const dnsCaddyImage = "registry.example/caddy-cloudflare:2"

func volumeOf(a *model.Assignment, name string) (model.VolumeSpec, bool) {
	for _, v := range a.Volumes {
		if v.Name == name {
			return v, true
		}
	}
	return model.VolumeSpec{}, false
}

func TestPublicDirectServesFromItsOwnContainer(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	res, err := enablePublic(t, f, "direct")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(res.Warnings, " ")
	if !strings.Contains(joined, ingressNodeWarning) || !strings.Contains(joined, "ports 80 and 443") || !strings.Contains(joined, publicHost) {
		t.Errorf("warnings = %q, want the node warning and the DNS and ports reminder", res.Warnings)
	}
	a, _ := storedAssignment(t, f)
	pub, ok := container(a, ingress.CaddyPublicName)
	if !ok {
		t.Fatalf("no %s in %v", ingress.CaddyPublicName, containerNames(a))
	}
	if !slices.Equal(pub.Networks, []string{ingress.EdgeNetwork}) || pub.Labels["sheerglass.managed"] != "true" {
		t.Errorf("networks %v labels %v", pub.Networks, pub.Labels)
	}
	_, want, _ := ingress.ProxyAddresses("10.254.254.0/24")
	if pub.IPv4[ingress.EdgeNetwork] != want.String() {
		t.Errorf("IPv4 = %v, want %s", pub.IPv4, want)
	}
	if got := string(pub.Files[0].Content); !strings.Contains(got, publicHost) || !strings.Contains(got, `"dial": "`+publicListen+`"`) {
		t.Errorf("config:\n%s", got)
	}
	if _, ok := volumeOf(a, ingress.CaddyPublicVolume); !ok {
		t.Errorf("volumes = %+v", a.Volumes)
	}
	// sg-caddy has no public route and no pinned address; the Cloudflare
	// tunnel carries only the app.
	caddy, conf := caddyJSON(t, a)
	if strings.Contains(conf, publicHost) || len(caddy.IPv4) != 0 {
		t.Errorf("sg-caddy serves the public entry in direct mode: %v\n%s", caddy.IPv4, conf)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"shop.example.test"}) {
		t.Errorf("tunnel hosts = %v", got)
	}
	if _, ok := cf.cnames[publicHost]; ok {
		t.Error("a DNS record was written for the direct hostname")
	}
	// Deploys keep it.
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ = storedAssignment(t, f)
	if _, ok := container(a, ingress.CaddyPublicName); !ok {
		t.Error("a deploy dropped sg-caddypublic")
	}
	// Peers are the pinned proxies, the new container included.
	caddyIP, pubIP, _ := ingress.ProxyAddresses("10.254.254.0/24")
	if pubIP.String() != pub.IPv4[ingress.EdgeNetwork] || caddyIP == pubIP {
		t.Errorf("peers %s %s", caddyIP, pubIP)
	}
}

func TestDirectRefusesWithoutAReachableListener(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	svc := f.srv.Service()
	for _, listen := range []string{"", "127.0.0.1:7701", "10.254.254.9:7701"} {
		svc.publicListen = listen
		if _, err := enablePublic(t, f, "direct"); kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "public_listen") {
			t.Errorf("public_listen %q: err = %v", listen, err)
		}
	}
	svc.publicListen = publicListen
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "direct", "public.hostname": publicHost, "ingress.node": "ghost"}, false); kindOf(err) != KindInvalid {
		t.Errorf("unregistered ingress node: %v", err)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
}

func TestDirectRefusesUntilEveryAdminHasTOTP(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	svc := f.srv.Service()
	ctx := context.Background()
	code, err := svc.CreateInvite(ctx, OwnerActor(org, SourceCLI), InviteRequest{Role: RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AcceptInvite(ctx, code, "adam", danaPassword, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := enablePublic(t, f, "direct"); kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "two-factor") {
		t.Errorf("err = %v", err)
	}
}

const dnsToken = "dns-t0ken-value"

// enableDNS01 turns direct mode on with the DNS challenge.
func enableDNS01(t *testing.T, f *fixture) {
	t.Helper()
	mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": dnsCaddyImage}, false)
	mustSaveSettings(t, f, map[string]any{"public.dns01_token": dnsToken}, false)
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "direct", "public.hostname": publicHost, "public.dns01": true}, false); err != nil {
		t.Fatal(err)
	}
}

func TestDirectDNS01TokenReachesOnlyTheEnv(t *testing.T) {
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	f, _, _ := publicEntryFixture(t)
	mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": dnsCaddyImage}, false)
	// The stock image has no Cloudflare module: refused before storing.
	if _, err := saveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2", "public.mode": "direct", "public.hostname": publicHost, "public.dns01": true}, false); err == nil {
		t.Error("dns01 on the stock image was accepted")
	}
	// No token of its own: refused, and cloudflare.api_token never stands in.
	_, err := saveSettings(t, f, map[string]any{"public.mode": "direct", "public.hostname": publicHost, "public.dns01": true}, false)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "public.dns01_token") {
		t.Fatalf("err = %v, want a refusal asking for public.dns01_token", err)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
	enableDNS01(t, f)
	a, _ := storedAssignment(t, f)
	pub, ok := container(a, ingress.CaddyPublicName)
	if !ok || pub.Image != dnsCaddyImage || !maps.Equal(pub.Env, map[string]string{"CF_API_TOKEN": dnsToken}) {
		t.Fatalf("env %v image %q (found %v)", pub.Env, pub.Image, ok)
	}
	if conf := string(pub.Files[0].Content); strings.Contains(conf, dnsToken) || !strings.Contains(conf, "{env.CF_API_TOKEN}") {
		t.Errorf("config:\n%s", conf)
	}
	for _, c := range a.Containers {
		for _, fl := range c.Files {
			if bytes.Contains(fl.Content, []byte(dnsToken)) || bytes.Contains(fl.Content, []byte("cf-t0ken-value")) {
				t.Errorf("%s: a file holds a token", c.Name)
			}
		}
		for k, v := range c.Env {
			if strings.Contains(v, "cf-t0ken-value") || (c.Name != ingress.CaddyPublicName && strings.Contains(v, dnsToken)) {
				t.Errorf("%s env %s holds a token", c.Name, k)
			}
		}
	}
	es, _ := json.Marshal(f.auditActions(t))
	for _, tok := range []string{dnsToken, "cf-t0ken-value"} {
		if bytes.Contains(es, []byte(tok)) || strings.Contains(logs.String(), tok) {
			t.Errorf("%s reached the audit log or the server log", tok)
		}
	}
	// Saving a new token recomposes: the container is recreated with it.
	mustSaveSettings(t, f, map[string]any{"public.dns01_token": "rotated-t0ken"}, false)
	a, _ = storedAssignment(t, f)
	if pub2, _ := container(a, ingress.CaddyPublicName); pub2.Env["CF_API_TOKEN"] != "rotated-t0ken" || pub2.ConfigHash == pub.ConfigHash {
		t.Errorf("after rotation env %v, hash unchanged %v", pub2.Env, pub2.ConfigHash == pub.ConfigHash)
	}
}

// Server settings are copied into every org's snapshot, but only the
// default org builds the direct entry and reads its secret: another org's
// compose must not fail on a token only the default org holds.
func TestDirectEntryIsTheDefaultOrgsOnly(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	enableDNS01(t, f)
	svc := f.srv.Service()
	ctx := context.Background()
	o, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svc.snapshot(ctx, o.ID)
	if err != nil || snap.Public.Mode != "direct" || !snap.Public.DNS01 {
		t.Fatalf("tenant snapshot = %+v, %v", snap.Public, err)
	}
	if d, err := svc.directEntry(ctx, o.ID, snap, "n-1"); d != nil || err != nil {
		t.Errorf("another org got %+v, %v", d, err)
	}
	if _, err := svc.recompose(ctx, nil, nil, false); err != nil {
		t.Errorf("another org's recompose: %v", err)
	}
	dsnap, _ := svc.snapshot(ctx, org)
	if d, err := svc.directEntry(ctx, org, dsnap, ""); d != nil || err != nil {
		t.Errorf("no ingress node resolved, got %+v, %v", d, err)
	}
	if d, err := svc.directEntry(ctx, org, dsnap, "n-1"); err != nil || d == nil || d.CFToken != dnsToken {
		t.Errorf("default org got %+v, %v", d, err)
	}
}

// No app container, volume or network name can be a platform name: apps get
// "sg-<app>-<name>" with both parts non-empty.
func TestPlatformNamesCannotBeAppNames(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "direct"); err != nil {
		t.Fatal(err)
	}
	// An app named to collide, in the legacy form: container sg-caddy-public,
	// volume sg-caddy-data. A new app's names carry the prefix; one that
	// keeps the legacy form (it lost its names in a clash) does not.
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(),
		`INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES('id-caddy', ?, 'caddy', 1, 'legacy', ?, 'caddy')`, org, org); err != nil {
		t.Fatal(err)
	}
	spec := `name: caddy
services:
  public:
    image: nginx:1.27
    mounts:
      /data: data
resources:
  data:
    volume: {}
`
	if _, err := f.owner.Deploy(context.Background(), "caddy", spec, nil); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	a, _ := storedAssignment(t, f)
	pub, _ := container(a, ingress.CaddyPublicName)
	if _, ok := container(a, "sg-caddy-public"); !ok {
		t.Fatalf("the colliding app's container is missing: %v", containerNames(a))
	}
	for _, c := range a.Containers {
		if c.Name != ingress.CaddyPublicName && c.Name == pub.Name {
			t.Errorf("two containers named %s", c.Name)
		}
		if c.Name != ingress.CaddyPublicName {
			for _, m := range c.Mounts {
				if m.Volume == ingress.CaddyPublicVolume {
					t.Errorf("%s mounts the public Caddy's volume", c.Name)
				}
			}
		}
	}
	seen := map[string]int{}
	for _, v := range a.Volumes {
		seen[v.Name]++
	}
	if seen[ingress.CaddyPublicVolume] != 1 {
		t.Errorf("volumes = %+v", a.Volumes)
	}
	// The rule: platform names have one hyphen after "sg"; an app's names
	// have two or more, for any app, service and volume name.
	re := regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	for _, platform := range []string{ingress.CaddyPublicName, ingress.CaddyPublicVolume, ingress.CaddyName, ingress.CloudflaredName, ingress.EdgeNetwork} {
		if strings.Count(platform, "-") != 1 || !strings.HasPrefix(platform, "sg-") {
			t.Errorf("platform name %q does not follow the single-hyphen rule", platform)
		}
		rest := strings.TrimPrefix(platform, "sg-")
		if !re.MatchString(rest) {
			continue
		}
		// Could app and service names join to it? They would need a hyphen
		// inside rest at a split: not for a single-hyphen name.
		for i := range rest {
			if rest[i] == '-' {
				t.Errorf("%q contains a hyphen after the prefix", platform)
			}
		}
	}
	// Only the public Caddy publishes ports 80 and 443, with a memory cap.
	for _, c := range a.Containers {
		for _, p := range c.Ports {
			if (p.HostPort == 80 || p.HostPort == 443) && c.Name != ingress.CaddyPublicName {
				t.Errorf("%s publishes %d", c.Name, p.HostPort)
			}
		}
	}
	if pub.MemoryMB <= 0 {
		t.Error("the internet-facing container has no memory cap")
	}
}

func TestSwitchingTunnelToDirectRemovesTheTunnelRouteAndRecord(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "r-pub", ZoneID: zoneIDGalerie, Name: publicHost, Type: "CNAME", Content: tunnelCNAME, Comment: ingress.ManagedComment, Managed: true},
		{ID: "r-hand", ZoneID: zoneIDGalerie, Name: publicHost, Type: "TXT", Content: "keep me"},
	}}
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "direct"}, false); err != nil {
		t.Fatal(err)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"shop.example.test"}) {
		t.Errorf("tunnel hosts = %v, want the public host gone", got)
	}
	if !slices.Equal(cf.deleted, []string{zoneIDGalerie + "/r-pub"}) {
		t.Errorf("deleted = %v, want only the tagged record", cf.deleted)
	}
	a, _ := storedAssignment(t, f)
	caddy, conf := caddyJSON(t, a)
	if strings.Contains(conf, publicListen) || len(caddy.IPv4) != 0 {
		t.Errorf("sg-caddy still routes the public entry: %v", caddy.IPv4)
	}
	if _, ok := container(a, ingress.CaddyPublicName); !ok {
		t.Error("sg-caddypublic is not running after the switch")
	}
	// ... and back: the container and its volume go, the route returns.
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "tunnel"}, false); err != nil {
		t.Fatal(err)
	}
	a, _ = storedAssignment(t, f)
	if _, ok := container(a, ingress.CaddyPublicName); ok {
		t.Error("sg-caddypublic survived the switch to tunnel")
	}
	if _, ok := volumeOf(a, ingress.CaddyPublicVolume); ok {
		t.Error("its volume is still assigned")
	}
	if _, conf := caddyJSON(t, a); !strings.Contains(conf, publicListen) {
		t.Error("the tunnel route did not return")
	}
}

func TestDirectOffRemovesTheContainerAndItsPorts(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "direct"); err != nil {
		t.Fatal(err)
	}
	res, err := saveSettings(t, f, map[string]any{"public.mode": "off"}, false)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	for _, c := range a.Containers {
		if c.Name == ingress.CaddyPublicName {
			t.Error("sg-caddypublic is still assigned")
		}
		for _, p := range c.Ports {
			if p.HostPort == 80 || p.HostPort == 443 {
				t.Errorf("%s still publishes %d", c.Name, p.HostPort)
			}
		}
	}
	if len(a.Volumes) != 0 {
		t.Errorf("volumes = %+v", a.Volumes)
	}
	if len(cf.deleted) != 0 {
		t.Errorf("deleted = %v: direct mode never wrote a record", cf.deleted)
	}
	_ = res
}

func TestDirectDryRunSaysWhatItDoes(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	res, err := saveSettings(t, f, map[string]any{"public.mode": "direct", "public.hostname": publicHost}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Effects, " "), "sg-caddypublic") {
		t.Errorf("effects = %q", res.Effects)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 || len(cf.tunnels) != 0 {
		t.Errorf("a dry run stored %v / touched %v", rows, cf.tunnels)
	}
}

// The server's public hostname is the default org's: another org's deploy
// (which shares the server-scoped settings) puts no public host in its
// tunnel, no route in its Caddy and writes no record for it.
func TestTunnelEntryIsTheDefaultOrgsOnly(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	ctx := context.Background()
	o, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svc.snapshot(ctx, o.ID)
	if err != nil || snap.Public.Mode != "tunnel" || snap.Public.Hostname != publicHost {
		t.Fatalf("tenant snapshot = %+v, %v", snap.Public, err)
	}
	if pe := svc.publicEntry(o.ID, snap); pe != nil {
		t.Fatalf("another org got the public entry %+v", pe)
	}
	if pe := svc.publicEntry(org, snap); pe == nil {
		t.Fatal("the default org lost it")
	}
	tun, _, err := svc.prepareTunnel(ctx, o.ID, snap, cf, true)
	if err != nil || tun == nil || tun.publicHost != "" {
		t.Fatalf("tunnel = %+v, %v", tun, err)
	}
	before := len(cf.cnames)
	if ws := svc.publish(ctx, cf, o.ID, snap.Cloudflare.Zones, "n-1", tun, nil); len(ws) != 0 {
		t.Errorf("warnings = %q", ws)
	}
	if _, ok := cf.cnames[publicHost]; len(cf.cnames) != before || ok && cf.cnames[publicHost] != tunnelCNAME {
		t.Errorf("a record was written or moved: %v", cf.cnames)
	}
	for id, hosts := range cf.ingress {
		if id != "tun-sheerglass-box" && slices.Contains(hosts, publicHost) {
			t.Errorf("tunnel %s carries the public host", id)
		}
	}
}

// A keyed node gets the DNS-01 token sealed: the stored assignment never
// holds it, and the node's key opens it.
func TestDirectDNS01TokenIsSealedForAKeyedNode(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	k := f.keyNode(t)
	enableDNS01(t, f)
	body, _ := f.storedBody(t)
	noneIn(t, "stored assignment", body, []string{dnsToken})
	a, _ := f.servedAssignment(t)
	pub, ok := container(a, ingress.CaddyPublicName)
	if !ok || !slices.Equal(pub.Sealed, []string{"CF_API_TOKEN"}) {
		t.Fatalf("sealed = %v (found %v)", pub.Sealed, ok)
	}
	opened := openedCopy(t, a, k)
	if p, _ := container(opened, ingress.CaddyPublicName); p.Env["CF_API_TOKEN"] != dnsToken {
		t.Errorf("opened env %v", p.Env)
	}
}
