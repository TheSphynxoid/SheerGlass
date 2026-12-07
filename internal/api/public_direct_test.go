package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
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
		t.Error("a deploy dropped sg-caddy-public")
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
	code, err := svc.CreateInvite(ctx, OwnerActor(org, SourceCLI), RoleAdmin)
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

func TestDirectDNS01TokenReachesOnlyTheEnv(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(log.Writer())
	f, _, _ := publicEntryFixture(t)
	mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": dnsCaddyImage}, false)
	// The stock image has no Cloudflare module: refused before storing.
	if _, err := saveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2", "public.mode": "direct", "public.hostname": publicHost, "public.dns01": true}, false); err == nil {
		t.Error("dns01 on the stock image was accepted")
	}
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "direct", "public.hostname": publicHost, "public.dns01": true}, false); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	pub, ok := container(a, ingress.CaddyPublicName)
	if !ok || pub.Env["CF_API_TOKEN"] != "cf-t0ken-value" || pub.Image != dnsCaddyImage {
		t.Fatalf("env %v image %q (found %v)", pub.Env, pub.Image, ok)
	}
	if conf := string(pub.Files[0].Content); strings.Contains(conf, "cf-t0ken-value") || !strings.Contains(conf, "{env.CF_API_TOKEN}") {
		t.Errorf("config:\n%s", conf)
	}
	for _, c := range a.Containers {
		for _, fl := range c.Files {
			if bytes.Contains(fl.Content, []byte("cf-t0ken-value")) {
				t.Errorf("%s: a file holds the token", c.Name)
			}
		}
		if c.Name != ingress.CaddyPublicName {
			for k, v := range c.Env {
				if strings.Contains(v, "cf-t0ken-value") {
					t.Errorf("%s env %s holds the token", c.Name, k)
				}
			}
		}
	}
	es, _ := json.Marshal(f.auditActions(t))
	if bytes.Contains(es, []byte("cf-t0ken-value")) || strings.Contains(logs.String(), "cf-t0ken-value") {
		t.Error("the token reached the audit log or the server log")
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
		t.Error("sg-caddy-public is not running after the switch")
	}
	// ... and back: the container and its volume go, the route returns.
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "tunnel"}, false); err != nil {
		t.Fatal(err)
	}
	a, _ = storedAssignment(t, f)
	if _, ok := container(a, ingress.CaddyPublicName); ok {
		t.Error("sg-caddy-public survived the switch to tunnel")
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
			t.Error("sg-caddy-public is still assigned")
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
	if !strings.Contains(strings.Join(res.Effects, " "), "sg-caddy-public") {
		t.Errorf("effects = %q", res.Effects)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 || len(cf.tunnels) != 0 {
		t.Errorf("a dry run stored %v / touched %v", rows, cf.tunnels)
	}
}
