package api

import (
	"context"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

const (
	publicHost   = "sheerglass.example.net" // in the managed zone example.net
	publicListen = "10.254.254.1:7701"      // the edge network's gateway
	tunnelCNAME  = "tun-sheerglass-box.cfargotunnel.com"
)

// publicFixture is a box with Cloudflare on (a fake client) and a
// public_listen on the edge gateway, the preconditions of turning the public
// entry on. It is a fresh box: no apps, no accounts.
func publicEntryFixture(t *testing.T) (*fixture, *fakeCloudflare, *testClock) {
	t.Helper()
	cf := newFakeCloudflare()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Cloudflare = cf
		o.PublicListen = publicListen
		o.Now = clock.Now
	})
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value"}, false)
	mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	return f, cf, clock
}

func enablePublic(t *testing.T, f *fixture, mode string) (SettingsResult, error) {
	t.Helper()
	return saveSettings(t, f, map[string]any{"public.mode": mode, "public.hostname": publicHost}, false)
}

// storedPublicRows is the public.* rows in the settings store.
func storedPublicRows(t *testing.T, f *fixture) []string {
	t.Helper()
	_, rows, err := f.settings.Load(context.Background(), allApps(f.st, org))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for k := range rows {
		if strings.HasPrefix(k, "public.") {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func TestPublicHostnameRefusedOutsideManagedZones(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	_, err := saveSettings(t, f, map[string]any{"public.mode": "tunnel", "public.hostname": "sheerglass.other.org"}, false)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "cloudflare.zones") || !strings.Contains(err.Error(), "sheerglass.other.org") {
		t.Fatalf("err = %v, want a refusal naming the zones", err)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
	if len(cf.tunnels) != 0 || len(cf.ingress) != 0 || len(cf.cnames) != 0 {
		t.Errorf("cloudflare touched: %v %v %v", cf.tunnels, cf.ingress, cf.cnames)
	}
	// A dry run refuses the same way.
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "tunnel", "public.hostname": "sheerglass.other.org"}, true); kindOf(err) != KindInvalid {
		t.Errorf("dry run err = %v", err)
	}
}

func TestPublicModeRefusedUntilEveryAdminHasTOTP(t *testing.T) {
	f, cf, clock := publicEntryFixture(t)
	svc := f.srv.Service()
	ctx := context.Background()
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	id, uri, err := svc.AcceptInvite(ctx, code, "adam", danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = enablePublic(t, f, "tunnel")
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "adam") || !strings.Contains(err.Error(), "two-factor") {
		t.Fatalf("err = %v, want a refusal naming adam", err)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 || len(cf.tunnels) != 0 {
		t.Errorf("stored %v, tunnels %v", rows, cf.tunnels)
	}
	if err := svc.confirmTOTP(ctx, id, totpAt(uriSecret(t, uri), clock.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatalf("after confirming: %v", err)
	}
	if rows := storedPublicRows(t, f); !slices.Equal(rows, []string{"public.hostname", "public.mode"}) {
		t.Errorf("rows = %v", rows)
	}
}

func TestPublicModeNeedsAPublicListenOnTheEdge(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	svc := f.srv.Service()
	for _, listen := range []string{"", "127.0.0.1:7701", "10.254.254.9:7701"} {
		svc.publicListen = listen
		_, err := enablePublic(t, f, "tunnel")
		if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "public_listen") {
			t.Errorf("public_listen %q: err = %v", listen, err)
		}
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
}

func TestPublicHostnameMayNotBeAnAppDomain(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	_, err := saveSettings(t, f, map[string]any{"public.mode": "tunnel", "public.hostname": "shop.example.test"}, false)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "shop") {
		t.Errorf("err = %v, want a refusal naming the app", err)
	}
	// And the other way round: an app cannot take the public hostname.
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	_, err = f.owner.Deploy(ctx, "copy", strings.Replace(strings.Replace(shopSpec, "name: shop", "name: copy", 1), "shop.example.test", publicHost, 1), nil)
	wantStatus(t, err, 400)
	if !strings.Contains(err.Error(), publicHost) || !strings.Contains(err.Error(), "public") {
		t.Errorf("deploy err = %v", err)
	}
}

func caddyJSON(t *testing.T, a *model.Assignment) (model.Container, string) {
	t.Helper()
	c, ok := container(a, ingress.CaddyName)
	if !ok || len(c.Files) != 1 {
		t.Fatalf("no sg-caddy in %v", containerNames(a))
	}
	return c, string(c.Files[0].Content)
}

func TestPublicTunnelAddsTheRouteAndTheRecord(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	res, err := enablePublic(t, f, "tunnel")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || res.Warnings[0] != ingressNodeWarning || res.Group != "public" {
		t.Errorf("result = %+v", res)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{publicHost}) {
		t.Errorf("tunnel hosts = %v", got)
	}
	if cf.cnames[publicHost] != tunnelCNAME || cf.cnameZone[publicHost] != zoneIDGalerie {
		t.Errorf("cnames = %v in %v", cf.cnames, cf.cnameZone)
	}
	a, _ := storedAssignment(t, f)
	caddy, conf := caddyJSON(t, a)
	if !strings.Contains(conf, `"`+publicHost+`"`) || !strings.Contains(conf, `"dial": "`+publicListen+`"`) {
		t.Errorf("caddy.json has no route %s -> %s:\n%s", publicHost, publicListen, conf)
	}
	proxy, _, _ := ingress.ProxyAddresses("10.254.254.0/24")
	if caddy.IPv4[ingress.EdgeNetwork] != proxy.String() {
		t.Errorf("sg-caddy IPv4 = %v, want %s pinned", caddy.IPv4, proxy)
	}
	if cfd, ok := container(a, ingress.CloudflaredName); !ok || cfd.Env["TUNNEL_TOKEN"] != tunnelToken {
		t.Errorf("sg-cloudflared missing: %v", containerNames(a))
	}
	snap, err := f.holder.For(context.Background(), org)
	if err != nil || snap.Public.Mode != "tunnel" || snap.Public.Hostname != publicHost {
		t.Errorf("snapshot = %+v %v", snap.Public, err)
	}
	// An app deploy keeps the public host in the tunnel and the route in Caddy.
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{publicHost, "shop.example.test"}) { // sorted (tunnelHosts)
		t.Errorf("tunnel hosts after a deploy = %v", got)
	}
	a, _ = storedAssignment(t, f)
	if _, conf := caddyJSON(t, a); !strings.Contains(conf, `"dial": "`+publicListen+`"`) {
		t.Error("a deploy dropped the public route")
	}
}

func TestPublicDNSNeverOverwritesAForeignRecord(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	cf.dns[publicHost] = fmt.Errorf("%s (A record): %w", publicHost, ingress.ErrNotOurs)
	res, err := enablePublic(t, f, "tunnel")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 2 || res.Warnings[0] != ingressNodeWarning || !strings.Contains(res.Warnings[1], "not managed by SheerGlass") || !strings.Contains(res.Warnings[1], publicHost) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if _, ok := cf.cnames[publicHost]; ok {
		t.Error("a record was written over a foreign one")
	}
	e, ok := findEntry(f.auditActions(t), "dns.change")
	if !ok || e.Data["outcome"] != "refused" || e.Data["host"] != publicHost {
		t.Errorf("dns.change = %+v (found %v)", e, ok)
	}
}

func TestPublicOffRemovesTheRouteAndOnlyTheTaggedRecord(t *testing.T) {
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
		{ID: "r-other", ZoneID: zoneIDGalerie, Name: "other.example.net", Type: "CNAME", Content: tunnelCNAME, Comment: ingress.ManagedComment, Managed: true},
	}}
	res, err := saveSettings(t, f, map[string]any{"public.mode": "off"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"shop.example.test"}) {
		t.Errorf("tunnel hosts = %v, want the public host gone", got)
	}
	if !slices.Equal(cf.deleted, []string{zoneIDGalerie + "/r-pub"}) {
		t.Errorf("deleted = %v, want only the tagged record of the public host", cf.deleted)
	}
	a, _ := storedAssignment(t, f)
	caddy, conf := caddyJSON(t, a)
	if strings.Contains(conf, publicHost) || len(caddy.IPv4) != 0 {
		t.Errorf("sg-caddy still routes or pins the public entry: %v\n%s", caddy.IPv4, conf)
	}
	if e, ok := findEntry(f.auditActions(t), "dns.delete"); !ok || e.Data["outcome"] != "done" || e.Data["host"] != publicHost {
		t.Errorf("dns.delete = %+v (found %v)", e, ok)
	}
}

func TestPublicOffNeverDeletesAnUntaggedRecord(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "r-hand", ZoneID: zoneIDGalerie, Name: publicHost, Type: "CNAME", Content: "mine.example.org"},
	}}
	if _, err := saveSettings(t, f, map[string]any{"public.mode": "off"}, false); err != nil {
		t.Fatal(err)
	}
	if len(cf.deleted) != 0 || len(cf.records[zoneIDGalerie]) != 1 {
		t.Errorf("deleted %v, records %v", cf.deleted, cf.records)
	}
}

func TestPublicSettingsRefusedForNonDefaultOrgs(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	for _, key := range []string{"public.mode", "public.hostname", "public.nodes"} {
		var v any = "tunnel"
		if key == "public.hostname" {
			v = publicHost
		}
		if key == "public.nodes" {
			v = true
		}
		_, err := f.srv.Service().SaveSettings(context.Background(), OwnerActor("acme", SourceCLI), settingsRequest(t, map[string]any{key: v}), false)
		if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "server settings belong to the default org") {
			t.Errorf("%s from acme: err = %v", key, err)
		}
	}
	// Saving needs the admin rights the other server settings need.
	if c := MethodPerms["SaveSettings"]; c.Perm != authz.SettingsWrite || c.Kind != CheckOrg {
		t.Error("SaveSettings no longer needs admin rights")
	}
}

// Off, a box composes what it composed before the public entry existed.
func TestPublicOffComposesNoPublicRoute(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	caddy, conf := caddyJSON(t, a)
	if len(caddy.IPv4) != 0 || strings.Contains(conf, publicListen) {
		t.Errorf("public entry off but sg-caddy has %v\n%s", caddy.IPv4, conf)
	}
	if len(cf.ingress["tun-sheerglass-box"]) != 1 {
		t.Errorf("tunnel hosts = %v", cf.ingress)
	}
}

// A publish that failed is retried by saving the same values again, and an
// app deploy ensures the public record too.
func TestPublicSaveRetriesAFailedPublish(t *testing.T) {
	f, cf, _ := publicEntryFixture(t)
	cf.dns[publicHost] = errors.New("cloudflare: boom")
	res, err := enablePublic(t, f, "tunnel")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "boom") || cf.cnames[publicHost] != "" {
		t.Fatalf("first save: warnings %q cnames %v", res.Warnings, cf.cnames)
	}
	delete(cf.dns, publicHost)
	res, err = enablePublic(t, f, "tunnel")
	if err != nil {
		t.Fatal(err)
	}
	if cf.cnames[publicHost] != tunnelCNAME || strings.Contains(strings.Join(res.Warnings, " "), "boom") {
		t.Errorf("second save: warnings %q cnames %v", res.Warnings, cf.cnames)
	}
	// A deploy ensures the record as well.
	delete(cf.cnames, publicHost)
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if cf.cnames[publicHost] != tunnelCNAME {
		t.Errorf("deploy did not ensure the public record: %v", cf.cnames)
	}
}

func TestPublicSaveRetryApplyErrorIsAWarning(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	// The stored assignment becomes unreadable after the dry run, so the
	// retry's recompose fails.
	hook := func() {
		if err := storetest.Exec(context.Background(), f.st, `UPDATE assignments SET body = 'not json'`); err != nil {
			t.Error(err)
		}
	}
	f.srv.Service().beforeSettingsSave.Store(&hook)
	defer f.srv.Service().beforeSettingsSave.Store(nil)
	res, err := enablePublic(t, f, "tunnel") // identical values: the retry path
	if err != nil {
		t.Fatalf("a failed retry apply is a warning, got error %v", err)
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "could not be applied now") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if got := f.srv.Service().applyFailure(org, "public"); got == "" {
		t.Error("the failure was not recorded")
	}
}

func TestPublicNodesIsRefusedUntilBringYourOwnNode(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	_, err := saveSettings(t, f, map[string]any{"public.nodes": true}, false)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "bring-your-own-node") {
		t.Fatalf("err = %v", err)
	}
	if rows := storedPublicRows(t, f); len(rows) != 0 {
		t.Errorf("rows stored: %v", rows)
	}
	if _, err := saveSettings(t, f, map[string]any{"public.nodes": false}, false); err != nil {
		t.Errorf("public.nodes=false: %v", err)
	}
}

// A domain change onto the public entry's hostname is refused before
// anything is stored, as a deploy of it is.
func TestSetDomainRefusesThePublicHostname(t *testing.T) {
	f, _, _ := publicEntryFixture(t)
	ctx := context.Background()
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	var stored []string
	hook := func(stage, app string) {
		if stage != heldTx {
			return
		}
		o, _ := allApps(f.st, org).Overrides(context.Background(), "shop")
		for _, v := range o {
			stored = append(stored, v.Value)
		}
	}
	f.srv.Service().beforeHeldTx.Store(&hook)
	defer f.srv.Service().beforeHeldTx.Store(nil)
	_, err := f.owner.SetDomain(ctx, "shop", "web", publicHost, false)
	wantStatus(t, err, 400)
	if err == nil || !strings.Contains(err.Error(), "public.hostname") {
		t.Errorf("err = %v, want the public hostname refused", err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "shop"); len(o) != 0 || len(stored) != 0 {
		t.Errorf("overrides = %+v, stored meanwhile %v", o, stored)
	}
	if es := auditActions(t, f, "override.set"); len(es) != 0 {
		t.Errorf("override.set = %+v", es)
	}
}
