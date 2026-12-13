package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// cfByOrg is a NewCloudflare that builds one test Cloudflare per
// organisation and records each organisation it is built for.
type cfByOrg struct {
	mu    sync.Mutex
	built []string
	cfs   map[string]*fakeCloudflare
}

func newCFByOrg() *cfByOrg { return &cfByOrg{cfs: map[string]*fakeCloudflare{}} }

func (c *cfByOrg) newCF(_ settings.Cloudflare, org string) ingress.Cloudflare {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.built = append(c.built, org)
	if c.cfs[org] == nil {
		c.cfs[org] = newFakeCloudflare()
	}
	return c.cfs[org]
}

// builtFor reports whether a client was built for org.
func (c *cfByOrg) builtFor(org string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.built, org)
}

// calls is what org's test Cloudflare was asked to publish: tunnels
// ensured, routes put and records written.
func (c *cfByOrg) calls(org string) (tunnels []string, routes map[string][]string, cnames map[string]string) {
	c.mu.Lock()
	cf := c.cfs[org]
	c.mu.Unlock()
	if cf == nil {
		return nil, nil, nil
	}
	cf.mu.Lock()
	defer cf.mu.Unlock()
	routes, cnames = map[string][]string{}, map[string]string{}
	for k, v := range cf.ingress {
		routes[k] = slices.Clone(v)
	}
	for k, v := range cf.cnames {
		cnames[k] = v
	}
	return slices.Clone(cf.tunnels), routes, cnames
}

// cfOnValues are the default organisation's Cloudflare group, on.
func cfOnValues(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	return settingsRequest(t, map[string]any{
		"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef",
		"cloudflare.zones": []config.ZoneConf{
			{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"}},
		"cloudflare.api_token": "cf-t0ken-value",
	}).Values
}

// putSettingsAs saves values through PUT /v1/settings with tok, returning
// the status and the error body.
func putSettingsAs(t *testing.T, f *fixture, tok string, values map[string]json.RawMessage, dryRun bool) (int, string) {
	t.Helper()
	b, err := json.Marshal(SettingsRequest{Values: values})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/settings"
	if dryRun {
		path += "?dry_run=true"
	}
	return postAs(t, f, http.MethodPut, path, tok, string(b))
}

// Only the box's organisation turns Cloudflare on until organisations have
// tunnels of their own. Another organisation's owner is refused, dry run
// included, with one text that names `platform hosts assign` and no
// organisation or zone; its other Cloudflare keys and "off" save as
// before. An organisation whose stored settings already have it on (a box
// upgraded with one) is treated as off: its deploy never builds a
// Cloudflare client, ensures no tunnel, puts no route, writes no record and
// stores no tunnel token, and its DNS page still reads its own account.
func TestCloudflareOnOnlyInDefaultOrg(t *testing.T) {
	cfs := newCFByOrg()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.NewCloudflare = cfs.newCF })
	ctx := context.Background()
	svc := f.srv.Service()
	full := []string{"read", "deploy", "write", "secrets", "builds", "admin"}

	// The default organisation's admin with the operator flag turns it on.
	dora := putMember(t, f.st, org, "dora", RoleAdmin, true)
	doraTok := putToken(t, f.st, org, dora.ID, kindPersonal, "laptop", full, time.Time{})
	if code, msg := putSettingsAs(t, f, doraTok, cfOnValues(t), false); code != http.StatusOK {
		t.Fatalf("default organisation's operator turning Cloudflare on: %d %q", code, msg)
	}
	// The box's zone acme.test holds the hosts assigned to acme below.
	boxZones := settingsRequest(t, map[string]any{"cloudflare.zones": []config.ZoneConf{
		{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"},
		{ID: zoneIDAcme, Name: "acme.test"}}}).Values
	if code, msg := putSettingsAs(t, f, doraTok, boxZones, false); code != http.StatusOK {
		t.Fatalf("default organisation's operator listing acme.test: %d %q", code, msg)
	}

	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := f.st.CreateOrg(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "acme.test", Subtree: true, Org: acme.ID,
		CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	ann := putMember(t, f.st, acme.ID, "ann", RoleOwner, false)
	annTok := putToken(t, f.st, acme.ID, ann.ID, kindPersonal, "laptop", full, time.Time{})
	bob := putMember(t, f.st, beta.ID, "bob", RoleOwner, false)
	bobTok := putToken(t, f.st, beta.ID, bob.ID, kindPersonal, "laptop", full, time.Time{})

	stored := func(o string) string {
		t.Helper()
		snap, err := f.settings.Snapshot(ctx, allApps(f.st, o))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(snap.Cloudflare)
		return string(b)
	}
	acmeBefore := stored(acme.ID)

	// Refused alike in acme and beta, a save and a dry run, alone or with
	// the rest of the group.
	on := map[string]json.RawMessage{"cloudflare.enabled": json.RawMessage("true")}
	for _, c := range []struct {
		who, tok string
		values   map[string]json.RawMessage
	}{{"acme", annTok, on}, {"beta", bobTok, on}, {"acme", annTok, cfOnValues(t)}} {
		for _, dry := range []bool{true, false} {
			code, msg := putSettingsAs(t, f, c.tok, c.values, dry)
			if code != http.StatusBadRequest || msg != cloudflareOnOutsideDefault {
				t.Errorf("%s turns Cloudflare on (dry run %v): %d %q, want 400 %q", c.who, dry, code, msg, cloudflareOnOutsideDefault)
			}
			if !strings.Contains(msg, "platform hosts assign") {
				t.Errorf("%s's refusal %q does not name platform hosts assign", c.who, msg)
			}
			for _, leak := range []string{"acme", "beta", "default", "example."} {
				if strings.Contains(msg, leak) {
					t.Errorf("%s's refusal %q names %s", c.who, msg, leak)
				}
			}
		}
	}
	if got := stored(acme.ID); got != acmeBefore {
		t.Errorf("acme's Cloudflare settings changed by refused saves: %s, were %s", got, acmeBefore)
	}

	// Its token, an empty zone list and "off" save as before.
	for _, v := range []map[string]any{
		{"cloudflare.api_token": "acme-cf-t0ken"},
		{"cloudflare.zones": []config.ZoneConf{}},
		{"cloudflare.enabled": false},
		{"cloudflare.account_id": "0123456789abcdef0123456789abcdee"},
	} {
		if code, msg := putSettingsAs(t, f, annTok, settingsRequest(t, v).Values, false); code != http.StatusOK {
			t.Errorf("acme saves %v: %d %q", v, code, msg)
		}
	}

	// acme as a box upgraded with its Cloudflare on holds it.
	vals := cfOnValues(t)
	vals["cloudflare.zones"] = json.RawMessage(`[{"id":"55555555555555555555555555555555","name":"acme-own.test"}]`)
	vals["cloudflare.api_token"] = json.RawMessage(`"acme-cf-t0ken"`)
	if _, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, acme.ID),
		map[string]json.RawMessage{"domain": json.RawMessage(`"acme-own.test"`)}); err != nil { // its own zone's
		t.Fatal(err)
	}
	snap, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, acme.ID), vals)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Cloudflare.Enabled {
		t.Fatal("acme's seeded Cloudflare is off")
	}
	f.holder.Set(acme.ID, snap)

	// An unassigned host: Task 10's refusal, Cloudflare or not.
	_, err = svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "blog", DeployRequest{Spec: exposedSpec("blog", "blog.other.test")})
	want := "domain blog.other.test is not assigned to this organisation; an operator assigns it with sheerglass platform hosts assign blog.other.test --to acme"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("acme deploys an unassigned host: %v, want %q", err, want)
	}
	// An assigned host deploys, and reaches no Cloudflare of acme's: the
	// box's publishes it (A2b Task 13).
	res := deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	if len(res.Warnings) != 0 {
		t.Errorf("acme's deploy warns %q, want none", res.Warnings)
	}
	if _, _, cnames := cfs.calls(org); cnames["shop.acme.test"] == "" {
		t.Errorf("the box's Cloudflare wrote no record of acme's assigned host: %v", cnames)
	}
	if _, err := svc.SetDomain(ctx, OwnerActor(acme.ID, SourceCLI), "shop", "web", "store.acme.test", false); err != nil {
		t.Fatalf("acme's domain set: %v", err)
	}
	if cfs.builtFor(acme.ID) {
		t.Errorf("a Cloudflare client was built for acme: %q", cfs.built)
	}
	if tun, routes, cnames := cfs.calls(acme.ID); len(tun)+len(routes)+len(cnames) > 0 {
		t.Errorf("acme's Cloudflare was called: tunnels %v routes %v records %v", tun, routes, cnames)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), ingress.PlatformApp, ingress.TunnelTokenSecret); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("acme's vault holds a tunnel token: %v", err)
	}
	if got := stored(acme.ID); !strings.Contains(got, `"Enabled":true`) {
		t.Errorf("acme's stored Cloudflare was changed: %s", got)
	}

	// Its own account is still read (the DNS page goes through the token).
	if _, err := svc.DNS(ctx, OwnerActor(acme.ID, SourceCLI)); err != nil {
		t.Errorf("acme's DNS page: %v", err)
	}
	if !cfs.builtFor(acme.ID) {
		t.Error("acme's DNS page did not read its own account")
	}

	// The checklist has no Cloudflare step outside the default organisation.
	hasCF := func(o string) bool {
		items, err := svc.Checklist(ctx, OwnerActor(o, SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(items, func(it ChecklistItem) bool { return it.ID == settings.ChecklistCloudflare })
	}
	if hasCF(acme.ID) {
		t.Error("acme's checklist has the Cloudflare step")
	}
	if !hasCF(org) {
		t.Error("the default organisation's checklist lost the Cloudflare step")
	}

	// The default organisation's deploy still publishes, with its own client.
	deployAs(t, f, org, "site", exposedSpec("site", "site.example.test"), nil)
	if _, _, cnames := cfs.calls(org); cnames["site.example.test"] == "" {
		t.Errorf("the default organisation's deploy wrote no record: %v", cnames)
	}
}

// The default organisation's Cloudflare is unchanged by A2b Task 11: on a
// box upgraded from v0.15.3, its deploy, its domain set and their publish
// (the tunnel ensured, its routes put, the records written) reach the test
// Cloudflare as before.
func TestDefaultOrgCloudflareUnchangedAfterUpgrade(t *testing.T) {
	cf := newFakeCloudflare()
	_, srv, _ := openV0153With(t, func(o *Options) { o.Cloudflare = cf })
	svc := srv.Service()
	ctx := context.Background()
	owner := OwnerActor(org, SourceCLI)

	if _, err := svc.Redeploy(ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatalf("redeploy galerie: %v", err)
	}
	snapshot := func() (tunnels []string, routes map[string][]string, cnames map[string]string) {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		routes, cnames = map[string][]string{}, map[string]string{}
		for k, v := range cf.ingress {
			routes[k] = slices.Clone(v)
		}
		for k, v := range cf.cnames {
			cnames[k] = v
		}
		return slices.Clone(cf.tunnels), routes, cnames
	}
	tunnels, routes, cnames := snapshot()
	const tun = "tun-sheerglass-box"
	if !slices.Equal(tunnels, []string{"sheerglass-box"}) {
		t.Errorf("tunnels ensured at the deploy: %v, want [sheerglass-box]", tunnels)
	}
	if !slices.Equal(routes[tun], []string{"galerie.example.net", "shop.example.test"}) {
		t.Errorf("the deploy's routes %v, want exactly [galerie.example.net shop.example.test]", routes)
	}
	if cnames["galerie.example.net"] != tun+".cfargotunnel.com" {
		t.Errorf("the deploy's record for galerie.example.net: %q", cnames["galerie.example.net"])
	}

	if _, err := svc.SetDomain(ctx, owner, "galerie", "caddy", "photos.example.net", false); err != nil {
		t.Fatalf("domain set: %v", err)
	}
	tunnels, routes, cnames = snapshot()
	if len(tunnels) != 2 || tunnels[1] != "sheerglass-box" {
		t.Errorf("tunnels ensured after the domain set: %v", tunnels)
	}
	if !slices.Equal(routes[tun], []string{"photos.example.net", "shop.example.test"}) {
		t.Errorf("the domain set's routes %v, want exactly [photos.example.net shop.example.test]", routes)
	}
	if cnames["photos.example.net"] != tun+".cfargotunnel.com" {
		t.Errorf("the domain set's record for photos.example.net: %q", cnames["photos.example.net"])
	}

	// M6: a zones save (now through zoneBoundary and assignedZoneDropped)
	// goes through as on v0.15.3: a zone added, then dropped again.
	snap, err := svc.snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	zones := slices.Clone(snap.Cloudflare.Zones)
	var net config.ZoneConf
	for _, z := range zones {
		if z.Name == "example.net" {
			net = z
		}
	}
	if net.ID == "" {
		t.Fatalf("fixture zones %+v: no example.net", zones)
	}
	added := append(slices.Clone(zones), config.ZoneConf{ID: "33333333333333333333333333333333", Name: "extra.example"})
	for _, zs := range [][]config.ZoneConf{added, zones} {
		if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"cloudflare.zones": zs}), false); err != nil {
			t.Fatalf("zones save %v after the upgrade: %v", zs, err)
		}
		now, err := svc.snapshot(ctx, org)
		if err != nil || !slices.Equal(now.Cloudflare.Zones, zs) {
			t.Errorf("zones after the save %+v, %v; want %+v", now.Cloudflare.Zones, err, zs)
		}
	}

	// M6: dns delete (now through HostHolder) deletes a tagged record no
	// app uses and refuses one in use, naming the app, as on v0.15.3.
	cf.mu.Lock()
	if cf.records == nil {
		cf.records = map[string][]ingress.Record{}
	}
	cf.records[net.ID] = append(cf.records[net.ID],
		ingress.Record{ID: "r-unused", ZoneID: net.ID, Name: "old.example.net", Type: "CNAME", Managed: true},
		ingress.Record{ID: "r-photos", ZoneID: net.ID, Name: "photos.example.net", Type: "CNAME", Managed: true})
	cf.mu.Unlock()
	if err := svc.DeleteDNS(ctx, owner, net.ID, "r-unused"); err != nil {
		t.Errorf("dns delete of an unused record after the upgrade: %v", err)
	}
	err = svc.DeleteDNS(ctx, owner, net.ID, "r-photos")
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "galerie") {
		t.Errorf("dns delete of a record in use = %v, want a conflict naming galerie", err)
	}
	cf.mu.Lock()
	deleted := slices.Clone(cf.deleted)
	cf.mu.Unlock()
	if !slices.Equal(deleted, []string{net.ID + "/r-unused"}) {
		t.Errorf("deleted %v, want the unused record only", deleted)
	}
}
