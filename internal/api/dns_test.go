package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// dnsFixture is cfFixture with records in the galerie zone: galerie's own
// host (tagged, in use), an old host (tagged, unused) with an untagged TXT
// beside it, and an unrelated untagged record.
func dnsFixture(t *testing.T) (*fixture, *fakeCloudflare) {
	t.Helper()
	f, cf := cfFixture(t)
	tag := func(id, name, typ string, managed bool) ingress.Record {
		r := ingress.Record{ID: id, ZoneID: zoneIDGalerie, Name: name, Type: typ, Content: "tun-x.cfargotunnel.com",
			Created: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Modified: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
		if managed {
			r.Managed, r.Comment = true, ingress.ManagedComment
		}
		return r
	}
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		tag("r-galerie", "galerie.example.net", "CNAME", true),
		tag("r-old", "old.example.net", "CNAME", true),
		tag("r-old-txt", "old.example.net", "TXT", false),
		tag("r-mail", "mail.example.net", "A", false),
	}}
	return f, cf
}

func dnsRow(v DNSView, id string) (DNSRow, bool) {
	for _, r := range v.Records {
		if r.ID == id {
			return r, true
		}
	}
	return DNSRow{}, false
}

func TestDNSViewMarksInUse(t *testing.T) {
	f, _ := dnsFixture(t)
	v, err := f.srv.Service().DNS(context.Background(), OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	used, ok := dnsRow(v, "r-galerie")
	if !ok || !used.Managed || !used.InUse || used.App != "galerie" || used.Zone != "example.net" ||
		used.Host != "galerie.example.net" || used.Type != "CNAME" || used.ZoneID != zoneIDGalerie || used.Created.IsZero() {
		t.Errorf("in-use row = %+v (found %v)", used, ok)
	}
	unused, ok := dnsRow(v, "r-old")
	if !ok || !unused.Managed || unused.InUse || unused.App != "" {
		t.Errorf("unused row = %+v (found %v)", unused, ok)
	}
}

func TestDNSViewShowsUntaggedReadOnly(t *testing.T) {
	f, _ := dnsFixture(t)
	v, err := f.srv.Service().DNS(context.Background(), OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	txt, ok := dnsRow(v, "r-old-txt")
	if !ok || txt.Managed || txt.InUse {
		t.Errorf("untagged row = %+v (found %v)", txt, ok)
	}
	// An untagged record for a host SheerGlass has nothing to do with is
	// not listed.
	if _, ok := dnsRow(v, "r-mail"); ok {
		t.Error("an unrelated untagged record is listed")
	}
}

func TestDNSViewAttributesTheLastWriter(t *testing.T) {
	f, _ := dnsFixture(t)
	ctx := context.Background()
	for _, d := range []string{"dep-1", "dep-2"} {
		if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "sheerglass", Action: "dns.change", Target: "old.example.net",
			Data: map[string]any{"host": "old.example.net", "action": "create", "app": "galerie", "deployment": d}}); err != nil {
			t.Fatal(err)
		}
	}
	// A later entry without an app (a refusal) does not hide the writer.
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "sheerglass", Action: "dns.change", Target: "old.example.net",
		Data: map[string]any{"host": "old.example.net", "outcome": "refused"}}); err != nil {
		t.Fatal(err)
	}
	v, err := f.srv.Service().DNS(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := dnsRow(v, "r-old")
	if r.App != "galerie" || r.Deployment != "dep-2" || r.InUse {
		t.Errorf("row = %+v", r)
	}
}

func TestDNSViewListsRoutes(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	// The tunnel id is read from the stored connector token.
	tok := "eyJhIjoiYWNjdCIsInQiOiJ0dW4tOSIsInMiOiJzZWNyZXQifQ==" // {"a":"acct","t":"tun-9","s":"secret"}
	if err := f.vault.Set(ctx, allApps(f.st, org), ingress.PlatformApp, ingress.TunnelTokenSecret, tok, "sheerglass"); err != nil {
		t.Fatal(err)
	}
	cf.routes = []string{"galerie.example.net", "old.example.net"}
	v, err := f.srv.Service().DNS(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	want := []RouteRow{{Host: "galerie.example.net", App: "galerie", InUse: true}, {Host: "old.example.net"}}
	if !slices.Equal(v.Routes, want) {
		t.Errorf("routes = %+v, want %+v", v.Routes, want)
	}
	if strings.Contains(strings.Join(func() (o []string) {
		for _, r := range v.Routes {
			o = append(o, r.Host, r.App)
		}
		return
	}(), " "), "secret") {
		t.Error("a route carries the token")
	}
}

func TestDNSViewWithoutZonesIsEmpty(t *testing.T) {
	f := newFixture(t, time.Second)
	v, err := f.srv.Service().DNS(context.Background(), OwnerActor(org, SourceCLI))
	if err != nil || len(v.Records) != 0 || len(v.Routes) != 0 {
		t.Errorf("view = %+v, err = %v", v, err)
	}
}

func TestDeleteDNSRefusesInUse(t *testing.T) {
	f, cf := dnsFixture(t)
	err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), zoneIDGalerie, "r-galerie")
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "galerie") {
		t.Fatalf("err = %v", err)
	}
	if len(cf.deleted) != 0 {
		t.Errorf("deleted %v", cf.deleted)
	}
	e, ok := findEntry(f.auditActions(t), "dns.delete")
	if !ok || e.Data["outcome"] != "refused" || e.Data["host"] != "galerie.example.net" || e.Actor != "owner" {
		t.Errorf("entry = %+v (found %v)", e, ok)
	}
}

func TestDeleteDNSRefusesUntagged(t *testing.T) {
	f, cf := dnsFixture(t)
	err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), zoneIDGalerie, "r-old-txt")
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "not managed") {
		t.Fatalf("err = %v", err)
	}
	if len(cf.deleted) != 0 {
		t.Errorf("deleted %v", cf.deleted)
	}
	e, ok := findEntry(f.auditActions(t), "dns.delete")
	if !ok || e.Data["outcome"] != "refused" {
		t.Errorf("entry = %+v (found %v)", e, ok)
	}
	// Unknown record, and a zone that is not managed.
	if err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), zoneIDGalerie, "nope"); kindOf(err) != KindNotFound {
		t.Errorf("unknown record err = %v", err)
	}
	if err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), "zone-other", "r-old"); kindOf(err) != KindInvalid {
		t.Errorf("unmanaged zone err = %v", err)
	}
}

func TestDeleteDNSAudits(t *testing.T) {
	f, cf := dnsFixture(t)
	if err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), zoneIDGalerie, "r-old"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cf.deleted, []string{zoneIDGalerie + "/r-old"}) {
		t.Errorf("deleted %v", cf.deleted)
	}
	e, ok := findEntry(f.auditActions(t), "dns.delete")
	if !ok || e.Actor != "owner" || e.Data["outcome"] != "done" || e.Data["host"] != "old.example.net" || e.Data["zone"] != zoneIDGalerie {
		t.Errorf("entry = %+v (found %v)", e, ok)
	}
}

func TestDeleteDNSCloudflareFailureIsAudited(t *testing.T) {
	f, cf := dnsFixture(t)
	cf.listErr = errors.New("cloudflare: boom")
	err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), zoneIDGalerie, "r-old")
	if kindOf(err) != KindUnavailable {
		t.Fatalf("err = %v", err)
	}
	e, ok := findEntry(f.auditActions(t), "dns.delete")
	if !ok || e.Data["outcome"] != "failed" || e.Actor != "owner" {
		t.Errorf("entry = %+v (found %v)", e, ok)
	}
}

func TestDNSOverTheAPI(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	v, err := f.owner.DNS(ctx)
	if err != nil || len(v.Records) != 3 {
		t.Fatalf("view = %+v, err = %v", v, err)
	}
	if err := f.owner.DeleteDNS(ctx, zoneIDGalerie, "r-galerie"); err == nil || !strings.Contains(err.Error(), "galerie") {
		t.Errorf("delete in use: %v", err)
	}
	if err := f.owner.DeleteDNS(ctx, zoneIDGalerie, "r-old"); err != nil {
		t.Fatal(err)
	}
	if len(cf.deleted) != 1 {
		t.Errorf("deleted %v", cf.deleted)
	}
}

func TestDeleteDNSFailsClosedWhenAnAppCannotBeEvaluated(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	// An override for a service the spec does not have: galerie's effective
	// spec cannot be computed, so what it routes is unknown.
	if err := allApps(f.st, org).PutOverride(ctx, "galerie", "nope"+resolve.DomainOverrideSuffix, "x.example.net", "owner"); err != nil {
		t.Fatal(err)
	}
	err := f.srv.Service().DeleteDNS(ctx, ownerActor(), zoneIDGalerie, "r-old")
	if kindOf(err) != KindUnavailable || !strings.Contains(err.Error(), "galerie") {
		t.Fatalf("err = %v", err)
	}
	if len(cf.deleted) != 0 {
		t.Errorf("deleted %v", cf.deleted)
	}
	e, ok := findEntry(f.auditActions(t), "dns.delete")
	if !ok || e.Data["outcome"] != "refused" {
		t.Errorf("entry = %+v (found %v)", e, ok)
	}
}

func TestDeleteDNSSeesDomainOverrides(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	// galerie's caddy is overridden onto the old host: the file says
	// otherwise, but that is what is routed.
	if err := allApps(f.st, org).PutOverride(ctx, "galerie", "caddy"+resolve.DomainOverrideSuffix, "old.example.net", "owner"); err != nil {
		t.Fatal(err)
	}
	err := f.srv.Service().DeleteDNS(ctx, ownerActor(), zoneIDGalerie, "r-old")
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "galerie") {
		t.Fatalf("err = %v", err)
	}
	if len(cf.deleted) != 0 {
		t.Errorf("deleted %v", cf.deleted)
	}
	// And the file's own host is now free.
	if err := f.srv.Service().DeleteDNS(ctx, ownerActor(), zoneIDGalerie, "r-galerie"); err != nil {
		t.Errorf("the host the override left: %v", err)
	}
}

// A host in use is attributed to the app using it; the last writer's
// deployment is dropped when it was another app's.
func TestDNSViewDropsAnotherAppsDeployment(t *testing.T) {
	f, _ := dnsFixture(t)
	ctx := context.Background()
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "sheerglass", Action: "dns.change", Target: "galerie.example.net",
		Data: map[string]any{"host": "galerie.example.net", "action": "create", "app": "shop", "deployment": "dep-shop"}}); err != nil {
		t.Fatal(err)
	}
	v, err := f.srv.Service().DNS(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := dnsRow(v, "r-galerie")
	if r.App != "galerie" || r.Deployment != "" || !r.InUse {
		t.Errorf("row = %+v", r)
	}
	// The same app's deployment stays.
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "sheerglass", Action: "dns.change", Target: "galerie.example.net",
		Data: map[string]any{"host": "galerie.example.net", "action": "update", "app": "galerie", "deployment": "dep-g"}}); err != nil {
		t.Fatal(err)
	}
	v, _ = f.srv.Service().DNS(ctx, OwnerActor(org, SourceCLI))
	if r, _ := dnsRow(v, "r-galerie"); r.App != "galerie" || r.Deployment != "dep-g" {
		t.Errorf("row = %+v", r)
	}
}

// publicDNSFixture is a box with the public entry on in tunnel mode and a
// tagged record for its hostname, the record SheerGlass made for it.
func publicDNSFixture(t *testing.T) (*fixture, *fakeCloudflare) {
	t.Helper()
	f, cf, _ := publicEntryFixture(t)
	if _, err := enablePublic(t, f, "tunnel"); err != nil {
		t.Fatal(err)
	}
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "r-public", ZoneID: zoneIDGalerie, Name: publicHost, Type: "CNAME", Content: tunnelCNAME,
			Managed: true, Comment: ingress.ManagedComment},
	}}
	return f, cf
}

// The public entry's hostname is used by SheerGlass itself, not by an app:
// its record and route are in use, never offered for deletion.
func TestDNSViewMarksThePublicEntryInUse(t *testing.T) {
	f, cf := publicDNSFixture(t)
	ctx := context.Background()
	tok := "eyJhIjoiYWNjdCIsInQiOiJ0dW4tOSIsInMiOiJzZWNyZXQifQ==" // {"a":"acct","t":"tun-9","s":"secret"}
	if err := f.vault.Set(ctx, allApps(f.st, org), ingress.PlatformApp, ingress.TunnelTokenSecret, tok, "sheerglass"); err != nil {
		t.Fatal(err)
	}
	cf.routes = []string{publicHost}
	v, err := f.srv.Service().DNS(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	r, ok := dnsRow(v, "r-public")
	if !ok || !r.InUse || r.App != "" || r.UsedBy != UsedByPublicEntry {
		t.Errorf("public entry row = %+v (found %v)", r, ok)
	}
	if len(v.Routes) != 1 || !v.Routes[0].InUse || v.Routes[0].UsedBy != UsedByPublicEntry {
		t.Errorf("routes = %+v", v.Routes)
	}
}

func TestDeleteDNSRefusesThePublicEntry(t *testing.T) {
	f, cf := publicDNSFixture(t)
	err := f.srv.Service().DeleteDNS(context.Background(), ownerActor(), zoneIDGalerie, "r-public")
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "public entry") || !strings.Contains(err.Error(), "public.mode") {
		t.Fatalf("err = %v", err)
	}
	if len(cf.deleted) != 0 {
		t.Errorf("deleted %v", cf.deleted)
	}
	e, ok := findEntry(f.auditActions(t), "dns.delete")
	if !ok || e.Data["outcome"] != "refused" || e.Data["host"] != publicHost {
		t.Errorf("entry = %+v (found %v)", e, ok)
	}
}

// With the public entry off, its old record is like any other unused one.
func TestDNSViewPublicEntryOffIsUnused(t *testing.T) {
	f, _ := publicDNSFixture(t)
	mustSaveSettings(t, f, map[string]any{"public.mode": "off"}, false)
	v, err := f.srv.Service().DNS(context.Background(), OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := dnsRow(v, "r-public"); ok && (r.InUse || r.UsedBy != "") {
		t.Errorf("row = %+v", r)
	}
}
