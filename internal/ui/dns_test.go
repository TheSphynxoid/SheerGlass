package ui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// dnsFixture is a signed-in UI with galerie deployed on example.com and a
// registrar holding its record (in use) and an old one (unused), and an
// untagged one for the old host.
func dnsFixture(t *testing.T, uiOpt func(o *Options)) (*secretsFixture, *registrarFake) {
	t.Helper()
	f, reg := newZonesFixtureUI(t, uiOpt)
	saveSettings(t, f, map[string]any{"cloudflare.zones": []config.ZoneConf{{ID: pickZoneA, Name: "example.net"}}})
	rec := func(id, name, typ string, managed bool) ingress.Record {
		r := ingress.Record{ID: id, ZoneID: pickZoneA, Name: name, Type: typ, Content: "t.cfargotunnel.com",
			Modified: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
		if managed {
			r.Managed, r.Comment = true, ingress.ManagedComment
		}
		return r
	}
	reg.records = map[string][]ingress.Record{pickZoneA: {
		rec("r-used", "galerie.example.net", "CNAME", true),
		rec("r-old", "old.example.net", "CNAME", true),
		rec("r-txt", "old.example.net", "TXT", false),
	}}
	return f, reg
}

// deployGalerie stores galerie's spec (domain galerie.example.net): that
// is what makes a host "in use", with no node or deploy needed.
func deployGalerie(t *testing.T, f *secretsFixture) {
	t.Helper()
	spec, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(spec), "galerie.example.net") {
		t.Fatal("the galerie spec has another domain")
	}
	if _, err := allApps(f.st, fixtureOrg).PutSpec(context.Background(), "galerie", spec, "sha256:x"); err != nil {
		t.Fatal(err)
	}
}

func TestDNSPageListsRecords(t *testing.T) {
	f, _ := dnsFixture(t, nil)
	deployGalerie(t, f)
	page := getPage(t, f, "/dns")
	for _, s := range []string{"galerie.example.net", "old.example.net", "In use", "Unused", "Not managed", "example.net",
		`action="/dns/delete"`, `name="confirm"`, `href="/dns"`} {
		if !strings.Contains(page, s) {
			t.Errorf("the page lacks %q", s)
		}
	}
	// Only the unused tagged record has a delete form.
	if n := strings.Count(page, `action="/dns/delete"`); n != 1 {
		t.Errorf("delete forms = %d, want 1", n)
	}
	if !strings.Contains(page, `value="r-old"`) || strings.Contains(page, `value="r-used"`) || strings.Contains(page, `value="r-txt"`) {
		t.Error("the delete form is not for the unused tagged record only")
	}
	if res := f.get(t, newClient(t), "/dns", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: %d", res.StatusCode)
	}
}

func TestDNSDeleteNeedsConfirmation(t *testing.T) {
	f, reg := dnsFixture(t, nil)
	deployGalerie(t, f)
	form := url.Values{"zone": {pickZoneA}, "id": {"r-old"}}
	res := f.post(t, "/dns/delete", form)
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "Tick the confirmation") || len(reg.deleted) != 0 {
		t.Fatalf("no confirm: status %d, deleted %v, body %.300s", res.StatusCode, reg.deleted, b)
	}
	if len(f.auditOf(t, "dns.delete")) != 0 {
		t.Error("an unconfirmed post was audited")
	}
	// An unused record, confirmed: deleted and audited as the owner.
	form.Set("confirm", "yes")
	res = f.post(t, "/dns/delete", form)
	if res.StatusCode != http.StatusSeeOther || len(reg.deleted) != 1 || reg.deleted[0] != pickZoneA+"/r-old" {
		t.Fatalf("confirmed: status %d, deleted %v", res.StatusCode, reg.deleted)
	}
	es := f.auditOf(t, "dns.delete")
	if len(es) != 1 || es[0].Actor != "dana" || es[0].Data["outcome"] != "done" {
		t.Errorf("audit = %+v", es)
	}
	// A record in use is refused, naming the app, and nothing is deleted.
	form.Set("id", "r-used")
	res = f.post(t, "/dns/delete", form)
	if b := body(t, res); res.StatusCode != http.StatusConflict || !strings.Contains(b, "in use by app galerie") || len(reg.deleted) != 1 {
		t.Errorf("in use: status %d, deleted %v, body %.300s", res.StatusCode, reg.deleted, b)
	}
}

func TestDNSPageTimesOut(t *testing.T) {
	const timeout = 200 * time.Millisecond
	f, reg := dnsFixture(t, func(o *Options) { o.ZonesTimeout = timeout })
	reg.mu.Lock()
	reg.blockRecords = true
	reg.mu.Unlock()
	// The page names the deadline it met: the configured one, not the
	// default (6 s), however long a slow machine took to get there.
	page := getPage(t, f, "/dns")
	if !strings.Contains(page, "did not answer within "+timeout.String()) {
		t.Errorf("the page does not say it met its %s deadline: %.600s", timeout, page)
	}
	reg.wantDeadlinesWithin(t, timeout)
	if !strings.Contains(page, "banner-warn") || !strings.Contains(page, "DNS records") || strings.Contains(page, pickerToken) {
		t.Errorf("timed-out page: %.600s", page)
	}
}

// The delete is in the row's Actions menu, its dialog with a danger
// button, and the tables scroll inside their panel instead of overflowing it.
func TestDNSPageActionsFitTheirRow(t *testing.T) {
	f, _ := dnsFixture(t, nil)
	deployGalerie(t, f)
	page := getPage(t, f, "/dns")
	for _, s := range []string{`<details class="menu row-menu"`, `>Delete record…<`, `-delete" class="modal modal-narrow"`, `btn btn-danger`, `class="table-wrap"`} {
		if !strings.Contains(page, s) {
			t.Errorf("the page lacks %q", s)
		}
	}
	if strings.Contains(page, `cell-end whitespace-nowrap`) {
		t.Error("the actions cell still refuses to wrap")
	}
}

// A host SheerGlass itself uses (the public entry) says so, in use and
// with no delete form.
func TestDNSPageNamesThePublicEntry(t *testing.T) {
	assets, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	p := pages.DNSProps{Layout: components.LayoutProps{Assets: assets},
		Records: []pages.DNSRecordRow{{Zone: "example.net", Host: "sheerglass.example.net", Type: "CNAME",
			Kind: components.BadgeOK, State: "In use", UsedBy: "public entry", ZoneID: "z", ID: "r-public"}},
		Routes: []pages.DNSRouteRow{{Host: "sheerglass.example.net", UsedBy: "public entry", Kind: components.BadgeOK, State: "In use"}},
	}
	if err := pages.DNS(p).Render(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if n := strings.Count(page, "SheerGlass (public entry)"); n != 2 {
		t.Errorf("the public entry is named %d times, want 2 (record and route)", n)
	}
	if strings.Contains(page, `action="/dns/delete"`) {
		t.Error("the public entry's record has a delete form")
	}
}

// The records table fits without scrolling sideways: five columns, the
// type and target under the host (a long tunnel id shortened in the
// middle, whole on hover), and one heading per zone instead of a column.
func TestDNSPageStacksRecordDetails(t *testing.T) {
	assets, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	const tunnel = "1f3c5d7e-aaaa-bbbb-cccc-0123456789ab.cfargotunnel.com"
	p := pages.DNSProps{Layout: components.LayoutProps{Assets: assets}, CSRF: "c",
		Records: []pages.DNSRecordRow{
			{Zone: "example.net", Host: "a.example.net", Type: "CNAME", Target: tunnel, Kind: components.BadgeOK, State: "In use",
				Created: "1 Dec", Updated: "2 Dec"},
			{Zone: "example.net", Host: "b.example.net", Type: "CNAME", Target: tunnel, Kind: components.BadgeWarn, State: "Unused", Deletable: true},
			{Zone: "example.org", Host: "c.example.org", Type: "A", Target: "192.0.2.1", Kind: components.BadgeNeutral, State: "Not managed"},
		}}
	var b strings.Builder
	if err := pages.DNS(p).Render(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	records := page[strings.Index(page, `id="dns-h"`):strings.Index(page, `id="routes-h"`)]
	if n := strings.Count(records, `<th scope="col"`); n != 5 {
		t.Errorf("record columns = %d, want 5", n)
	}
	if strings.Contains(records, `<th scope="col">Zone</th>`) || strings.Contains(records, `<th scope="col">Target</th>`) {
		t.Error("zone or target is still a column")
	}
	if n := strings.Count(records, `class="zone-row"`); n != 2 {
		t.Errorf("zone headings = %d, want 2 (one per zone)", n)
	}
	if !strings.Contains(records, "CNAME → 1f3c…89ab.cfargotunnel.com") || !strings.Contains(records, `title="`+tunnel+`"`) {
		t.Error("the tunnel target is not shortened with the whole one on hover")
	}
	if !strings.Contains(records, "A → 192.0.2.1") {
		t.Error("a short target is not shown whole")
	}
	if !strings.Contains(records, `title="Created 1 Dec"`) {
		t.Error("the created date is not on the updated cell's hover")
	}
}

// A2b Task 13: in the default organisation, the record of a host an
// operator assigned to another organisation is marked assigned and offers
// no delete, naming no organisation; in that organisation, the page lists
// its assigned hosts (from the store) and says the box publishes them.
func TestDNSPageAssignedRow(t *testing.T) {
	f, reg := dnsFixture(t, nil)
	deployGalerie(t, f)
	ctx := context.Background()
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "old.example.net", Org: acme.ID, CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	page := getPage(t, f, "/dns")
	for _, s := range []string{"old.example.net", "Assigned", "Assigned by an operator", "galerie.example.net"} {
		if !strings.Contains(page, s) {
			t.Errorf("the page lacks %q", s)
		}
	}
	if strings.Contains(page, `action="/dns/delete"`) || strings.Contains(page, `value="r-old"`) {
		t.Error("the assigned record is offered for deletion")
	}
	// The page's own content (the top bar's new-organisation form has an
	// "acme" placeholder).
	_, body, _ := strings.Cut(page, "DNS and routes")
	for _, s := range []string{"acme", "Acme", acme.ID} {
		if strings.Contains(body, s) {
			t.Errorf("the page names %q", s)
		}
	}
	// A delete posted anyway is refused, and nothing is deleted.
	res := f.post(t, "/dns/delete", url.Values{"zone": {pickZoneA}, "id": {"r-old"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("delete of the assigned record: %d", res.StatusCode)
	}
	if len(reg.deleted) != 0 {
		t.Errorf("deleted %v", reg.deleted)
	}

	// acme's page: its assigned host, no Cloudflare hint.
	page = getPageAs(t, f, api.OwnerActor(acme.ID, api.SourceUI), "/dns")
	for _, s := range []string{"Assigned hostnames", "old.example.net", "The box publishes them"} {
		if !strings.Contains(page, s) {
			t.Errorf("acme's page lacks %q", s)
		}
	}
	for _, s := range []string{"Cloudflare is not connected", "Connect it in Settings", "galerie.example.net", "DNS records"} {
		if strings.Contains(page, s) {
			t.Errorf("acme's page shows %q", s)
		}
	}
}
