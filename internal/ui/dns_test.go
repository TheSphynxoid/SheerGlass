package ui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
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
	if _, err := f.st.PutSpec(context.Background(), fixtureOrg, "galerie", spec, "sha256:x"); err != nil {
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
	if len(es) != 1 || es[0].Actor != "owner" || es[0].Data["outcome"] != "done" {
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
	start := time.Now()
	page := getPage(t, f, "/dns")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the page took %s with a %s deadline", d, timeout)
	}
	if !strings.Contains(page, "banner-warn") || !strings.Contains(page, "DNS records") || strings.Contains(page, pickerToken) {
		t.Errorf("timed-out page: %.600s", page)
	}
}
