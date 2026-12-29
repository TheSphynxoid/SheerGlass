package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// registrarFake is the part of Cloudflare the zone picker uses: the zones
// and the token check. Nothing else is called.
type registrarFake struct {
	mu    sync.Mutex
	zones []ingress.Zone
	check ingress.TokenCheck
	// block makes VerifyToken wait until its context ends: a Cloudflare
	// that does not answer.
	block bool
	// records are the DNS records of each zone (ManagedRecords), deleted
	// the "zone/id" of each DeleteRecord; blockRecords makes ManagedRecords
	// wait for its context to end.
	records      map[string][]ingress.Record
	deleted      []string
	blockRecords bool
	// left is, for each blocked call, the time its context had left when
	// it blocked (a day when it had no deadline).
	left []time.Duration
	// listed counts ListZones calls.
	listed int
}

// blocked notes the time ctx has left, then waits for it to end.
func (r *registrarFake) blocked(ctx context.Context) {
	left := 24 * time.Hour
	if d, ok := ctx.Deadline(); ok {
		left = time.Until(d)
	}
	r.mu.Lock()
	r.left = append(r.left, left)
	r.mu.Unlock()
	<-ctx.Done()
}

// wantDeadlinesWithin checks that every blocked call had a deadline at
// most d away: the page's own deadline, not a longer default.
func (r *registrarFake) wantDeadlinesWithin(t *testing.T, d time.Duration) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.left) == 0 {
		t.Fatal("no call blocked")
	}
	for _, l := range r.left {
		if l > d {
			t.Errorf("a blocked call had %s left, want at most %s", l, d)
		}
	}
}

func (r *registrarFake) ListZones(context.Context) ([]ingress.Zone, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listed++
	return append([]ingress.Zone(nil), r.zones...), nil
}

func (r *registrarFake) VerifyToken(ctx context.Context) (ingress.TokenCheck, error) {
	r.mu.Lock()
	block, check := r.block, r.check
	r.mu.Unlock()
	if block {
		r.blocked(ctx)
		return ingress.TokenCheck{}, ctx.Err()
	}
	return check, nil
}

func (r *registrarFake) EnsureTunnel(context.Context, string) (string, string, error) {
	panic("not used")
}
func (r *registrarFake) PutTunnelIngress(context.Context, string, []string, string) error {
	panic("not used")
}
func (r *registrarFake) EnsureCNAME(context.Context, string, string, string) error { panic("not used") }
func (r *registrarFake) EnsureAddresses(context.Context, string, string, []netip.Addr) (bool, error) {
	panic("not used")
}
func (r *registrarFake) DeleteAddresses(context.Context, string, string) error { panic("not used") }
func (r *registrarFake) ManagedRecords(ctx context.Context, zoneID string) ([]ingress.Record, error) {
	r.mu.Lock()
	block, recs := r.blockRecords, append([]ingress.Record(nil), r.records[zoneID]...)
	r.mu.Unlock()
	if block {
		r.blocked(ctx)
		return nil, ctx.Err()
	}
	return recs, nil
}
func (r *registrarFake) HostRecords(_ context.Context, zoneID, host string) ([]ingress.Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ingress.Record
	for _, rec := range r.records[zoneID] {
		if rec.Name == host {
			out = append(out, rec)
		}
	}
	return out, nil
}
func (r *registrarFake) DeleteRecord(_ context.Context, zoneID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleted = append(r.deleted, zoneID+"/"+id)
	return nil
}
func (r *registrarFake) TunnelRoutes(context.Context, string) ([]string, error) {
	panic("not used")
}

const (
	pickZoneA   = "0123456789abcdef0123456789abcdef"
	pickZoneB   = "fedcba9876543210fedcba9876543210"
	pickerToken = "cf-pick3r-t0ken-0005"
)

// newZonesFixture is a signed-in UI whose Cloudflare token is set, over a
// registrar that sees example.com and other.org.
func newZonesFixture(t *testing.T) (*secretsFixture, *registrarFake) {
	t.Helper()
	return newZonesFixtureUI(t, nil)
}

// newZonesFixtureUI is newZonesFixture with uiOpt adjusting the UI's
// options.
func newZonesFixtureUI(t *testing.T, uiOpt func(o *Options)) (*secretsFixture, *registrarFake) {
	t.Helper()
	reg := &registrarFake{check: ingress.TokenCheck{Active: true}, zones: []ingress.Zone{
		{ID: pickZoneB, Name: "other.org", Status: "active"},
		{ID: pickZoneA, Name: "example.com", Status: "active"},
	}}
	f := newUIFixtureUI(t, func(o *api.Options) {
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store))
		o.SettingsStore = ss
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
		o.Cloudflare = reg
	}, uiOpt)
	f.signIn(t)
	sf := &secretsFixture{uiFixture: f, secretValues: map[string]string{"cloudflare": pickerToken}}
	saveSettings(t, sf, map[string]any{"domain": "example.com"})
	saveSettings(t, sf, map[string]any{"cloudflare.api_token": pickerToken})
	return sf, reg
}

// checkbox finds the zone checkbox for id:name; checked says whether it is
// ticked.
func checkbox(page, id, name string) (found, checked bool) {
	re := regexp.MustCompile(`<input[^>]*name="zone"[^>]*value="` + regexp.QuoteMeta(id+":"+name) + `"[^>]*>`)
	m := re.FindString(page)
	return m != "", strings.Contains(m, "checked")
}

func TestCloudflareZonePicker(t *testing.T) {
	f, _ := newZonesFixture(t)
	page := getPage(t, f, "/settings/cloudflare")
	for _, s := range []string{"SheerGlass may manage this zone", `name="zones.picker"`, "example.com", "other.org"} {
		if !strings.Contains(page, s) {
			t.Errorf("the Cloudflare page lacks %q", s)
		}
	}
	for _, z := range [][2]string{{pickZoneA, "example.com"}, {pickZoneB, "other.org"}} {
		if found, checked := checkbox(page, z[0], z[1]); !found || checked {
			t.Errorf("%s: checkbox found %v, checked %v; want an unticked one", z[1], found, checked)
		}
	}
	if strings.Contains(page, `name="v.cloudflare.zones"`) {
		t.Error("the picker page still has the JSON field")
	}
	if strings.Contains(page, pickerToken) {
		t.Error("the page carries the token")
	}

	// Ticking example.com saves it, through the settings save (audited).
	before := len(settingsChanges(t, f.uiFixture))
	res := f.post(t, "/settings/cloudflare", url.Values{"zones.picker": {"1"}, "zone": {pickZoneA + ":example.com"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: status %d: %.400s", res.StatusCode, body(t, res))
	}
	v := settingValue(t, f, "cloudflare.zones")
	var got []config.ZoneConf
	if err := json.Unmarshal(v.Value, &got); err != nil || len(got) != 1 || got[0] != (config.ZoneConf{ID: pickZoneA, Name: "example.com"}) {
		t.Errorf("cloudflare.zones = %s (%v)", v.Value, err)
	}
	es := settingsChanges(t, f.uiFixture)
	if len(es) != before+1 || es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("settings.change entries %d -> %d, last %+v", before, len(es), es[len(es)-1])
	}
	page = getPage(t, f, "/settings/cloudflare")
	if _, checked := checkbox(page, pickZoneA, "example.com"); !checked {
		t.Error("example.com is not ticked after the save")
	}

	// Posting the same ticks back saves nothing.
	n := f.auditCount(t)
	f.post(t, "/settings/cloudflare", url.Values{"zones.picker": {"1"}, "zone": {pickZoneA + ":example.com"}})
	if m := f.auditCount(t); m != n {
		t.Errorf("a no-op save wrote %d entries", m-n)
	}

	// The preview names the change.
	pv := postHTMX(t, f, "/settings/cloudflare/preview", withCSRF(f, url.Values{
		"zones.picker": {"1"}, "zone": {pickZoneA + ":example.com", pickZoneB + ":other.org"}}))
	if b := body(t, pv); pv.StatusCode != http.StatusOK || !strings.Contains(b, "cloudflare.zones") || !strings.Contains(b, "other.org") {
		t.Errorf("preview: status %d, body %.400s", pv.StatusCode, b)
	}

	// Unticking every zone empties the list.
	res = f.post(t, "/settings/cloudflare", url.Values{"zones.picker": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("untick: status %d: %.400s", res.StatusCode, body(t, res))
	}
	if v := settingValue(t, f, "cloudflare.zones"); string(v.Value) != "[]" {
		t.Errorf("cloudflare.zones = %s, want []", v.Value)
	}

	// A malformed tick is refused, naming the key.
	res = postHTMX(t, f, "/settings/cloudflare", withCSRF(f, url.Values{"zones.picker": {"1"}, "zone": {"nonsense"}}))
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "cloudflare.zones") {
		t.Errorf("malformed: status %d, body %.400s", res.StatusCode, b)
	}
}

// A refused save keeps the ticks the owner made.
func TestZonePickerKeepsTicksOnRefusal(t *testing.T) {
	f, _ := newZonesFixture(t)
	// Cloudflare on with only other.org: the domain example.com is not a
	// managed zone, so the save is refused.
	res := postHTMX(t, f, "/settings/cloudflare", withCSRF(f, url.Values{
		"v.cloudflare.enabled": {"true"}, "v.cloudflare.account_id": {pickZoneA},
		"zones.picker": {"1"}, "zone": {pickZoneB + ":other.org"}}))
	b := body(t, res)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "domain") {
		t.Fatalf("status %d, body %.500s", res.StatusCode, b)
	}
	if _, checked := checkbox(b, pickZoneB, "other.org"); !checked {
		t.Error("the refused tick on other.org is lost")
	}
	if _, checked := checkbox(b, pickZoneA, "example.com"); checked {
		t.Error("example.com is ticked though it was not")
	}
}

// A token that cannot read zones: the page says what the token lacks and
// falls back to the JSON field, so zones can still be typed in.
func TestZonePickerTokenLacksZoneRead(t *testing.T) {
	f, reg := newZonesFixture(t)
	reg.mu.Lock()
	reg.check = ingress.TokenCheck{Active: true, Missing: []string{"Zone:Read"}}
	reg.mu.Unlock()
	page := getPage(t, f, "/settings/cloudflare")
	if !strings.Contains(page, "Zone:Read") || !strings.Contains(page, "banner") {
		t.Errorf("no banner naming Zone:Read: %.600s", page)
	}
	if !strings.Contains(page, `name="v.cloudflare.zones"`) {
		t.Error("no JSON field to type zones into")
	}
	if strings.Contains(page, pickerToken) {
		t.Error("the page carries the token")
	}
}

// A Cloudflare that does not answer holds the page only until the picker's
// deadline: then the page renders with the banner and the JSON field, on a
// GET and on a refused save alike.
func TestZonePickerTimesOut(t *testing.T) {
	const timeout = 200 * time.Millisecond
	f, reg := newZonesFixtureUI(t, func(o *Options) { o.ZonesTimeout = timeout })
	reg.mu.Lock()
	reg.block = true
	reg.mu.Unlock()
	// The page names the deadline it met: the configured one, not the
	// default (6 s), however long a slow machine took to get there.
	page := getPage(t, f, "/settings/cloudflare")
	if !strings.Contains(page, "did not list the zones within "+timeout.String()) {
		t.Errorf("the page does not say it met its %s deadline: %.600s", timeout, page)
	}
	reg.wantDeadlinesWithin(t, timeout)
	for _, s := range []string{"banner-warn", "did not list the zones within", `name="v.cloudflare.zones"`} {
		if !strings.Contains(page, s) {
			t.Errorf("the timed-out page lacks %q", s)
		}
	}
	if strings.Contains(page, `name="zones.picker"`) || strings.Contains(page, pickerToken) {
		t.Error("the timed-out page has the picker or the token")
	}
	// A refused save re-renders the same way, as a 400, not a 500.
	res := postHTMX(t, f, "/settings/cloudflare", withCSRF(f, url.Values{"v.cloudflare.zones": {"[1]"}}))
	b := body(t, res)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "did not list the zones within") ||
		strings.Contains(b, pickerToken) {
		t.Errorf("refused save: status %d, body %.400s", res.StatusCode, b)
	}
}
