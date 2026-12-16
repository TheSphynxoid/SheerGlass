package ui

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

// The app's sections: each at its own URL under /apps/{app}, with the
// contextual sidebar ("← All apps" and the app's sections).

// appSections are the sections' URLs (under /apps/galerie) and a mark of
// the panel each renders.
var appSections = map[string]string{
	"":             `id="containers-h"`,
	"/deployments": `id="deployments-panel"`,
	"/domains":     `id="domains-panel"`,
	"/env":         `id="env-panel"`,
	"/resources":   `id="resources-panel"`,
	"/backups":     `id="backups-panel"`,
	"/logs":        `id="logs-h"`,
	"/settings":    `id="spec-h"`,
	"/audit":       `id="app-audit-h"`,
	"/runs":        `id="runs-panel"`,
}

// sidebarOf is the page's sidebar.
func sidebarOf(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<aside class="sidebar">.*?</aside>`).FindString(page)
	if m == "" {
		t.Fatal("the page has no sidebar")
	}
	return m
}

func TestAppSidebarHasBackAndSections(t *testing.T) {
	f := newSecretsFixture(t)
	sb := sidebarOf(t, getPage(t, f, "/apps/galerie/env"))
	back := regexp.MustCompile(`<a [^>]*href="/apps"[^>]*>[\s\S]*?</a>`).FindString(sb)
	if !strings.Contains(back, "← All apps") {
		t.Errorf("no \"← All apps\" link to /apps: %s", sb)
	}
	if !regexp.MustCompile(`<a [^>]*href="/apps/galerie/env"[^>]*aria-current="page"`).MatchString(sb) {
		t.Errorf("Env is not the current section: %s", sb)
	}
	if n := strings.Count(sb, `aria-current="page"`); n != 1 {
		t.Errorf("%d current items, want 1", n)
	}
	for s := range appSections {
		if !strings.Contains(sb, `href="/apps/galerie`+s+`"`) {
			t.Errorf("the sidebar lacks section %q", s)
		}
	}
	if !strings.Contains(sb, ">galerie<") {
		t.Error("the sidebar does not name the app")
	}
	if !regexp.MustCompile(`<nav [^>]*aria-label="[^"]+"`).MatchString(sb) {
		t.Error("the sections' nav is not labelled")
	}
	if strings.Contains(sb, `href="/nodes"`) {
		t.Error("the app's sidebar still shows the global screens")
	}
	// Outside an app the global sidebar is as it was.
	gsb := sidebarOf(t, getPage(t, f, "/apps"))
	if !strings.Contains(gsb, `href="/nodes"`) || strings.Contains(gsb, "All apps") {
		t.Errorf("the global sidebar changed: %s", gsb)
	}
}

func TestEveryAppSectionRenders(t *testing.T) {
	f := newSecretsFixture(t)
	for s, mark := range appSections {
		b := getPage(t, f, "/apps/galerie"+s)
		if !strings.Contains(b, mark) {
			t.Errorf("/apps/galerie%s lacks %s", s, mark)
		}
		if strings.Contains(b, "style=") {
			t.Errorf("/apps/galerie%s: an inline style (the CSP forbids it)", s)
		}
		if res := f.get(t, f.client, "/apps/nope"+s, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("/apps/nope%s: %d, want 404", s, res.StatusCode)
		}
	}
}

// oldAppPageIDs are the ids the single app page rendered before it was
// split into sections.
var oldAppPageIDs = []string{
	"deployments-panel", "deployments-h", "redeploy-latest", "deployments-notice", "redeploy-modal", "deployments",
	"containers-h", "metrics-h", "logs-h", "spec-h",
	"env-panel", "env-h", "env-notice", "env-set",
	"secrets-panel", "secrets-h", "secrets-notice", "apps-galerie-secrets",
	"backups-panel", "backups-h", "backups-notice",
	"apps-galerie-backups-run-db", "apps-galerie-backups-check-db",
	"apps-galerie-backups-run-media", "apps-galerie-backups-check-media",
}

func TestNothingLostFromTheAppPage(t *testing.T) {
	f := newSecretsFixture(t)
	var all strings.Builder
	for s := range appSections {
		all.WriteString(getPage(t, f, "/apps/galerie"+s))
	}
	for _, id := range oldAppPageIDs {
		if !strings.Contains(all.String(), ` id="`+id+`"`) {
			t.Errorf("no section renders #%s", id)
		}
	}
}

// domainsFixture is the secrets fixture with two managed zones, example.com
// the default, and galerie's deployment done.
func domainsFixture(t *testing.T) *secretsFixture {
	t.Helper()
	f := newSecretsFixture(t)
	saveSettings(t, f, map[string]any{"cloudflare.zones": []map[string]string{
		{"id": "0123456789abcdef0123456789abcdef", "name": "example.net"}, {"id": "fedcba9876543210fedcba9876543210", "name": "example.com"}}})
	secondDeployment(t, f)
	return f
}

func overrides(t *testing.T, f *secretsFixture) []string {
	t.Helper()
	d, err := f.svc.App(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	return d.Domains
}

func TestDomainsSectionShowsPlanBeforeChange(t *testing.T) {
	f := domainsFixture(t)
	page := getPage(t, f, "/apps/galerie/domains")
	for _, want := range []string{"caddy", "galerie.example.net", `<option value="example.net"`,
		`<option value="example.com" selected`, `action="/apps/galerie/domains/preview"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Domains section lacks %q", want)
		}
	}
	if strings.Contains(page, "overridden in dashboard") {
		t.Error("an override is shown before any")
	}

	// The preview: the plan, and nothing changed.
	before := f.auditCount(t)
	res, b := f.hxPost(t, "/apps/galerie/domains/preview", url.Values{"service": {"caddy"}, "name": {"live"}, "zone": {"example.net"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, b)
	}
	plan, err := f.svc.PlanDomainChange(context.Background(), api.OwnerActor(fixtureOrg, "test"), "galerie", "caddy", "live.example.net")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"galerie.example.net", "live.example.net", "example.net", htmlEsc(plan.Gap),
		`name="confirm"`, `action="/apps/galerie/domains"`, `name="host" value="live.example.net"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	// Cloudflare is off: there is no old record to keep or delete.
	if strings.Contains(b, `name="delete_old"`) || plan.OldRecordKept {
		t.Errorf("Cloudflare off, yet the preview offers the old record (plan %+v)", plan)
	}
	if got := overrides(t, f); len(got) != 1 || got[0] != "galerie.example.net" {
		t.Errorf("a preview changed the domains: %v", got)
	}
	if n := f.auditCount(t) - before; n != 0 {
		t.Errorf("a preview wrote %d audit entries", n)
	}

	// Applying without the confirmation changes nothing.
	res, b = f.hxPost(t, "/apps/galerie/domains", url.Values{"service": {"caddy"}, "host": {"live.example.net"}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#domains-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("unconfirmed: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	if got := overrides(t, f); got[0] != "galerie.example.net" {
		t.Errorf("an unconfirmed change applied: %v", got)
	}

	// Confirmed: the override is stored and the app redeployed.
	res, b = f.hxPost(t, "/apps/galerie/domains", url.Values{"service": {"caddy"}, "host": {"live.example.net"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, b)
	}
	if got := overrides(t, f); len(got) != 1 || got[0] != "live.example.net" {
		t.Errorf("domains after the change: %v", got)
	}
	ds, _ := f.svc.Deployments(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	for _, want := range []string{`id="domains-panel"`, ds[0].ID, "overridden in dashboard", "live.example.net"} {
		if !strings.Contains(b, want) {
			t.Errorf("the answer lacks %q", want)
		}
	}
	if strings.Contains(b, "is kept: delete the old record") {
		t.Error("Cloudflare off, yet the answer says the old record is kept")
	}
	if es := f.auditOf(t, "override.set"); len(es) != 1 || es[0].Source != api.SourceUI {
		t.Errorf("override.set audit = %+v", es)
	}
	// The Settings section marks the override next to the file's value.
	if s := getPage(t, f, "/apps/galerie/settings"); !strings.Contains(s, "overridden in dashboard") || !strings.Contains(s, "live.example.net") {
		t.Error("the Settings section does not mark the override")
	}

	// Reset to the file: confirmation needed too.
	res, _ = f.hxPost(t, "/apps/galerie/domains/reset", url.Values{"service": {"caddy"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unconfirmed reset: %d", res.StatusCode)
	}
	res, b = f.hxPost(t, "/apps/galerie/domains/reset", url.Values{"service": {"caddy"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d %s", res.StatusCode, b)
	}
	if got := overrides(t, f); len(got) != 1 || got[0] != "galerie.example.net" {
		t.Errorf("domains after the reset: %v", got)
	}
	if strings.Contains(b, "overridden in dashboard") {
		t.Error("the override is still shown after the reset")
	}

	// Without scripts the preview is the whole page with the plan.
	res = f.post(t, "/apps/galerie/domains/preview", url.Values{"service": {"caddy"}, "name": {"www"}, "zone": {"example.com"}})
	pb := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(pb, "<html") || !strings.Contains(pb, "www.example.com") || !strings.Contains(pb, `name="confirm"`) {
		t.Errorf("plain preview: %d", res.StatusCode)
	}
	// A refused host is the banner, nothing stored.
	res, b = f.hxPost(t, "/apps/galerie/domains/preview", url.Values{"service": {"caddy"}, "name": {"Bad Name"}, "zone": {"example.com"}})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "banner-err") {
		t.Errorf("bad host: %d %s", res.StatusCode, b)
	}
}

// htmlEsc is s as templ escapes text.
func htmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(s)
}

// deployCF is a registrarFake that also lets deploys publish: a tunnel,
// its routes and CNAMEs succeed without recording anything.
type deployCF struct{ *registrarFake }

func (deployCF) EnsureTunnel(_ context.Context, name string) (string, string, error) {
	return "tun-" + name, "tunnel-t0ken-for-ui-tests", nil
}
func (deployCF) PutTunnelIngress(context.Context, string, []string, string) error { return nil }
func (deployCF) EnsureCNAME(context.Context, string, string, string) error        { return nil }

// domainsCFFixture is domainsFixture with Cloudflare on: galerie's host
// has a record SheerGlass manages (r-galerie) in example.net.
func domainsCFFixture(t *testing.T) (*secretsFixture, *registrarFake) {
	t.Helper()
	reg := &registrarFake{check: ingress.TokenCheck{Active: true}, records: map[string][]ingress.Record{pickZoneA: {
		{ID: "r-galerie", ZoneID: pickZoneA, Name: "galerie.example.net", Type: "CNAME", Content: "tun.cfargotunnel.com",
			Comment: ingress.ManagedComment, Managed: true},
	}}}
	f := newSecretsFixtureWith(t, nil, deployCF{reg}, map[string]any{"cloudflare.zones": []map[string]string{
		{"id": pickZoneA, "name": "example.net"}, {"id": pickZoneB, "name": "example.com"}}})
	secondDeployment(t, f)
	return f, reg
}

func TestDomainsMoveCanDeleteTheOldRecord(t *testing.T) {
	f, reg := domainsCFFixture(t)
	res, b := f.hxPost(t, "/apps/galerie/domains/preview", url.Values{"service": {"caddy"}, "name": {"live"}, "zone": {"example.net"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, b)
	}
	box := regexp.MustCompile(`<input[^>]*name="delete_old"[^>]*>`).FindString(b)
	if box == "" || strings.Contains(box, "checked") || !strings.Contains(b, "Also delete the old DNS record (galerie.example.net)") {
		t.Errorf("the preview's delete box = %q", box)
	}
	res, b = f.hxPost(t, "/apps/galerie/domains", url.Values{"service": {"caddy"}, "host": {"live.example.net"},
		"confirm": {"yes"}, "delete_old": {"yes"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, b)
	}
	if reg.deleted == nil || reg.deleted[0] != pickZoneA+"/r-galerie" {
		t.Errorf("deleted = %v", reg.deleted)
	}
	if !strings.Contains(b, "The DNS record of galerie.example.net was deleted") || strings.Contains(b, "is kept: delete the old record") {
		t.Errorf("the answer: %s", b)
	}
	if es := f.auditOf(t, "dns.delete"); len(es) != 1 || es[0].Data["outcome"] != "done" || es[0].Source != api.SourceUI {
		t.Errorf("dns.delete audit = %+v", es)
	}
}

func TestDomainsMoveKeepsTheOldRecordUnticked(t *testing.T) {
	f, reg := domainsCFFixture(t)
	res, b := f.hxPost(t, "/apps/galerie/domains", url.Values{"service": {"caddy"}, "host": {"live.example.net"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, b)
	}
	if len(reg.deleted) != 0 || len(f.auditOf(t, "dns.delete")) != 0 {
		t.Errorf("deleted = %v", reg.deleted)
	}
	if !strings.Contains(b, `href="/dns"`) || !strings.Contains(b, "is kept: delete the old record") {
		t.Errorf("the answer lacks the DNS page link: %s", b)
	}
}

// A move onto a host with a record SheerGlass does not manage is refused
// at the preview, and nothing changes.
func TestDomainsPreviewRefusesAHostWithAnUntaggedRecord(t *testing.T) {
	f, reg := domainsCFFixture(t)
	reg.mu.Lock()
	reg.records[pickZoneA] = append(reg.records[pickZoneA], ingress.Record{ID: "r-hand", ZoneID: pickZoneA, Name: "live.example.net", Type: "A", Content: "192.0.2.1"})
	reg.mu.Unlock()
	res, b := f.hxPost(t, "/apps/galerie/domains/preview", url.Values{"service": {"caddy"}, "name": {"live"}, "zone": {"example.net"}})
	if res.StatusCode != http.StatusConflict || !strings.Contains(b, "not managed by SheerGlass") {
		t.Errorf("preview: %d %s", res.StatusCode, b)
	}
	res, _ = f.hxPost(t, "/apps/galerie/domains", url.Values{"service": {"caddy"}, "host": {"live.example.net"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("apply: %d", res.StatusCode)
	}
	if got := overrides(t, f); got[0] != "galerie.example.net" {
		t.Errorf("domains = %v", got)
	}
}
