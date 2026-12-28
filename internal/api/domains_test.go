package api

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// cfFixture is a fixture with a fake Cloudflare and galerie deployed.
func cfFixture(t *testing.T) (*fixture, *fakeCloudflare) {
	t.Helper()
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	return f, cf
}

func ownerActor() Actor { return Actor{Org: org, Name: "owner"} }

func galerieOn(t *testing.T, host string) string {
	t.Helper()
	return strings.Replace(galerieSpec(t), "domain: galerie.example.net", "domain: "+host, 1)
}

func TestOverrideForAServiceWithoutExposeIsRefused(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	deps, _ := allApps(f.st, org).Deployments(ctx, "galerie")
	_, err := f.srv.Service().SetDomain(ctx, ownerActor(), "galerie", "api", "api.example.net", false)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "expose") {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.srv.Service().SetDomain(ctx, ownerActor(), "galerie", "nope", "x.example.net", false); kindOf(err) != KindInvalid {
		t.Errorf("unknown service err = %v", err)
	}
	// "Live.example.net" is no longer bad: a host is taken in one form,
	// lowercase without a trailing dot (hostname.Canonical).
	for _, bad := range []string{"live..example.net", "-x.example.net", "nodot", "x.example.net/a", ""} {
		if _, err := f.srv.Service().SetDomain(ctx, ownerActor(), "galerie", "caddy", bad, false); kindOf(err) != KindInvalid {
			t.Errorf("host %q: err = %v", bad, err)
		}
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
	if after, _ := allApps(f.st, org).Deployments(ctx, "galerie"); len(after) != len(deps) {
		t.Errorf("deployments %d -> %d", len(deps), len(after))
	}
	if _, ok := findEntry(f.auditActions(t), "override.set"); ok {
		t.Error("override.set audited")
	}
}

func TestOverrideHostOutsideManagedZonesIsRefused(t *testing.T) {
	f, cf := cfFixture(t)
	ctx := context.Background()
	_, err := f.srv.Service().SetDomain(ctx, ownerActor(), "galerie", "caddy", "live.other.org", false)
	if kindOf(err) != KindInvalid {
		t.Fatalf("err = %v", err)
	}
	for _, s := range []string{"live.other.org", "example.net", "example.com"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q lacks %q", err, s)
		}
	}
	if _, err := f.srv.Service().PlanDomainChange(ctx, OwnerActor(org, "test"), "galerie", "caddy", "live.other.org"); kindOf(err) != KindInvalid {
		t.Errorf("plan err = %v", err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
	if _, ok := cf.cnames["live.other.org"]; ok {
		t.Error("cname written")
	}
}

func TestSetDomainNeedsADeployment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	// A spec stored without a deployment (as an import does).
	if _, err := allApps(f.st, org).PutSpec(ctx, "galerie", []byte(galerieSpec(t))); err != nil {
		t.Fatal(err)
	}
	_, err := f.srv.Service().SetDomain(ctx, ownerActor(), "galerie", "caddy", "live.example.net", false)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "never been deployed") {
		t.Fatalf("err = %v", err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
}

func TestSetDomainPlansThenRedeploysTheCurrentImages(t *testing.T) {
	f, cf := cfFixture(t)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := allApps(f.st, org).DeploymentsLimit(ctx, "galerie", 1)
	plan, err := f.owner.PlanDomain(ctx, "galerie", "caddy", "live.example.net")
	if err != nil {
		t.Fatal(err)
	}
	want := DomainPlan{From: "galerie.example.net", To: "live.example.net", ZoneFrom: "example.net", ZoneTo: "example.net", OldRecordKept: true}
	if plan.Gap == "" || !strings.Contains(plan.Gap, "galerie.example.net") || !strings.Contains(plan.Gap, "current images") {
		t.Errorf("gap = %q", plan.Gap)
	}
	plan.Gap = ""
	if *plan != want {
		t.Errorf("plan = %+v", *plan)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Fatalf("the plan stored overrides %+v", o)
	}

	// Another app's domain is refused before anything is stored.
	_, err = f.owner.SetDomain(ctx, "galerie", "caddy", "shop.example.test", false)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "shop") {
		t.Errorf("err = %v", err)
	}

	res, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q", res.Warnings)
	}
	d, err := allApps(f.st, org).Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	for svc, img := range galerieImages {
		if d.Images[svc] != img {
			t.Errorf("image of %s = %s, want %s", svc, d.Images[svc], img)
		}
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"live.example.net", "shop.example.test"}) {
		t.Errorf("tunnel hosts = %v", got)
	}
	if cf.cnames["live.example.net"] == "" {
		t.Errorf("cnames = %v", cf.cnames)
	}
	set := auditActions(t, f, "override.set")
	if len(set) != 1 || set[0].Target != "galerie/caddy.expose.domain" || set[0].Data["value"] != "live.example.net" {
		t.Errorf("override.set = %+v", set)
	}
	var start *AuditEntry
	for _, e := range auditActions(t, f, "deploy.start") {
		if e.Data["deployment"] == res.DeploymentID {
			start = &e
		}
	}
	if start == nil || start.Data["redeploy_of"] != before[0].ID {
		t.Errorf("deploy.start = %+v", start)
	}
	// The env view and app summary follow the override.
	if apps, err := f.owner.Apps(ctx); err != nil || !slices.ContainsFunc(apps, func(a AppSummary) bool {
		return a.Name == "galerie" && slices.Equal(a.Domains, []string{"live.example.net"})
	}) {
		t.Errorf("apps = %+v, %v", apps, err)
	}
	// The app's detail tells the override from the file's domain.
	if det, err := f.srv.Service().App(ctx, OwnerActor(org, SourceCLI), "galerie"); err != nil || !reflect.DeepEqual(undigestedExposed(det.Exposed), []ExposedDomain{
		{Service: "caddy", Domain: "live.example.net", FileDomain: "galerie.example.net", Overridden: true, Access: everybodyOn("caddy", "live.example.net")}}) {
		t.Errorf("exposed = %+v, %v", det.Exposed, err)
	}

	// Reset goes back to the file's domain.
	plan, err = f.owner.PlanDomain(ctx, "galerie", "caddy", "")
	if err != nil || plan.From != "live.example.net" || plan.To != "galerie.example.net" {
		t.Fatalf("reset plan = %+v, %v", plan, err)
	}
	if _, err := f.owner.ResetDomain(ctx, "galerie", "caddy", false); err != nil {
		t.Fatal(err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides after reset = %+v", o)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"galerie.example.net", "shop.example.test"}) {
		t.Errorf("tunnel hosts after reset = %v", got)
	}
	if es := auditActions(t, f, "override.reset"); len(es) != 1 || es[0].Target != "galerie/caddy.expose.domain" {
		t.Errorf("override.reset = %+v", es)
	}
	if det, err := f.srv.Service().App(ctx, OwnerActor(org, SourceCLI), "galerie"); err != nil || !reflect.DeepEqual(undigestedExposed(det.Exposed), []ExposedDomain{
		{Service: "caddy", Domain: "galerie.example.net", FileDomain: "galerie.example.net", Access: everybodyOn("caddy", "galerie.example.net")}}) {
		t.Errorf("exposed after reset = %+v, %v", det.Exposed, err)
	}
	_, err = f.owner.ResetDomain(ctx, "galerie", "caddy", false)
	wantStatus(t, err, http.StatusNotFound)
}

// A redeploy that is refused puts the previous override back.
func TestSetDomainRevertsWhenTheRedeployIsRefused(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	if _, err := f.owner.SetDomain(ctx, "galerie", "caddy", "one.example.net", false); err != nil {
		t.Fatal(err)
	}
	hook := func() { mustSaveSettings(t, f, map[string]any{"ingress.node": "edge"}, false) }
	f.srv.Service().beforeDeployTx.Store(&hook)
	_, err := f.owner.SetDomain(ctx, "galerie", "caddy", "two.example.net", false)
	if err == nil {
		t.Fatal("set succeeded")
	}
	o, _ := allApps(f.st, org).Overrides(ctx, "galerie")
	if len(o) != 1 || o[0].Value != "one.example.net" {
		t.Errorf("overrides = %+v", o)
	}
	es := auditActions(t, f, "override.set")
	if len(es) != 3 || es[2].Data["reverted"] != true || es[2].Data["value"] != "one.example.net" {
		t.Errorf("override.set = %+v", es)
	}
}

func TestDeployKeepsTheOverrideAndWarnsWhenTheFileChanged(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieOn(t, "a.example.net"), galerieImages); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.SetDomain(ctx, "galerie", "caddy", "c.example.net", false); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.DeployResult(ctx, "galerie", galerieOn(t, "b.example.net"), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	w := "caddy.expose.domain is overridden in the dashboard (c.example.net); the file now says b.example.net"
	if !slices.Contains(res.Warnings, w) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"c.example.net"}) {
		t.Errorf("tunnel hosts = %v", got)
	}
	if _, ok := cf.cnames["b.example.net"]; ok {
		t.Errorf("the file's domain was published: %v", cf.cnames)
	}
	// The same file again: no warning.
	res, err = f.owner.DeployResult(ctx, "galerie", galerieOn(t, "b.example.net"), galerieImages)
	if err != nil || len(res.Warnings) != 0 {
		t.Errorf("second deploy: warnings %q, err %v", res.Warnings, err)
	}
}

func TestStaleOverrideFailsTheDeploy(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	if _, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false); err != nil {
		t.Fatal(err)
	}
	noExpose := strings.Replace(galerieSpec(t), "    expose:\n      port: 80\n      domain: galerie.example.net\n", "", 1)
	if noExpose == galerieSpec(t) {
		t.Fatal("expose not removed")
	}
	_, err := f.owner.Deploy(ctx, "galerie", noExpose, galerieImages)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "caddy.expose.domain") || !strings.Contains(err.Error(), "sheerglass domain reset") {
		t.Errorf("err = %v", err)
	}
}

func TestEffectiveAppCopies(t *testing.T) {
	a, err := spec.Parse([]byte(galerieSpec(t)))
	if err != nil {
		t.Fatal(err)
	}
	eff, err := effectiveApp(a, []store.Override{{Path: "caddy.expose.domain", Value: "x.example.net"}, {Path: "api.env.X", Value: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if eff.Services["caddy"].Expose.Domain != "x.example.net" || a.Services["caddy"].Expose.Domain != "galerie.example.net" {
		t.Errorf("effective %q, original %q", eff.Services["caddy"].Expose.Domain, a.Services["caddy"].Expose.Domain)
	}
	if _, err := effectiveApp(a, []store.Override{{Path: "gone.expose.domain", Value: "x.example.net"}}); err == nil {
		t.Error("override of an unknown service accepted")
	}
}

// refusedUnchanged checks that a refused domain change stored nothing and
// redeployed nothing.
func refusedUnchanged(t *testing.T, f *fixture, deps int) {
	t.Helper()
	ctx := context.Background()
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
	if after, _ := allApps(f.st, org).Deployments(ctx, "galerie"); len(after) != deps {
		t.Errorf("deployments %d -> %d", deps, len(after))
	}
	if es := auditActions(t, f, "override.set"); len(es) != 0 {
		t.Errorf("override.set = %+v", es)
	}
}

// A move onto a host that already has a record SheerGlass does not manage
// is refused before anything is stored: the redeploy would take the route
// off the old host and EnsureCNAME could not point the new one at the
// tunnel.
func TestSetDomainRefusesATargetWithAnUntaggedRecord(t *testing.T) {
	f, cf := cfFixture(t)
	ctx := context.Background()
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "r-hand", ZoneID: zoneIDGalerie, Name: "live.example.net", Type: "A", Content: "192.0.2.1"},
	}}
	deps, _ := allApps(f.st, org).Deployments(ctx, "galerie")
	_, err := f.srv.Service().PlanDomainChange(ctx, OwnerActor(org, "test"), "galerie", "caddy", "live.example.net")
	if kindOf(err) != KindConflict || !strings.Contains(err.Error(), "live.example.net") || !strings.Contains(err.Error(), "not managed by SheerGlass") {
		t.Errorf("plan err = %v", err)
	}
	_, err = f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false)
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "Cloudflare dashboard") {
		t.Errorf("err = %v", err)
	}
	refusedUnchanged(t, f, len(deps))
	if !slices.Contains(cf.hostCalls, zoneIDGalerie+"/live.example.net") {
		t.Errorf("host look-ups = %v", cf.hostCalls)
	}
	if _, ok := cf.cnames["live.example.net"]; ok {
		t.Error("cname written")
	}
}

// A tagged record on the new host is SheerGlass's: EnsureCNAME updates it.
func TestSetDomainAllowsATargetWithATaggedRecord(t *testing.T) {
	f, cf := cfFixture(t)
	ctx := context.Background()
	cf.records = map[string][]ingress.Record{zoneIDGalerie: {
		{ID: "r-live", ZoneID: zoneIDGalerie, Name: "live.example.net", Type: "CNAME", Content: "old.cfargotunnel.com",
			Comment: ingress.ManagedComment, Managed: true},
	}}
	if _, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false); err != nil {
		t.Fatal(err)
	}
	if cf.cnames["live.example.net"] == "" {
		t.Errorf("cnames = %v", cf.cnames)
	}
}

// The new host's records cannot be looked up: the change fails closed.
func TestSetDomainRefusesWhenTheTargetCannotBeChecked(t *testing.T) {
	f, cf := cfFixture(t)
	ctx := context.Background()
	cf.hostErr = errors.New("cloudflare: GET dns_records: HTTP 500: boom")
	deps, _ := allApps(f.st, org).Deployments(ctx, "galerie")
	if _, err := f.srv.Service().PlanDomainChange(ctx, OwnerActor(org, "test"), "galerie", "caddy", "live.example.net"); kindOf(err) != KindUnavailable {
		t.Errorf("plan err = %v", err)
	}
	_, err := f.srv.Service().SetDomain(ctx, ownerActor(), "galerie", "caddy", "live.example.net", false)
	if kindOf(err) != KindUnavailable || !strings.Contains(err.Error(), "not changed") {
		t.Fatalf("err = %v", err)
	}
	refusedUnchanged(t, f, len(deps))
}

// With Cloudflare off there is no record to check, keep or delete.
func TestPlanWithCloudflareOffKeepsNoRecord(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	plan, err := f.owner.PlanDomain(ctx, "galerie", "caddy", "live.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if plan.OldRecordKept || plan.OldRecordManaged || strings.Contains(plan.Gap, "DNS record is kept") {
		t.Errorf("plan = %+v", *plan)
	}
}

// A host outside every managed zone (its zone was dropped since the deploy)
// has no record SheerGlass could keep or delete, and none is looked up.
func TestPlanFromOutsideTheZonesKeepsNoRecord(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"cloudflare.zones": []config.ZoneConf{
		{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}}}, false)
	plan, err := f.owner.PlanDomain(ctx, "galerie", "caddy", "live.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if plan.From != "galerie.example.net" || plan.OldRecordKept || plan.OldRecordManaged || strings.Contains(plan.Gap, "DNS record is kept") {
		t.Errorf("plan = %+v", *plan)
	}
	if slices.Contains(cf.hostCalls, zoneIDGalerie+"/galerie.example.net") {
		t.Errorf("looked up a host outside the managed zones: %v", cf.hostCalls)
	}
}

func TestSetDomainDeletesTheOldRecordWhenAsked(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	plan, err := f.owner.PlanDomain(ctx, "galerie", "caddy", "live.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if !plan.OldRecordKept || !plan.OldRecordManaged {
		t.Fatalf("plan = %+v", *plan)
	}
	res, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OldRecordDeleted || len(res.Warnings) != 0 {
		t.Errorf("res = %+v", *res)
	}
	if !slices.Equal(cf.deleted, []string{zoneIDGalerie + "/r-galerie"}) {
		t.Errorf("deleted = %v", cf.deleted)
	}
	es := auditActions(t, f, "dns.delete")
	if len(es) != 1 || es[0].Target != "galerie.example.net" || es[0].Data["outcome"] != "done" || es[0].Actor != "owner" {
		t.Errorf("dns.delete = %+v", es)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 1 || o[0].Value != "live.example.net" {
		t.Errorf("overrides = %+v", o)
	}
}

func TestSetDomainKeepsTheOldRecordByDefault(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	res, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.OldRecordDeleted || len(cf.deleted) != 0 || len(auditActions(t, f, "dns.delete")) != 0 {
		t.Errorf("res %+v, deleted %v", *res, cf.deleted)
	}
}

// The old record cannot be deleted (another app's spec names its host):
// a warning, and the domain change stands.
func TestSetDomainOldRecordRefusalIsAWarning(t *testing.T) {
	f, cf := dnsFixture(t)
	ctx := context.Background()
	other := strings.Replace(galerieSpec(t), "name: galerie", "name: other", 1)
	if _, err := allApps(f.st, org).PutSpec(ctx, "other", []byte(other)); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.OldRecordDeleted || len(cf.deleted) != 0 {
		t.Errorf("res %+v, deleted %v", *res, cf.deleted)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "was not deleted") || !strings.Contains(res.Warnings[0], "other") ||
		!strings.Contains(res.Warnings[0], "stands") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 1 || o[0].Value != "live.example.net" {
		t.Errorf("overrides = %+v", o)
	}
	if es := auditActions(t, f, "dns.delete"); len(es) != 1 || es[0].Data["outcome"] != "refused" {
		t.Errorf("dns.delete = %+v", es)
	}
}

// Resetting to a file with no domain still takes the old host's route out
// of the tunnel.
func TestResetToAFileWithoutADomainRemovesTheRoute(t *testing.T) {
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieOn(t, ""), galerieImages); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false); err != nil {
		t.Fatal(err)
	}
	if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"live.example.net"}) {
		t.Fatalf("tunnel hosts = %v", got)
	}
	if _, err := f.owner.ResetDomain(ctx, "galerie", "caddy", false); err != nil {
		t.Fatal(err)
	}
	if got := cf.ingress["tun-sheerglass-box"]; len(got) != 0 {
		t.Errorf("tunnel hosts after the reset = %v", got)
	}
}

// A refused redeploy with no previous override removes the new one.
func TestSetDomainRevertsToNoOverride(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	hook := func() { mustSaveSettings(t, f, map[string]any{"ingress.node": "edge"}, false) }
	f.srv.Service().beforeDeployTx.Store(&hook)
	a := Actor{Org: org, Name: "owner", Account: "acc", Access: testAccess(org, "acc", RoleOwner)}
	if _, err := f.srv.Service().SetDomain(ctx, a, "galerie", "caddy", "two.example.net", false); err == nil {
		t.Fatal("set succeeded")
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
	set := auditActions(t, f, "override.set")
	if len(set) != 1 || set[0].Data["value"] != "two.example.net" {
		t.Errorf("override.set = %+v", set)
	}
	reset := auditActions(t, f, "override.reset")
	if len(reset) != 1 || reset[0].Data["reverted"] != true || reset[0].Target != "galerie/caddy.expose.domain" {
		t.Errorf("override.reset = %+v", reset)
	}
}

// A redeploy refused because its caller went away still has its override
// put back: a change given up half-way leaves nothing behind.
func TestSetDomainRevertsWhenTheCallerLeaves(t *testing.T) {
	f, _ := cfFixture(t)
	if _, err := f.owner.SetDomain(context.Background(), "galerie", "caddy", "one.example.net", false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hook := func() { cancel() }
	f.srv.Service().beforeDeployTx.Store(&hook)
	defer f.srv.Service().beforeDeployTx.Store(nil)
	a := Actor{Org: org, Name: "owner", Account: "acc", Access: testAccess(org, "acc", RoleOwner)}
	if _, err := f.srv.Service().SetDomain(ctx, a, "galerie", "caddy", "two.example.net", false); err == nil {
		t.Fatal("set succeeded")
	}
	o, _ := allApps(f.st, org).Overrides(context.Background(), "galerie")
	if len(o) != 1 || o[0].Value != "one.example.net" {
		t.Errorf("overrides = %+v, want one.example.net back", o)
	}
}

// A domain change whose redeploy stored its deployment and failed after
// that keeps the new domain: the override is put back only when the
// deployment was not stored, so that what is stored and what is deployed
// stay the same.
func TestSetDomainKeptWhenItsDeploymentWasStored(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	if _, err := f.owner.SetDomain(ctx, "galerie", "caddy", "one.example.net", false); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	hook := func(err error) error {
		if err == nil {
			return errors.New("failed once its deployment was stored")
		}
		return err
	}
	svc.afterDomainRedeploy.Store(&hook)
	defer svc.afterDomainRedeploy.Store(nil)
	a := Actor{Org: org, Name: "owner", Account: "acc", Access: testAccess(org, "acc", RoleOwner)}
	if _, err := svc.SetDomain(ctx, a, "galerie", "caddy", "two.example.net", false); err == nil {
		t.Fatal("set succeeded")
	}
	o, _ := allApps(f.st, org).Overrides(ctx, "galerie")
	if len(o) != 1 || o[0].Value != "two.example.net" {
		t.Errorf("overrides = %+v, want two.example.net kept: its deployment was stored", o)
	}
	// A redeploy refused before anything was stored still puts it back.
	refuse := func(error) error { return errors.New("refused") }
	svc.afterDomainRedeploy.Store(&refuse)
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	before := func() { cancel() }
	svc.beforeDeployTx.Store(&before)
	defer svc.beforeDeployTx.Store(nil)
	if _, err := svc.SetDomain(cancelled, a, "galerie", "caddy", "three.example.net", false); err == nil {
		t.Fatal("set succeeded")
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 1 || o[0].Value != "two.example.net" {
		t.Errorf("overrides = %+v, want two.example.net back", o)
	}
}

// A domain change whose redeploy is refused puts the old host back only if
// no other app took it meanwhile, by the checks a new domain gets: two apps
// never claim one host, so the ingress node composes on for every app. When
// the old host was taken, the new domain stays, and the answer says so.
func TestDomainRevertNeverPutsBackATakenHost(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	var fired atomic.Bool
	takeOld := func() {
		if fired.Swap(true) {
			return
		}
		// While galerie moves to two.example.net, its old host looks free.
		deployAs(t, f, org, "shop", exposedSpec("shop", "galerie.example.net"), nil)
		cancel()
	}
	svc.beforeDeployTx.Store(&takeOld)
	defer svc.beforeDeployTx.Store(nil)
	a := Actor{Org: org, Name: "owner", Account: "acc", Access: testAccess(org, "acc", RoleOwner)}
	_, err := svc.SetDomain(cancelled, a, "galerie", "caddy", "two.example.net", false)
	if err == nil || !strings.Contains(err.Error(), "galerie.example.net") || !strings.Contains(err.Error(), "two.example.net") {
		t.Fatalf("set = %v, want a refusal saying the domain stays two.example.net", err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 1 || o[0].Value != "two.example.net" {
		t.Errorf("overrides = %+v, want two.example.net kept: its old host is shop's now", o)
	}
	ing := f.nodeID
	routes, err := nodeRoutes(ctx, f.st, allApps(f.st, org), ing, "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, r := range routes {
		if other, ok := seen[r.route.Domain]; ok {
			t.Errorf("%s is claimed by %s and %s", r.route.Domain, other, r.app)
		}
		seen[r.route.Domain] = r.app
	}
	// The node's assignment composes: another app deploys.
	deployAs(t, f, org, "third", exposedSpec("third", "third.example.net"), nil)
}
