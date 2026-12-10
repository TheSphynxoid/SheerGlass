package ui

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// newFreshFixture is a signed-in UI over a service that stores settings,
// with nothing set: a fresh install.
func newFreshFixture(t *testing.T) *secretsFixture {
	t.Helper()
	f := newUIFixtureWith(t, func(o *api.Options) {
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store))
		o.SettingsStore = ss
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
	})
	f.signIn(t)
	return &secretsFixture{uiFixture: f, secretValues: map[string]string{}}
}

// listed are the checklist's item ids in the page's order (the main list,
// then the folded dismissed ones, which are marked apart).
func listed(page string) (open, dismissed []string) {
	ids := func(attr string) []string {
		var out []string
		for rest := page; ; {
			i := strings.Index(rest, attr+`="`)
			if i < 0 {
				return out
			}
			rest = rest[i+len(attr)+2:]
			out = append(out, rest[:strings.Index(rest, `"`)])
		}
	}
	return ids("data-checklist"), ids("data-checklist-dismissed")
}

func settingsChanges(t *testing.T, f *uiFixture) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{Action: "settings.change"})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestChecklistFreshInstall(t *testing.T) {
	f := newFreshFixture(t)
	b := getPage(t, f, "/")
	open, dismissed := listed(b)
	if want := settings.ChecklistIDs; strings.Join(open, ",") != strings.Join(want, ",") {
		t.Errorf("items = %v, want %v", open, want)
	}
	if len(dismissed) != 0 {
		t.Errorf("dismissed = %v", dismissed)
	}
	if strings.Count(b, "To do") != 7 {
		t.Errorf("%d open items, want 7", strings.Count(b, "To do"))
	}
	if strings.Contains(b, "/checklist/domain-registry/dismiss") {
		t.Error("the domain and registry item has a dismiss action")
	}
	for _, id := range settings.ChecklistIDs[1:] {
		if !strings.Contains(b, "/checklist/"+id+"/dismiss") {
			t.Errorf("%s has no dismiss action", id)
		}
	}
	for _, s := range []string{`href="/settings/general"`, `href="/backups"`, `href="/nodes"`, `href="/apps"`,
		"/recovery-key/confirm", `hx-post="/checklist/telemetry/dismiss"`, `name="csrf"`, "Deploys are refused until both are set"} {
		if !strings.Contains(b, s) {
			t.Errorf("the checklist lacks %q", s)
		}
	}
}

func TestChecklistAllDone(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	node, id := overviewNode(t, f)
	ctx := context.Background()
	if err := node.Report(ctx, id, api.Report{RegistryHosts: []string{"ghcr.io"}}); err != nil {
		t.Fatal(err)
	}
	vals, _ := fakeMetrics(t)
	saveSettings(t, f, vals) // telemetry
	saveSettings(t, f, map[string]any{"cloudflare.account_id": strings.Repeat("a", 32), "cloudflare.zones": []config.ZoneConf{{ID: strings.Repeat("b", 32), Name: "example.com"}}})
	saveSettings(t, f, map[string]any{"cloudflare.enabled": true})
	saveSettings(t, f, map[string]any{"backup.self_target": "b2"})
	if err := f.svc.ConfirmRecoveryKey(ctx, api.OwnerActor(fixtureOrg, api.SourceUI)); err != nil {
		t.Fatal(err)
	}
	// The deploy waits for its node's report; a finished one is what counts.
	if err := allApps(f.st, fixtureOrg).PutDeployment(ctx, store.Deployment{ID: "done-1", OrgID: fixtureOrg, App: "galerie",
		State: api.DeployDone, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	items, err := f.svc.Checklist(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if !it.Done {
			t.Errorf("%s is not done", it.ID)
		}
	}
	b := getPage(t, f, "/")
	if strings.Contains(b, `class="panel checklist"`) || strings.Contains(b, "data-checklist") {
		t.Error("the checklist shows with every item done")
	}
}

func TestDismissIsSettingAndAudited(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	before := len(settingsChanges(t, f.uiFixture))
	res := f.post(t, "/checklist/telemetry/dismiss", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("dismiss: status %d to %q, want 303 to /", res.StatusCode, res.Header.Get("Location"))
	}
	es := settingsChanges(t, f.uiFixture)
	if len(es) != before+1 {
		t.Fatalf("%d settings.change entries, want %d", len(es), before+1)
	}
	if e := es[len(es)-1]; e.Source != audit.SourceUI || !strings.Contains(fmt.Sprint(e.Data["changes"]), "ui.checklist.dismissed") {
		t.Errorf("entry = %+v, want source ui and ui.checklist.dismissed", e)
	}
	snap, err := f.svc.Checklist(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range snap {
		if it.Dismissed != (it.ID == "telemetry") {
			t.Errorf("%s dismissed = %v", it.ID, it.Dismissed)
		}
	}
	open, dismissed := listed(getPage(t, f, "/"))
	if strings.Contains(strings.Join(open, ","), "telemetry") || strings.Join(dismissed, ",") != "telemetry" {
		t.Errorf("after dismiss: items %v, dismissed %v", open, dismissed)
	}

	// Restore puts it back; htmx gets the Overview fragment.
	res = f.postForm(t, f.client, "/checklist/telemetry/restore", f.origin(), nil,
		map[string]string{"HX-Request": "true", "X-CSRF-Token": csrfOf(f)})
	frag := body(t, res)
	if res.StatusCode != http.StatusOK || strings.Contains(frag, "<html") || !strings.Contains(frag, `id="checklist-slot"`) {
		t.Fatalf("htmx restore: status %d, body %.200s", res.StatusCode, frag)
	}
	open, dismissed = listed(frag)
	if !strings.Contains(strings.Join(open, ","), "telemetry") || len(dismissed) != 0 {
		t.Errorf("after restore: items %v, dismissed %v", open, dismissed)
	}
}

func TestDismissDomainRefused(t *testing.T) {
	f := newFreshFixture(t)
	before := len(settingsChanges(t, f.uiFixture))
	res := f.post(t, "/checklist/domain-registry/dismiss", nil)
	b := body(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", res.StatusCode)
	}
	if !strings.Contains(b, "cannot be dismissed") || !strings.Contains(b, "banner-err") || !strings.Contains(b, "Refused") {
		t.Errorf("no error line naming the refusal: %.300s", b)
	}
	if n := len(settingsChanges(t, f.uiFixture)); n != before {
		t.Errorf("%d settings saved, want none", n-before)
	}
	// htmx: the error answer names where to swap it.
	res = f.postForm(t, f.client, "/checklist/domain-registry/dismiss", f.origin(), nil,
		map[string]string{"HX-Request": "true", "X-CSRF-Token": csrfOf(f)})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#overview-notice" || !strings.Contains(body(t, res), "banner-err") {
		t.Errorf("htmx refusal: status %d, retarget %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
}

func TestRestoreNotDismissedIsHarmless(t *testing.T) {
	f := newFreshFixture(t)
	if res := f.post(t, "/checklist/telemetry/restore", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("status %d, want 303", res.StatusCode)
	}
	items, err := f.svc.Checklist(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Dismissed {
			t.Errorf("%s dismissed", it.ID)
		}
	}
	if n := len(settingsChanges(t, f.uiFixture)); n != 0 {
		t.Errorf("a no-op restore wrote %d settings.change entries", n)
	}
}

func TestDismissUnknownItem(t *testing.T) {
	f := newFreshFixture(t)
	for _, act := range []string{"dismiss", "restore"} {
		if res := f.post(t, "/checklist/no-such-item/"+act, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s of an unknown item: status %d, want 404", act, res.StatusCode)
		}
	}
	if n := len(settingsChanges(t, f.uiFixture)); n != 0 {
		t.Errorf("%d settings saved", n)
	}
}

func TestDismissedOffboxStillWarns(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	if res := f.post(t, "/checklist/offbox-backup/dismiss", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("dismiss: status %d", res.StatusCode)
	}
	b := getPage(t, f, "/")
	open, dismissed := listed(b)
	if strings.Contains(strings.Join(open, ","), "offbox-backup") || strings.Join(dismissed, ",") != "offbox-backup" {
		t.Errorf("items %v, dismissed %v", open, dismissed)
	}
	if bannerOf(b, "banner-warn", backup.NoSelfBackup) == "" {
		t.Error("the self-backup warning is gone with its checklist item")
	}
}

func TestConfirmRecoveryFromOverview(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	b := getPage(t, f, "/")
	if !strings.Contains(b, `action="/recovery-key/confirm"`) {
		t.Fatal("no confirm button before confirming")
	}
	if bannerOf(b, "banner-warn", "Recovery key not confirmed") != "" {
		t.Error("the recovery key warning shows beside its open checklist item")
	}
	res := f.post(t, "/recovery-key/confirm", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("confirm: status %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	b = getPage(t, f, "/")
	if strings.Contains(b, "Recovery key not confirmed") || strings.Contains(b, `action="/recovery-key/confirm"`) {
		t.Error("the warning or the button is still there")
	}
	// Idempotent: confirming again succeeds and writes no second entry.
	if res := f.post(t, "/recovery-key/confirm", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("second confirm: status %d", res.StatusCode)
	}
	es, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{Action: settings.ActionRecoveryKeyConfirm})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Source != audit.SourceUI {
		t.Errorf("recovery key confirm entries = %+v, want one from ui", es)
	}
}

// csrfOf is the signed-in session's CSRF token.
func csrfOf(f *secretsFixture) string { return f.uiFixture.csrf() }
