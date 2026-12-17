package ui

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// htmxHeaders is what htmx sends with a form post.
func htmxHeaders(f *secretsFixture) map[string]string {
	return map[string]string{"HX-Request": "true", "X-CSRF-Token": csrfOf(f)}
}

// postHTMX posts form to path the way htmx does.
func postHTMX(t *testing.T, f *secretsFixture, path string, form url.Values) *http.Response {
	t.Helper()
	return f.postForm(t, f.client, path, f.origin(), form, htmxHeaders(f))
}

// textarea is the text of the textarea named name, as the browser would
// post it back.
func textarea(t *testing.T, page, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?s)<textarea[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*>(.*?)</textarea>`)
	m := re.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no textarea %s in the page", name)
	}
	return html.UnescapeString(m[1])
}

func settingValue(t *testing.T, f *secretsFixture, key string) api.SettingView {
	t.Helper()
	v, err := f.svc.Setting(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSettingsPageGroups(t *testing.T) {
	f := newFreshFixture(t)
	first := getPage(t, f, "/settings")

	// Six groups, in the registry's order, as tabs.
	last := -1
	for _, g := range settings.Groups() {
		href := `href="/settings/` + string(g) + `"`
		i := strings.Index(first, href)
		if i < 0 {
			t.Fatalf("no tab %s", href)
		}
		if i < last {
			t.Errorf("tab %s is out of order", g)
		}
		last = i
		if !regexp.MustCompile(`>\s*` + g.Title() + `\s*<`).MatchString(first) {
			t.Errorf("the tab for %s does not read %q", g, g.Title())
		}
	}
	if !strings.Contains(first, `aria-current="page"`) {
		t.Error("no current tab")
	}

	for gi, g := range settings.Groups() {
		page := first
		if gi > 0 {
			page = getPage(t, f, "/settings/"+string(g))
		}
		for _, key := range settings.GroupKeys(g) {
			e, _ := settings.Lookup(key)
			for what, want := range map[string]string{
				"key": key, "title": html.EscapeString(e.Title), "explanation": html.EscapeString(e.Explain),
			} {
				if !strings.Contains(page, want) {
					t.Errorf("%s page lacks the %s of %s", g, what, key)
				}
			}
		}
		if n := strings.Count(page, "<dd>default</dd>"); n < len(settings.GroupKeys(g))-1 {
			t.Errorf("%s page shows %d default sources for %d keys", g, n, len(settings.GroupKeys(g)))
		}
	}
	ing := getPage(t, f, "/settings/ingress")
	for _, s := range []string{"default 18080", "Recreates the platform containers", `name="v.ingress.local_port"`, `name="csrf"`} {
		if !strings.Contains(ing, s) {
			t.Errorf("ingress page lacks %q", s)
		}
	}
	if res := f.get(t, f.client, "/settings/nonsense", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown group: status %d, want 404", res.StatusCode)
	}
	// Signed out: to the sign-in page.
	if res := f.get(t, newClient(t), "/settings", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: status %d, want 303", res.StatusCode)
	}
}

func TestSettingsPreviewShowsEffects(t *testing.T) {
	f := newSecretsFixture(t)
	before := f.auditCount(t)
	form := url.Values{"csrf": {f.csrf()}, "v.ingress.local_port": {"18081"}}
	res := postHTMX(t, f, "/settings/ingress/preview", form)
	b := body(t, res)
	if res.StatusCode != http.StatusOK || strings.Contains(b, "<html") {
		t.Fatalf("preview: status %d, body %.200s", res.StatusCode, b)
	}
	for _, s := range []string{"Recreates sg-caddy on box.", "ingress.local_port", "18081", "Confirm and save", `formaction="/settings/ingress"`} {
		if !strings.Contains(b, s) {
			t.Errorf("the preview lacks %q: %s", s, b)
		}
	}
	if v := settingValue(t, f, "ingress.local_port"); v.Source != "default" {
		t.Errorf("the preview saved the port: %+v", v)
	}
	if n := f.auditCount(t); n != before {
		t.Errorf("the preview wrote %d audit entries", n-before)
	}

	// Without htmx: the whole page, with the form's values kept.
	res = f.post(t, "/settings/ingress/preview", form)
	b = body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "<html") || !strings.Contains(b, "Recreates sg-caddy on box.") ||
		!strings.Contains(b, `value="18081"`) {
		t.Errorf("plain preview: status %d, body %.300s", res.StatusCode, b)
	}

	// Nothing changed: nothing to preview.
	res = postHTMX(t, f, "/settings/ingress/preview", url.Values{"csrf": {f.csrf()}, "v.ingress.local_port": {"18080"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "Nothing to change") || strings.Contains(b, "Confirm and save") {
		t.Errorf("no-op preview: status %d, body %.300s", res.StatusCode, b)
	}
}

func TestSettingsSaveAudited(t *testing.T) {
	f := newSecretsFixture(t)
	before := len(settingsChanges(t, f.uiFixture))
	res := f.post(t, "/settings/general", url.Values{"v.domain": {"example.org"}, "v.registry": {"ghcr.io/example"}, "v.ui.checklist.dismissed": {"[]"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings/general" {
		t.Fatalf("save: status %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	es := settingsChanges(t, f.uiFixture)
	if len(es) != before+1 {
		t.Fatalf("%d settings.change entries, want %d", len(es), before+1)
	}
	if e := es[len(es)-1]; e.Source != audit.SourceUI || e.Actor != "dana" {
		t.Errorf("entry = %+v, want source ui, by dana", e)
	}
	if v := settingValue(t, f, "domain"); string(v.Value) != `"example.org"` || v.Source != "set" {
		t.Errorf("domain = %s (%s)", v.Value, v.Source)
	}
	// Only what changed was saved: the registry and the list stay as they were.
	if v := settingValue(t, f, "ui.checklist.dismissed"); v.Source != "default" {
		t.Errorf("an untouched key was saved: %+v", v)
	}

	// htmx: the group again, with what the save did.
	res = postHTMX(t, f, "/settings/general", url.Values{"csrf": {f.csrf()}, "v.domain": {"example.net"}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || strings.Contains(b, "<html") || !strings.Contains(b, "Saved") ||
		!strings.Contains(b, "Takes effect now.") || !strings.Contains(b, `value="example.net"`) || !strings.Contains(b, "set by") {
		t.Errorf("htmx save: status %d, body %.400s", res.StatusCode, b)
	}

	// Saving what is already there writes nothing.
	n := len(settingsChanges(t, f.uiFixture))
	f.post(t, "/settings/general", url.Values{"v.domain": {"example.net"}})
	if m := len(settingsChanges(t, f.uiFixture)); m != n {
		t.Errorf("a no-op save wrote %d entries", m-n)
	}
}

func TestSettingsSaveInvalidShowsError(t *testing.T) {
	f := newSecretsFixture(t)
	before := f.auditCount(t)
	for name, c := range map[string]struct {
		path string
		form url.Values
		key  string
	}{
		"not a number":     {"/settings/ingress", url.Values{"v.ingress.local_port": {"eighty"}}, "ingress.local_port"},
		"the service says": {"/settings/ingress", url.Values{"v.ingress.edge_subnet": {"not-a-subnet"}}, "ingress.edge_subnet"},
		"bad JSON":         {"/settings/sizes", url.Values{"v.sizes": {"{nope"}}, "sizes"},
		"not a map":        {"/settings/sizes", url.Values{"v.sizes": {"[1]"}}, "sizes"},
	} {
		res := postHTMX(t, f, c.path, withCSRF(f, c.form))
		b := body(t, res)
		if res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d, want 4xx", name, res.StatusCode)
		}
		if res.Header.Get("HX-Retarget") != "#settings-group" {
			t.Errorf("%s: retarget %q", name, res.Header.Get("HX-Retarget"))
		}
		if !strings.Contains(b, "banner-err") || !strings.Contains(b, "Refused") || !strings.Contains(b, c.key) {
			t.Errorf("%s: no error line naming %s: %.500s", name, c.key, b)
		}
		if !strings.Contains(b, `class="field-err"`) {
			t.Errorf("%s: no field error", name)
		}
		// Preview refuses the same way.
		pv := postHTMX(t, f, c.path+"/preview", withCSRF(f, c.form))
		if pv.StatusCode != res.StatusCode {
			t.Errorf("%s: preview status %d, save %d", name, pv.StatusCode, res.StatusCode)
		}
	}
	// What the user typed stays in the form.
	res := postHTMX(t, f, "/settings/ingress", withCSRF(f, url.Values{"v.ingress.local_port": {"eighty"}}))
	if !strings.Contains(body(t, res), `value="eighty"`) {
		t.Error("the refused value is not kept in the field")
	}
	if n := f.auditCount(t); n != before {
		t.Errorf("refused saves wrote %d audit entries", n-before)
	}
	// A key from another group is not saved by this form.
	res = f.post(t, "/settings/general", url.Values{"reset": {"ingress.local_port"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("reset of a key of another group: status %d, want 400", res.StatusCode)
	}
}

// Changing the registry's host or user in the form needs the pull token
// again: a refusal names it and saves nothing, the preview says it too, and
// with the token both are saved.
func TestSettingsRegistryNeedsThePullTokenAgain(t *testing.T) {
	f := newSecretsFixture(t)
	const path, old, fresh = "/settings/general", "pull-t0ken-old-0001", "pull-t0ken-new-0002"
	if res := f.post(t, path, url.Values{"v.registry.pull_token": {old}}); res.StatusCode >= 400 {
		t.Fatalf("saving a pull token: %d", res.StatusCode)
	}
	registry := settingValue(t, f, "registry").Value
	move := url.Values{"v.registry": {"registry.example/team"}, "v.registry.username": {"eve"}, "v.registry.pull_token": {""}}
	for _, p := range []string{path, path + "/preview"} {
		for name, form := range map[string]url.Values{"both": move, "the user": {"v.registry.username": {"eve"}}} {
			res := postHTMX(t, f, p, withCSRF(f, form))
			b := body(t, res)
			if res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "give registry.pull_token in the same save") {
				t.Errorf("%s, %s without the token: %d %.300s", p, name, res.StatusCode, b)
			}
			if strings.Contains(b, old) {
				t.Errorf("%s, %s: the answer carries the token", p, name)
			}
		}
	}
	if v := settingValue(t, f, "registry").Value; string(v) != string(registry) {
		t.Errorf("a refused save left registry = %s", v)
	}
	move.Set("v.registry.pull_token", fresh)
	res := postHTMX(t, f, path, withCSRF(f, move))
	if b := body(t, res); res.StatusCode != http.StatusOK || strings.Contains(b, fresh) {
		t.Errorf("with the token: %d, token shown %v", res.StatusCode, strings.Contains(b, fresh))
	}
	if v := settingValue(t, f, "registry").Value; string(v) != `"registry.example/team"` {
		t.Errorf("registry = %s", v)
	}
}

func withCSRF(f *secretsFixture, v url.Values) url.Values {
	out := url.Values{"csrf": {f.csrf()}}
	for k, vs := range v {
		out[k] = vs
	}
	return out
}

func TestSecretFieldWriteOnly(t *testing.T) {
	f := newSecretsFixture(t)
	token := f.secretValues["cloudflare"]
	page := getPage(t, f, "/settings/cloudflare")
	if strings.Contains(page, token) {
		t.Fatal("the Cloudflare token is in the page")
	}
	m := regexp.MustCompile(`<input[^>]*name="v\.cloudflare\.api_token"[^>]*>`).FindString(page)
	if m == "" || !strings.Contains(m, `type="password"`) || !strings.Contains(m, `value=""`) || !strings.Contains(m, `autocomplete="new-password"`) {
		t.Errorf("the token field is %q, want an empty password input", m)
	}
	if !strings.Contains(page, ">Set<") {
		t.Error("the page does not say the token is set")
	}
	if strings.Contains(page, `value="reset"`) && strings.Contains(page, `value="cloudflare.api_token"`) {
		t.Error("a secret has a reset button")
	}

	// An empty submission leaves it, and saves nothing.
	before := len(settingsChanges(t, f.uiFixture))
	f.post(t, "/settings/cloudflare", url.Values{"v.cloudflare.api_token": {""}})
	if n := len(settingsChanges(t, f.uiFixture)); n != before {
		t.Errorf("an empty token submission wrote %d entries", n-before)
	}
	// Changing another key with the token field empty keeps the token.
	f.post(t, "/settings/cloudflare", url.Values{"v.cloudflare.api_token": {""}, "v.cloudflare.account_id": {strings.Repeat("a", 32)}})
	if v := settingValue(t, f, "cloudflare.account_id"); string(v.Value) != `"`+strings.Repeat("a", 32)+`"` {
		t.Errorf("account id = %s", v.Value)
	}
	if v := settingValue(t, f, "cloudflare.api_token"); !v.Set || v.Value != nil && string(v.Value) != "null" {
		t.Errorf("the token = %+v", v)
	}

	// A new token replaces it, and is never echoed.
	for i, hx := range []bool{false, true} {
		fresh := "cf-n3w-t0ken-value-000" + string(rune('4'+i))
		f.secretValues["new cloudflare token"] = fresh
		var res *http.Response
		if hx {
			res = postHTMX(t, f, "/settings/cloudflare", withCSRF(f, url.Values{"v.cloudflare.api_token": {fresh}}))
		} else {
			res = f.post(t, "/settings/cloudflare", url.Values{"v.cloudflare.api_token": {fresh}})
		}
		b := body(t, res)
		for _, l := range f.leaks(served{status: res.StatusCode, header: res.Header, body: b}) {
			t.Errorf("save response (htmx %v): %s", hx, l)
		}
	}
	fresh := f.secretValues["new cloudflare token"]
	// The preview and a refused save do not echo it either.
	for _, p := range []string{"/settings/cloudflare/preview", "/settings/cloudflare"} {
		res := postHTMX(t, f, p, withCSRF(f, url.Values{"v.cloudflare.api_token": {fresh + "y"}, "v.cloudflare.account_id": {"short"}}))
		if b := body(t, res); strings.Contains(b, fresh+"y") {
			t.Errorf("%s echoes the token", p)
		}
	}
	// A secret cannot be reset.
	if res := f.post(t, "/settings/cloudflare", url.Values{"reset": {"cloudflare.api_token"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("reset of the token: status %d, want 400", res.StatusCode)
	}
	if v := settingValue(t, f, "cloudflare.api_token"); !v.Set {
		t.Error("the token was cleared")
	}
}

func TestMapSettingRoundTrip(t *testing.T) {
	f := newSecretsFixture(t)
	for _, g := range []struct{ group, key string }{{"sizes", "sizes"}, {"telemetry", "telemetry.images"}, {"backups", "backup.targets"}} {
		page := getPage(t, f, "/settings/"+g.group)
		text := textarea(t, page, "v."+g.key)
		if !json.Valid([]byte(text)) {
			t.Fatalf("%s: the textarea is not JSON: %q", g.key, text)
		}
		before := len(settingsChanges(t, f.uiFixture))
		wasSource := settingValue(t, f, g.key).Source
		// The browser posts line breaks as CRLF.
		crlf := strings.ReplaceAll(text, "\n", "\r\n")
		if res := f.post(t, "/settings/"+g.group, url.Values{"v." + g.key: {crlf}}); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: status %d", g.key, res.StatusCode)
		}
		if n := len(settingsChanges(t, f.uiFixture)); n != before {
			t.Errorf("%s: posting the form back unchanged wrote %d entries", g.key, n-before)
		}
		if v := settingValue(t, f, g.key); v.Source != wasSource {
			t.Errorf("%s: source %s -> %s", g.key, wasSource, v.Source)
		}
	}

	// An edit is saved as edited; its form then posts back unchanged.
	page := getPage(t, f, "/settings/sizes")
	var sizes map[string]map[string]any
	if err := json.Unmarshal([]byte(textarea(t, page, "v.sizes")), &sizes); err != nil {
		t.Fatal(err)
	}
	sizes["huge"] = map[string]any{"cpus": 3.5, "memory_mb": 8192}
	edited, _ := json.MarshalIndent(sizes, "", "    ")
	if res := f.post(t, "/settings/sizes", url.Values{"v.sizes": {string(edited)}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save sizes: status %d", res.StatusCode)
	}
	v := settingValue(t, f, "sizes")
	if v.Source != "set" || !strings.Contains(string(v.Value), `"huge"`) || !strings.Contains(string(v.Value), "3.5") {
		t.Fatalf("sizes = %s (%s)", v.Value, v.Source)
	}
	before := len(settingsChanges(t, f.uiFixture))
	page = getPage(t, f, "/settings/sizes")
	f.post(t, "/settings/sizes", url.Values{"v.sizes": {textarea(t, page, "v.sizes")}})
	if n := len(settingsChanges(t, f.uiFixture)); n != before {
		t.Errorf("the saved sizes posted back wrote %d entries", n-before)
	}
}

func TestSettingsReset(t *testing.T) {
	f := newSecretsFixture(t)
	f.post(t, "/settings/ingress", url.Values{"v.ingress.local_port": {"18081"}})
	if v := settingValue(t, f, "ingress.local_port"); v.Source != "set" {
		t.Fatalf("not set: %+v", v)
	}
	page := getPage(t, f, "/settings/ingress")
	if !strings.Contains(page, `name="reset" value="ingress.local_port"`) {
		t.Error("a set key has no reset button")
	}
	if strings.Contains(page, `name="reset" value="ingress.edge_subnet"`) {
		t.Error("a default key has a reset button")
	}
	// Preview of a reset, then the reset.
	res := postHTMX(t, f, "/settings/ingress/preview", withCSRF(f, url.Values{"reset": {"ingress.local_port"}, "v.ingress.local_port": {"9"}}))
	if b := body(t, res); !strings.Contains(b, "Recreates sg-caddy on box.") || !strings.Contains(b, `name="reset" value="ingress.local_port"`) {
		t.Errorf("reset preview: %.500s", b)
	}
	res = f.post(t, "/settings/ingress", url.Values{"reset": {"ingress.local_port"}, "v.ingress.local_port": {"9"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset: status %d", res.StatusCode)
	}
	if v := settingValue(t, f, "ingress.local_port"); v.Source != "default" || string(v.Value) != "18080" {
		t.Errorf("after reset: %+v", v)
	}
	// Resetting a default key writes nothing.
	before := len(settingsChanges(t, f.uiFixture))
	f.post(t, "/settings/ingress", url.Values{"reset": {"ingress.local_port"}})
	if n := len(settingsChanges(t, f.uiFixture)); n != before {
		t.Errorf("a no-op reset wrote %d entries", n-before)
	}
}

func TestSettingsReadOnlyKey(t *testing.T) {
	f := newSecretsFixture(t)
	page := getPage(t, f, "/settings/backups")
	if strings.Contains(page, `name="v.backup.recovery_key_confirmed"`) {
		t.Error("the recovery key flag is editable")
	}
	for _, s := range []string{"backup.recovery_key_confirmed", "sheerglass recovery-key confirm", `href="/"`} {
		if !strings.Contains(page, s) {
			t.Errorf("the read-only key lacks %q", s)
		}
	}
	if res := f.post(t, "/settings/backups", url.Values{"v.backup.recovery_key_confirmed": {"true"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("status %d", res.StatusCode)
	}
	if v := settingValue(t, f, "backup.recovery_key_confirmed"); v.Source != "default" {
		t.Error("the form set the read-only key")
	}
}

func TestIgnoredKeysBanner(t *testing.T) {
	f := newUIFixtureWith(t, func(o *api.Options) {
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store))
		o.SettingsStore = ss
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
		o.IgnoredKeys = []string{"domain", "cloudflare.api_token_file"}
	})
	f.signIn(t)
	sf := &secretsFixture{uiFixture: f}
	for _, p := range []string{"/settings", "/settings/telemetry"} {
		b := getPage(t, sf, p)
		for _, s := range []string{"values in sheerglassd.yaml are ignored; remove them", "cloudflare.api_token_file"} {
			if !strings.Contains(b, s) {
				t.Errorf("%s lacks %q", p, s)
			}
		}
	}
	none := newFreshFixture(t)
	if strings.Contains(getPage(t, none, "/settings"), "sheerglassd.yaml") {
		t.Error("the banner shows without ignored keys")
	}
}

// The Backups form shows a repository URL's password masked. Editing
// another field of the masked textarea keeps the stored password, and a
// newly typed password is masked in the preview too.
func TestBackupRepoPasswordMasked(t *testing.T) {
	f := newSecretsFixture(t)
	pw := f.secretValues["backup repo url password"]
	page := getPage(t, f, "/settings/backups")
	text := textarea(t, page, "v.backup.targets")
	if strings.Contains(text, pw) || !strings.Contains(text, settings.RepoPasswordMask) {
		t.Fatalf("the textarea does not mask the repo password: %s", text)
	}
	var ts []map[string]any
	if err := json.Unmarshal([]byte(text), &ts); err != nil {
		t.Fatal(err)
	}
	ts[1]["price_per_gb_month"] = 0.01
	edited, _ := json.MarshalIndent(ts, "", "    ")
	if res := f.post(t, "/settings/backups", url.Values{"v.backup.targets": {string(edited)}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: status %d: %s", res.StatusCode, body(t, res))
	}
	var stored string
	if err := storetest.Read(t, f.st).QueryRowContext(context.Background(), `SELECT value FROM settings WHERE org_id=? AND key='backup.targets'`, fixtureOrg).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	// The password is kept in the vault (repo_password_secret), never in the
	// row, and the masked save kept it there.
	if strings.Contains(stored, pw) || strings.Contains(stored, settings.RepoPasswordMask) || !strings.Contains(stored, "0.01") ||
		!strings.Contains(stored, settings.RepoPasswordPrefix) {
		t.Errorf("stored targets hold the password, or lost its secret or the edit: %s", stored)
	}

	// The repo first, so the preview's clipped line reaches it.
	typed := "typ3d-n3w-p4ss-0005"
	short := `[{"repo": "rest:https://b:` + typed + `@h/", "name": "rest", "password_secret": "REST_RESTIC_PASSWORD"}]`
	res := postHTMX(t, f, "/settings/backups/preview", url.Values{"csrf": {f.csrf()}, "v.backup.targets": {short}})
	if b := body(t, res); res.StatusCode != http.StatusOK || strings.Contains(b, typed) || strings.Contains(b, pw) {
		t.Errorf("preview: status %d, shows a repo password: %s", res.StatusCode, b)
	}
}

// A non-operator admin of the default organisation sees the system settings
// as values with a note, not as inputs, and a post of one is refused and
// stores nothing; an operator gets the inputs. The organisation's own
// settings stay editable.
func TestSettingsSystemReadOnlyForNonOperator(t *testing.T) {
	f := newFreshFixture(t) // signed in as dana, an operator
	var systemKeys []string
	for _, e := range settings.All() {
		if e.IsSystem(fixtureOrg, fixtureOrg) && !e.ReadOnly {
			systemKeys = append(systemKeys, e.Key)
		}
	}
	if len(systemKeys) == 0 {
		t.Fatal("no system keys in the registry")
	}
	pageOf := func(c *http.Client, key string) string {
		e, _ := settings.Lookup(key)
		return body(t, f.get(t, c, "/settings/"+string(e.Group), nil))
	}
	opClient := f.client

	// The operator has the inputs.
	for _, k := range systemKeys {
		page := pageOf(opClient, k)
		if !strings.Contains(page, `name="v.`+k+`"`) && k != "cloudflare.zones" {
			t.Errorf("operator: no input for %s", k)
		}
		if strings.Contains(page, "Only an operator can change this") {
			t.Errorf("operator: the page carries the read-only note")
		}
	}

	vera := f.account(t, "vera", api.RoleOwner) // owner of the default organisation, not an operator
	c := f.signInAs(t, vera)
	for _, k := range systemKeys {
		page := pageOf(c, k)
		if strings.Contains(page, `name="v.`+k+`"`) {
			t.Errorf("non-operator: an input for the system key %s", k)
		}
		if !strings.Contains(page, "Only an operator can change this") {
			t.Errorf("non-operator: no note on the page of %s", k)
		}
	}
	// An organisation's own setting keeps its input.
	if page := pageOf(c, "backup.targets"); !strings.Contains(page, `name="v.backup.targets"`) {
		t.Error("non-operator: backup.targets lost its input")
	}

	// A post of a system key is refused, and stores nothing.
	before := settingValue(t, f, "backup.schedule")
	res := f.post(t, "/settings/backups", url.Values{"v.backup.schedule": {"0 5 * * *"}})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("POST of a system key: status %d, want 403", res.StatusCode)
	}
	if page := body(t, res); !strings.Contains(page, "system setting") {
		t.Error("the refusal does not say it is a system setting")
	}
	if after := settingValue(t, f, "backup.schedule"); string(after.Value) != string(before.Value) || after.Source != before.Source {
		t.Error("a refused save stored the value")
	}
}

// settingsLoad is a Holder's load function over ss: each org through an
// all-apps handle on st.
func settingsLoad(ss *settings.Store, st *store.Store) func(context.Context, string) (*settings.Snapshot, error) {
	return func(ctx context.Context, org string) (*settings.Snapshot, error) {
		return ss.Snapshot(ctx, allApps(st, org))
	}
}
