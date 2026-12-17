package ui

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

func TestSecretsPageListsNames(t *testing.T) {
	f := newSecretsFixture(t)
	page := getPage(t, f, "/secrets")
	for _, want := range []string{"What SheerGlass itself uses", `href="/apps"`, "B2_RESTIC_PASSWORD",
		"CLOUDFLARE_API_TOKEN", "set-only", `/settings/cloudflare`, `type="password"`, `action="/secrets/_platform"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if !regexp.MustCompile(`<b>B2_RESTIC_PASSWORD</b>\s+<span class="badge`).MatchString(page) {
		t.Error("the set-only badge touches the secret's name")
	}
	// No app's secrets, nor a form for one: they are on its own page.
	for _, nope := range []string{"SESSION_SECRET", `action="/secrets/galerie"`, `action="/secrets/-"`, `href="/apps/galerie/env"`} {
		if strings.Contains(page, nope) {
			t.Errorf("the page carries %q", nope)
		}
	}
	if env := getPage(t, f, "/apps/galerie/env"); !strings.Contains(env, "SESSION_SECRET") || !strings.Contains(env, "Rotate") {
		t.Error("the app's Env and secrets page lacks its secrets or Rotate")
	}
	for kind, v := range f.secretValues {
		if strings.Contains(page, v) {
			t.Errorf("the page carries the %s", kind)
		}
	}
	// Signed out is the sign-in redirect.
	res := f.get(t, newClient(t), "/secrets", nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: %d", res.StatusCode)
	}
}

func TestRotateSecret(t *testing.T) {
	f := newSecretsFixture(t)
	const val = "r0tated-v4lue-7777"
	res, b := f.hxPost(t, "/secrets/_platform", url.Values{"name": {"B2_RESTIC_PASSWORD"}, "value": {val}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	if strings.Contains(b, val) || strings.Contains(b, url.QueryEscape(val)) {
		t.Error("the answer carries the value")
	}
	if !strings.Contains(b, "B2_RESTIC_PASSWORD") || !strings.Contains(b, `id="secrets-_platform"`) {
		t.Errorf("the answer lacks the name or the panel: %s", b)
	}
	if es := f.auditOf(t, "secret.set"); len(es) == 0 || es[len(es)-1].Target != "_platform/B2_RESTIC_PASSWORD" {
		t.Errorf("the secret was not rotated: %+v", es)
	}

	// A plain post is a redirect back to the page.
	res = f.post(t, "/secrets/_platform", url.Values{"name": {"B2_RESTIC_PASSWORD"}, "value": {"zz-plain-0001"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/secrets" {
		t.Errorf("plain post: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// A refusal is the error banner at the group's notice.
	res, b = f.hxPost(t, "/secrets/_platform", url.Values{"name": {"bad name"}, "value": {"v"}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#secrets-_platform-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("refusal: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}

	// An app's secret set here, as older pages did, leads to its own page.
	res = f.post(t, "/secrets/galerie", url.Values{"name": {"SESSION_SECRET"}, "value": {val}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps/galerie/env" {
		t.Errorf("an app's: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got, err := storedValue(f, "galerie", "SESSION_SECRET"); err != nil || got != val {
		t.Errorf("an app's secret was not set: %v", err)
	}
	if es := f.auditOf(t, "secret.set"); len(es) == 0 || es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("secret.set audit = %+v", es)
	}
}

// Who may not set the organisation's secrets is offered no form for it.
func TestSecretsPageForAViewer(t *testing.T) {
	f := newSecretsFixture(t)
	c := f.signInAs(t, f.account(t, "vera", api.RoleViewer))
	res := f.get(t, c, "/secrets", nil)
	page := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "B2_RESTIC_PASSWORD") || !strings.Contains(page, `href="/secrets"`) {
		t.Errorf("a viewer's Secrets page: %d", res.StatusCode)
	}
	for _, nope := range []string{`action="/secrets/_platform"`, "Rotate"} {
		if strings.Contains(page, nope) {
			t.Errorf("a viewer is offered %q", nope)
		}
	}
	if apps := body(t, f.get(t, c, "/apps", nil)); strings.Contains(apps, "New app") {
		t.Error("a viewer is offered New app")
	}
}

// The local backup password cannot be replaced once it exists: the service's
// 409 is the banner and the vault keeps the old value.
func TestPlatformLocalPasswordRefused(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	const nu = "l0cal-n3w-v4lue-2"
	setAt := func() (n int, at string) {
		ss, err := f.svc.ListSecrets(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), backup.PlatformApp)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			if s.Name == backup.LocalPasswordSecret {
				n++
				at = s.UpdatedAt.String()
			}
		}
		return n, at
	}
	n0, at0 := setAt()
	sets0 := len(f.auditOf(t, "secret.set"))
	res, b := f.hxPost(t, "/secrets/_platform", url.Values{"name": {backup.LocalPasswordSecret}, "value": {nu}})
	if res.StatusCode != http.StatusConflict || res.Header.Get("HX-Retarget") != "#secrets-_platform-notice" {
		t.Fatalf("status %d, retarget %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
	for _, want := range []string{"banner-err", "Refused", "cannot be replaced"} {
		if !strings.Contains(b, want) {
			t.Errorf("the banner lacks %q: %s", want, b)
		}
	}
	if strings.Contains(b, nu) {
		t.Error("the refusal carries a value")
	}
	if n, at := setAt(); n != n0 || at != at0 || n != 1 || len(f.auditOf(t, "secret.set")) != sets0 {
		t.Errorf("the vault changed: %d %s -> %d %s", n0, at0, n, at)
	}
	if len(f.auditOf(t, "secret.set_refused")) == 0 {
		t.Error("the refusal was not audited")
	}
	// Without scripts the page answers with the banner.
	res = f.post(t, "/secrets/_platform", url.Values{"name": {backup.LocalPasswordSecret}, "value": {nu}})
	pb, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(pb), "banner-err") || strings.Contains(string(pb), nu) {
		t.Errorf("plain refusal: %d", res.StatusCode)
	}
}

// Nothing offers to show a value: no route, no action, no link, no label.
func TestNoRevealAnywhere(t *testing.T) {
	f := newSecretsFixture(t)
	f.seedRead(t)
	for _, r := range f.ui.Routes() {
		low := strings.ToLower(r.Pattern)
		if strings.Contains(low, "reveal") {
			t.Errorf("route %s %s", r.Method, r.Pattern)
		}
		// The question before a deletion shows the service's plan, which has
		// names only.
		if r.Method == http.MethodGet && !strings.HasSuffix(r.Pattern, "/{name}/delete") && (strings.HasPrefix(r.Pattern, "/secrets") || strings.Contains(r.Pattern, "/secrets")) &&
			(strings.Contains(r.Pattern, "{name}") || strings.Contains(low, "show") || strings.Contains(low, "value")) {
			t.Errorf("a read route of secrets that could show a value: %s", r.Pattern)
		}
	}
	for key, path := range readRoutes {
		if strings.Contains(path, "/stream") || strings.Contains(path, "/events") || strings.Contains(path, "metrics.json") {
			continue
		}
		for _, hx := range []bool{false, true} {
			hdr := map[string]string{}
			if hx {
				hdr["HX-Request"] = "true"
			}
			c := f.client
			if path == "/sign-in" {
				c = newClient(t) // a signed-in browser is sent home from it
			}
			res := f.get(t, c, path, hdr)
			b, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusOK {
				t.Errorf("%s (htmx %v): status %d", key, hx, res.StatusCode)
			}
			for _, bad := range revealWords(string(b)) {
				t.Errorf("%s (htmx %v) offers to show a value: %q", key, hx, bad)
			}
		}
	}
}

var (
	revealElem  = regexp.MustCompile(`(?is)<(button|a)\b[^>]*>.*?</(?:button|a)>`)
	revealTags  = regexp.MustCompile(`(?s)<[^>]*>`)
	revealAttrs = regexp.MustCompile(`="([^"]*)"`)
	revealBad   = regexp.MustCompile(`(?i)reveal|show value|view value|unmask`)
)

// revealWords returns what in the page offers to show a value: the visible
// text of each button and link (nested tags stripped) and every attribute
// value that says so. Prose elsewhere ("never revealed") is not looked at.
func revealWords(page string) []string {
	var out []string
	for _, el := range revealElem.FindAllString(page, -1) {
		if revealBad.MatchString(html.UnescapeString(revealTags.ReplaceAllString(el, " "))) {
			out = append(out, el)
		}
	}
	for _, m := range revealAttrs.FindAllStringSubmatch(page, -1) {
		if revealBad.MatchString(html.UnescapeString(m[1])) {
			out = append(out, m[0])
		}
	}
	return out
}

// The guard sees a reveal button even with nested tags, and lets prose be.
func TestRevealGuardBites(t *testing.T) {
	for _, bad := range []string{
		`<button><svg></svg><span>Reveal</span></button>`,
		`<a href="/x"><i></i> Show value</a>`,
		`<button class="x" hx-post="/secrets/a/reveal">Go</button>`,
		`<button aria-label="Unmask"><svg/></button>`,
	} {
		if len(revealWords(bad)) == 0 {
			t.Errorf("not caught: %s", bad)
		}
	}
	if got := revealWords(`<p>Values are never revealed.</p><button><span>Rotate</span></button>`); len(got) != 0 {
		t.Errorf("prose or a harmless button flagged: %v", got)
	}
}

// "New app" makes an app of a name and a first secret. It is an app like any
// other from then on, never deployed.
func TestNewApp(t *testing.T) {
	f := newSecretsFixture(t)
	const val = "pr3-d3pl0y-v4lue-5555"
	dialog := func(page string) string {
		_, d, _ := strings.Cut(page, `<dialog id="new-app"`)
		d, _, _ = strings.Cut(d, "</dialog>")
		return d
	}
	if d := dialog(getPage(t, f, "/apps")); !strings.Contains(d, `action="/secrets/-"`) || !strings.Contains(d, "Not deployed") || strings.Contains(d, " open") {
		t.Errorf("the dialog: %s", d)
	}
	// Without scripts the button is a link that opens it.
	if page := getPage(t, f, "/apps"); !strings.Contains(page, `href="/apps?new"`) {
		t.Error("New app is no link")
	}
	if d := dialog(getPage(t, f, "/apps?new")); !strings.HasPrefix(d[strings.Index(d, "data-auto-open"):], "data-auto-open open") {
		t.Errorf("/apps?new does not open the dialog: %.200s", d)
	}

	res := f.post(t, "/secrets/-", url.Values{"app": {"fresh-app"}, "name": {"API_KEY"}, "value": {val}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps/fresh-app" {
		t.Fatalf("status %d, to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got, err := storedValue(f, "fresh-app", "API_KEY"); err != nil || got != val {
		t.Fatalf("not stored: %v", err)
	}
	if es := f.auditOf(t, "secret.set"); es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("audit source %v", es[len(es)-1].Source)
	}

	// A name that is taken is refused: the app that has it keeps its secret.
	before, err := storedValue(f, "galerie", "SESSION_SECRET")
	if err != nil {
		t.Fatal(err)
	}
	sets := len(f.auditOf(t, "secret.set"))
	for _, tc := range []struct{ app, name, says string }{
		{"galerie", "SESSION_SECRET", "already"}, {"fresh-app", "API_KEY", "already"}, {"Bad App", "K", "Bad App"},
		{"_platform", "B2_RESTIC_PASSWORD", "small letters"}, {"", "K", "small letters"}, {"other", "bad name", "bad name"},
	} {
		res := f.post(t, "/secrets/-", url.Values{"app": {tc.app}, "name": {tc.name}, "value": {"zz-refused-0002"}})
		d := html.UnescapeString(dialog(body(t, res)))
		if res.StatusCode < 400 || res.StatusCode >= 500 || !strings.Contains(d, "banner-err") || !strings.Contains(d, tc.says) || strings.Contains(d, "zz-refused-0002") {
			t.Errorf("%q: %d %s", tc.app, res.StatusCode, d)
		}
	}
	if got, err := storedValue(f, "galerie", "SESSION_SECRET"); err != nil || got != before {
		t.Error("New app replaced an app's secret")
	}
	if n := len(f.auditOf(t, "secret.set")); n != sets {
		t.Errorf("%d secrets were set by refused forms", n-sets)
	}
}

// A platform secret that Settings owns is not rotated here: the service says
// which group owns it, and the page links there instead of a form.
func TestManagedSecretLinksToSettings(t *testing.T) {
	f := newSecretsFixture(t)
	ss, err := f.svc.ListSecrets(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), backup.PlatformApp)
	if err != nil {
		t.Fatal(err)
	}
	managed := map[string]string{}
	for _, s := range ss {
		managed[s.Name] = s.ManagedBy
	}
	if managed["CLOUDFLARE_API_TOKEN"] != "cloudflare" || managed["B2_RESTIC_PASSWORD"] != "" {
		t.Fatalf("ManagedBy = %v", managed)
	}
	page := getPage(t, f, "/secrets")
	if !strings.Contains(page, `href="/settings/cloudflare"`) || strings.Contains(page, "New value for CLOUDFLARE_API_TOKEN") ||
		!strings.Contains(page, "New value for B2_RESTIC_PASSWORD") {
		t.Error("managed row is not a link, or the others lost their form")
	}
}

// storedValue reads back what the vault holds, to check a write landed.
func storedValue(f *secretsFixture, app, name string) (string, error) {
	return f.svc.RevealSecret(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), app, name)
}
