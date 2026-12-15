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
	for _, want := range []string{`href="/apps/galerie/env"`, "B2_RESTIC_PASSWORD",
		"CLOUDFLARE_API_TOKEN", "set-only", `/settings/cloudflare`, `type="password"`, `action="/secrets/_platform"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// A deployed app's secrets are on its own page, not here.
	for _, nope := range []string{"SESSION_SECRET", `action="/secrets/galerie"`} {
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
	res, b := f.hxPost(t, "/secrets/galerie", url.Values{"name": {"SESSION_SECRET"}, "value": {val}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	if strings.Contains(b, val) || strings.Contains(b, url.QueryEscape(val)) {
		t.Error("the answer carries the value")
	}
	if !strings.Contains(b, "SESSION_SECRET") || !strings.Contains(b, `id="secrets-galerie"`) {
		t.Errorf("the answer lacks the name or the panel: %s", b)
	}
	got, err := storedValue(f, "galerie", "SESSION_SECRET")
	if err != nil || got != val {
		t.Errorf("the secret was not rotated: %v", err)
	}
	if es := f.auditOf(t, "secret.set"); len(es) == 0 || es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("secret.set audit = %+v", es)
	}

	// A plain post is a redirect back to the page.
	res = f.post(t, "/secrets/galerie", url.Values{"name": {"SESSION_SECRET"}, "value": {"zz-plain-0001"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/secrets" {
		t.Errorf("plain post: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// A refusal is the error banner at the group's notice.
	res, b = f.hxPost(t, "/secrets/galerie", url.Values{"name": {"bad name"}, "value": {"v"}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#secrets-galerie-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("refusal: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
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
	// The public entry on, so the workflow page of the rule readRoutes
	// names shows its template.
	f := newCIPublicFixture(t)
	ciSweepState(t, f)
	for _, r := range f.ui.Routes() {
		low := strings.ToLower(r.Pattern)
		if strings.Contains(low, "reveal") {
			t.Errorf("route %s %s", r.Method, r.Pattern)
		}
		if r.Method == http.MethodGet && (strings.HasPrefix(r.Pattern, "/secrets") || strings.Contains(r.Pattern, "/secrets")) &&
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

// The new-secret form sets secrets for an app that was never deployed, and
// the page then lists it.
func TestSecretsForUndeployedApp(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	const val = "pr3-d3pl0y-v4lue-5555"
	res, _ := f.hxPost(t, "/secrets/-", url.Values{"app": {"fresh-app"}, "name": {"API_KEY"}, "value": {val}})
	if res.StatusCode != http.StatusOK || res.Header.Get("HX-Redirect") != "/secrets" {
		t.Fatalf("status %d, redirect %q", res.StatusCode, res.Header.Get("HX-Redirect"))
	}
	if ss, err := f.svc.ListSecrets(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "fresh-app"); err != nil || len(ss) != 1 || ss[0].Name != "API_KEY" {
		t.Fatalf("not stored: %+v %v", ss, err)
	}
	if es := f.auditOf(t, "secret.set"); es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("audit source %v", es[len(es)-1].Source)
	}
	page := getPage(t, f, "/secrets")
	if !strings.Contains(page, `action="/secrets/fresh-app"`) || !strings.Contains(page, "API_KEY") || strings.Contains(page, val) {
		t.Error("the page does not list the undeployed app, or carries the value")
	}
	// A bad app name is the banner at the form, nothing stored.
	res, b := f.hxPost(t, "/secrets/-", url.Values{"app": {"Bad App"}, "name": {"K"}, "value": {"v"}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#secrets_new-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("refusal: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	res = f.post(t, "/secrets/-", url.Values{"app": {"Bad App"}, "name": {"K"}, "value": {"v"}})
	pb, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(pb), "banner-err") {
		t.Errorf("plain refusal: %d", res.StatusCode)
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
