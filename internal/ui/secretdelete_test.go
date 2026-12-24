package ui

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// deleteForm is the form of the question before a deletion in page: where it
// posts to, and the plan it carries.
func deleteForm(t *testing.T, page string) (action, plan string) {
	t.Helper()
	_, d, ok := strings.Cut(page, `<dialog id="secret-delete"`)
	m := regexp.MustCompile(`(?s)action="([^"]+)".*?name="plan" value="([^"]+)"`).FindStringSubmatch(d)
	if !ok || m == nil {
		t.Fatalf("no question before a deletion: %.400s", page)
	}
	return html.UnescapeString(m[1]), m[2]
}

// A secret's Actions menu leads to the question, which says what still uses
// it; the deletion needs its tick and is the one the question was about.
func TestDeleteSecretUI(t *testing.T) {
	f := newSecretsFixture(t)
	hx := map[string]string{"HX-Request": "true"}
	if page := getPage(t, f, "/apps/galerie/env"); !strings.Contains(page, `hx-get="/apps/galerie/secrets/SESSION_SECRET/delete"`) ||
		!strings.Contains(page, `href="/apps/galerie/secrets/SESSION_SECRET/delete"`) {
		t.Error("the Actions menu has no Delete")
	}
	res := f.get(t, f.client, "/apps/galerie/secrets/SESSION_SECRET/delete", hx)
	d := body(t, res)
	if res.StatusCode != http.StatusOK || strings.Contains(d, "<html") {
		t.Fatalf("the question: %d %s", res.StatusCode, d)
	}
	for _, want := range []string{"still used by", "SESSION_SECRET", "keeps the value it has. The next deploy fails", "be brought back", "service <code class=\"given\">api</code>, as <code class=\"given\">SESSION_SECRET</code>", "Type SESSION_SECRET to delete it although it is used", "btn-danger", "data-auto-open"} {
		if !strings.Contains(d, want) {
			t.Errorf("the question lacks %q: %s", want, d)
		}
	}
	action, plan := deleteForm(t, d)
	// Without scripts it is the page with the question open.
	if page := getPage(t, f, "/apps/galerie/secrets/SESSION_SECRET/delete"); !strings.Contains(page, "<html") || !strings.Contains(page, "data-auto-open open") {
		t.Error("the page without scripts doesn't show the question")
	}

	there := func() bool { _, err := storedValue(f, "galerie", "SESSION_SECRET"); return err == nil }
	res, b := f.hxPost(t, action, url.Values{"plan": {plan}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#secret-delete-notice" || !strings.Contains(b, "Type SESSION_SECRET to confirm") || !there() {
		t.Errorf("without its name: %d %s", res.StatusCode, b)
	}
	if res, _ = f.hxPost(t, action, url.Values{"plan": {plan}, "confirm": {"yes"}}); res.StatusCode != http.StatusBadRequest || !there() {
		t.Errorf("with another word: %d", res.StatusCode)
	}
	res, b = f.hxPost(t, action, url.Values{"plan": {"sha256:old"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusConflict || !strings.Contains(b, "changed since you looked") || !there() {
		t.Errorf("with another plan: %d %s", res.StatusCode, b)
	}
	res, b = f.hxPost(t, action, url.Values{"plan": {plan}, "confirm": {"SESSION_SECRET"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "SESSION_SECRET was deleted.") || !strings.Contains(b, `id="secrets-panel"`) || there() {
		t.Errorf("the deletion: %d %s", res.StatusCode, b)
	}
	// The page goes on working without it.
	if page := getPage(t, f, "/apps/galerie/env"); strings.Contains(page, `id="delete-SESSION_SECRET"`) {
		t.Error("the deleted secret is still listed")
	}
	// The database's password stays, and the page says why.
	res, b = f.hxGet(t, "/apps/galerie/secrets/DB_PASSWORD/delete")
	if res.StatusCode != http.StatusConflict || res.Header.Get("HX-Retarget") != "#secrets-notice" || !strings.Contains(html.UnescapeString(b), "can't be opened without it") {
		t.Errorf("the database's password: %d %s", res.StatusCode, b)
	}
}

// The organisation's own secrets are deleted on the Secrets page.
func TestDeleteOwnSecretUI(t *testing.T) {
	f := newSecretsFixture(t)
	if _, err := f.svc.SetBackupSecret(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "OLD_PW", "v4lue-0007"); err != nil {
		t.Fatal(err)
	}
	if page := getPage(t, f, "/secrets"); !strings.Contains(page, `href="/secrets/OLD_PW/delete"`) || strings.Contains(page, backup.LocalPasswordSecret+"/delete") {
		t.Error("not exactly what can go has Delete")
	}
	page := getPage(t, f, "/secrets/OLD_PW/delete")
	if !strings.Contains(html.UnescapeString(page), "If a backup target used it before") {
		t.Error("the question doesn't speak of backups")
	}
	// Nothing uses it: the button alone.
	action, plan := deleteForm(t, page)
	if _, d, _ := strings.Cut(page, `<dialog id="secret-delete"`); strings.Contains(d[:strings.Index(d, "</dialog>")], `name="confirm"`) {
		t.Error("an unused secret asks for more than the button")
	}
	res := f.post(t, action, url.Values{"plan": {plan}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/secrets" {
		t.Errorf("the deletion: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if page := getPage(t, f, "/secrets"); strings.Contains(page, "OLD_PW") {
		t.Error("still listed")
	}
	res = f.get(t, f.client, "/secrets/"+backup.LocalPasswordSecret+"/delete", nil)
	if b := html.UnescapeString(body(t, res)); res.StatusCode != http.StatusConflict || !strings.Contains(b, "can't be read without it") {
		t.Errorf("the nodes' backup password: %d", res.StatusCode)
	}
}

// The box's own are deleted there too, by an operator.
func TestDeleteBoxSecretUI(t *testing.T) {
	f := newSecretsFixture(t)
	f.seedRead(t)
	if page := getPage(t, f, "/secrets"); !strings.Contains(page, `hx-get="/secrets/box/TUNNEL_TOKEN/delete"`) {
		t.Error("the tunnel's token has no Delete for an operator")
	}
	res, d := f.hxGet(t, "/secrets/box/TUNNEL_TOKEN/delete")
	if res.StatusCode != http.StatusOK || !strings.Contains(d, "Cloudflare tunnel on <code class=\"given\">box</code>,") {
		t.Fatalf("the question: %d %s", res.StatusCode, d)
	}
	action, plan := deleteForm(t, d)
	if res, _ := f.hxPost(t, action, url.Values{"plan": {plan}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("without its name: %d", res.StatusCode)
	}
	res, b := f.hxPost(t, action, url.Values{"plan": {plan}, "confirm": {"TUNNEL_TOKEN"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "TUNNEL_TOKEN was deleted.") || strings.Contains(b, "<b>TUNNEL_TOKEN</b>") {
		t.Errorf("the deletion: %d %s", res.StatusCode, b)
	}
}

// Who may not set secrets isn't asked, and deletes nothing.
func TestDeleteSecretNeedsTheRight(t *testing.T) {
	f := newSecretsFixture(t)
	c := f.signInAs(t, f.account(t, "dee", api.RoleDeployer))
	for _, path := range []string{"/apps/galerie/secrets/SESSION_SECRET/delete", "/secrets/B2_RESTIC_PASSWORD/delete", "/secrets/box/TUNNEL_TOKEN/delete"} {
		if res := f.get(t, c, path, nil); res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d, want a refusal", path, res.StatusCode)
		}
	}
}
