package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const updatesElsewhere = "Updates are managed in the default organisation"

// An operator whose session is in another organisation is told where updates
// are, on Settings and on the Updates page, with a switch that lands on the
// Updates page of the default organisation.
func TestUpdatesElsewhereSaysWhere(t *testing.T) {
	f := newUpdatesFixture(t)
	f.otherOrg(t, f.dana, "acme", "Acme Studio")
	if res := f.post(t, "/org/switch", url.Values{"org": {"acme"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch to acme: %d", res.StatusCode)
	}
	for _, path := range []string{"/settings/general", "/settings/updates"} {
		b := f.page(t, path)
		if !strings.Contains(b, updatesElsewhere+", "+fixtureOrg+".") || !strings.Contains(b, `name="next" value="/settings/updates"`) ||
			!strings.Contains(b, `name="org" value="`+fixtureOrg+`"`) {
			t.Errorf("%s does not say where updates are, or offers no switch", path)
		}
	}
	res := f.post(t, "/org/switch", url.Values{"org": {fixtureOrg}, "next": {"/settings/updates"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings/updates" {
		t.Errorf("the switch lands on %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if b := f.page(t, "/settings/general"); strings.Contains(b, updatesElsewhere) || !strings.Contains(b, `href="/settings/updates"`) {
		t.Error("the default organisation's Settings says updates are elsewhere, or has no Updates tab")
	}
	// Anywhere else is the home page: the switch is no redirector.
	f.post(t, "/org/switch", url.Values{"org": {"acme"}})
	res = f.post(t, "/org/switch", url.Values{"org": {fixtureOrg}, "next": {"https://example.net/"}})
	if res.Header.Get("Location") != "/" {
		t.Errorf("next elsewhere lands on %q", res.Header.Get("Location"))
	}
}

// An operator who isn't a member of the default organisation is told so,
// without a switch it couldn't use.
func TestUpdatesElsewhereForANonMember(t *testing.T) {
	f := newUpdatesFixture(t)
	olga := operatorOfAnotherOrg(t, f)
	f.signInAs(t, olga)
	for _, path := range []string{"/settings/general", "/settings/updates"} {
		b := f.page(t, path)
		if !strings.Contains(b, updatesElsewhere+", which this account is not a member of") || strings.Contains(b, `name="next"`) {
			t.Errorf("%s: %.300s", path, b[strings.Index(b, "<main"):])
		}
	}
}

// On the public address Settings says that updates are on the private one,
// rather than leaving the tab out without a word.
func TestUpdatesOnThePrivateAddress(t *testing.T) {
	f := newUpdatesFixture(t)
	p := newPublicFixtureOver(t, f.uiFixture)
	p.signInPublic(t)
	res := p.get(t, "/settings/general")
	b := body(t, res)
	if !strings.Contains(b, "Updates are on the private address") || strings.Contains(b, `href="/settings/updates"`) {
		t.Errorf("public settings: %d", res.StatusCode)
	}
}
