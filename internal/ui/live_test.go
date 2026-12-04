package ui

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// focusableRE matches the opening tag of a focusable control: a button, a
// summary, or a link styled as a button or link.
var focusableRE = regexp.MustCompile(`<(?:button|summary)\b[^>]*>|<a\b[^>]*class="(?:btn|link)\b[^"]*"[^>]*>`)

var idAttrRE = regexp.MustCompile(`\sid="([^"]+)"`)

// focusIDs returns the ids of frag's focusable controls, and the tags of
// the ones without an id.
func focusIDs(frag string) (ids, missing []string) {
	for _, tag := range focusableRE.FindAllString(frag, -1) {
		if m := idAttrRE.FindStringSubmatch(tag); m != nil {
			ids = append(ids, m[1])
		} else {
			missing = append(missing, tag)
		}
	}
	return ids, missing
}

// overviewEvent is the fragment of the Overview stream's first event.
func overviewEvent(t *testing.T, f *secretsFixture) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.hs.URL+"/events/overview", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := fetch(t, f.client, req)
	var b strings.Builder
	for _, line := range strings.Split(s.body, "\n") {
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			b.WriteString(d + "\n")
		}
	}
	if b.Len() == 0 {
		t.Fatalf("no overview event: %q", s.body)
	}
	return b.String()
}

// checkStableIDs fails unless every focusable control of each render has
// an id, the ids are unique, and both renders have the same ids: htmx
// gives focus back to the element with the focused one's id after a swap.
func checkStableIDs(t *testing.T, what string, first, second string) {
	t.Helper()
	ids, missing := focusIDs(first)
	for _, tag := range missing {
		t.Errorf("%s: focusable without an id: %s", what, tag)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Errorf("%s: id %q used twice", what, id)
		}
		seen[id] = true
	}
	again, _ := focusIDs(second)
	if strings.Join(ids, ",") != strings.Join(again, ",") {
		t.Errorf("%s: ids differ between renders:\n%v\n%v", what, ids, again)
	}
}

// The live Overview refresh keeps keyboard focus and the open Dismissed
// list: every focusable control in the swapped fragment has a stable id,
// and the Dismissed list has one too (app.js keeps its open state).
func TestOverviewSwapKeepsFocusTargets(t *testing.T) {
	f := newSecretsFixture(t)
	if res := f.post(t, "/checklist/telemetry/dismiss", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("dismiss: status %d", res.StatusCode)
	}
	first, second := overviewEvent(t, f), overviewEvent(t, f)
	if ids, missing := focusIDs(first); len(ids)+len(missing) == 0 {
		t.Fatalf("no focusable control in the overview fragment: %s", first)
	}
	checkStableIDs(t, "overview", first, second)
	if !regexp.MustCompile(`<details\b[^>]*\sid="checklist-dismissed"`).MatchString(first) {
		t.Errorf("the Dismissed list has no id: %s", first)
	}
}

// The app page's action panels, swapped after each action, keep focus
// targets too.
func TestAppPanelsKeepFocusTargets(t *testing.T) {
	f := newSecretsFixture(t)
	// The panels the actions swap (outerHTML), each from its section's
	// page, up to the next section.
	panels := func() string {
		var b strings.Builder
		for _, ps := range [][2]string{{"deployments-panel", "deployments"}, {"env-panel", "env"},
			{"secrets-panel", "env"}, {"backups-panel", "backups"}, {"domains-panel", "domains"}} {
			id, page := ps[0], getPage(t, f, "/apps/galerie/"+ps[1])
			i := strings.Index(page, `<section id="`+id+`"`)
			if i < 0 {
				t.Fatalf("the app page lacks #%s", id)
			}
			rest := page[i+1:]
			j := strings.Index(rest, "<section ")
			if k := strings.Index(rest, "</main>"); j < 0 || (k >= 0 && k < j) {
				j = k
			}
			b.WriteString(page[i : i+1+j])
		}
		return b.String()
	}
	first, second := panels(), panels()
	checkStableIDs(t, "app panels", first, second)
}

// A refused checklist action's notice sits outside the live-swapped
// #overview, so the next stream event cannot wipe it.
func TestOverviewNoticeOutsideLiveSwap(t *testing.T) {
	f := newFreshFixture(t)
	res := f.postForm(t, f.client, "/checklist/domain-registry/dismiss", f.origin(), nil,
		map[string]string{"HX-Request": "true", "X-CSRF-Token": csrfOf(f)})
	b := body(t, res)
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#overview-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("htmx refusal: status %d, retarget %q, body %.200s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	page := getPage(t, f, "/")
	n, o := strings.Index(page, `id="overview-notice"`), strings.Index(page, `id="overview"`)
	if n < 0 || o < 0 || n > o {
		t.Errorf("#overview-notice is not before (outside) #overview: at %d, #overview at %d", n, o)
	}
	if strings.Contains(overviewEvent(t, f), `id="overview-notice"`) {
		t.Error("the stream's fragment carries the notice slot")
	}
}
