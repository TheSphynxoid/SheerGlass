package ui

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// Who may reach a service, on the app's Domains section: shown for each
// exposed service, and changed through a dialog that previews what the
// change opens and closes before it is confirmed, from the list it showed.

// accessOf is who may reach galerie's caddy now.
func accessOf(t *testing.T, f *secretsFixture) api.ServiceAccess {
	t.Helper()
	as, err := f.svc.AppAccess(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if a.Service == "caddy" {
			return a
		}
	}
	t.Fatalf("galerie's caddy is not exposed: %+v", as)
	return api.ServiceAccess{}
}

// markedHTML is a plan's sentence as the page shows it: escaped, each name
// between backticks as code.
func markedHTML(s string) string {
	var b strings.Builder
	for i, part := range strings.Split(s, "`") {
		if i%2 == 1 {
			b.WriteString(`<code class="given">` + htmlEsc(part) + `</code>`)
		} else {
			b.WriteString(htmlEsc(part))
		}
	}
	return b.String()
}

// hiddenValue is the value of the hidden input name in the form of b whose
// action is action ("" when there is none).
func hiddenValue(b, action, name string) string {
	form := regexp.MustCompile(`(?s)<form[^>]*action="` + regexp.QuoteMeta(action) + `".*?</form>`).FindString(b)
	m := regexp.MustCompile(`<input type="hidden" name="` + name + `" value="([^"]*)"`).FindStringSubmatch(form)
	if m == nil {
		return ""
	}
	return m[1]
}

var officeList = api.ServiceAccessRequest{Allow: []api.AccessEntry{{IPs: []string{"203.0.113.0/24"}}}}

func TestAccessShownOnDomainsPage(t *testing.T) {
	f := domainsFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)

	// Nobody set a list: everybody reaches it, and the dialog that changes
	// it starts from the list the page shows.
	page := getPage(t, f, "/apps/galerie/domains")
	a := accessOf(t, f)
	for _, want := range []string{"Who may reach it", ">" + components.StatusEverybody.Word + "<", `id="access-caddy-dialog"`,
		`action="/apps/galerie/access/preview"`, `name="entries"`, `id="access-caddy-plan"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Domains section lacks %q", want)
		}
	}
	if got := hiddenValue(page, "/apps/galerie/access/preview", "from"); got == "" || got != a.Digest {
		t.Errorf("the dialog's from = %q, want the shown list's %q", got, a.Digest)
	}
	for _, not := range []string{`id="access-caddy-open-dialog"`, `id="access-caddy-clear-dialog"`, ">" + components.StatusLimited.Word + "<"} {
		if strings.Contains(page, not) {
			t.Errorf("a service everybody reaches shows %q", not)
		}
	}
	// The app's secrets are offered by name, to be named as a token.
	if !regexp.MustCompile(`(?s)id="access-caddy-dialog".*<code>SESSION_SECRET</code>`).MatchString(page) {
		t.Error("the dialog does not name the app's secrets")
	}
	if strings.Contains(page, f.secretValues["app secret"]) {
		t.Error("the page shows a secret's value")
	}

	// A list set in the dashboard: its entries as the CLI writes them,
	// where it is set, and the actions that take it away, each with its plan.
	if _, err := f.svc.SetAccess(ctx, owner, "galerie", "caddy", officeList); err != nil {
		t.Fatal(err)
	}
	a = accessOf(t, f)
	page = getPage(t, f, "/apps/galerie/domains")
	open, err := f.svc.PlanAccessChange(ctx, owner, "galerie", "caddy", &api.ServiceAccessRequest{Everybody: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	clear, err := f.svc.PlanAccessChange(ctx, owner, "galerie", "caddy", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(open.Opens) == 0 || len(clear.Opens) == 0 {
		t.Fatalf("the plans open nothing: %+v %+v", open, clear)
	}
	for _, want := range []string{">" + components.StatusLimited.Word + "<", "<code>ips=203.0.113.0/24</code>",
		htmlEsc("set in the dashboard; the spec file's: everybody"),
		`id="access-caddy-open-dialog"`, `id="access-caddy-clear-dialog"`, markedHTML(open.Opens[0]), markedHTML(clear.Opens[0]),
		`action="/apps/galerie/access/clear"`, `name="everybody" value="yes"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Domains section with a list lacks %q", want)
		}
	}
	for _, action := range []string{"/apps/galerie/access/preview", "/apps/galerie/access", "/apps/galerie/access/clear"} {
		if got := hiddenValue(page, action, "from"); got != a.Digest {
			t.Errorf("%s: from = %q, want the shown list's %q", action, got, a.Digest)
		}
	}
	// The change starts from the list it shows.
	if !strings.Contains(page, ">ips=203.0.113.0/24</textarea>") {
		t.Error("the dialog's entries are not the list shown")
	}

	// A list that can't be read is said, with its word, and can be cleared.
	// Its sealed value's last byte changed: it no longer opens.
	if err := storetest.Exec(ctx, f.st, `UPDATE overrides SET value_enc=CAST(substr(value_enc,1,length(value_enc)-1) || `+
		`CASE WHEN substr(value_enc,-1)=x'00' THEN x'01' ELSE x'00' END AS BLOB) WHERE app=? AND path=?`, "galerie", "caddy.expose.allow"); err != nil {
		t.Fatal(err)
	}
	page = getPage(t, f, "/apps/galerie/domains")
	for _, want := range []string{">" + components.StatusUnknown.Word + "<", "(access-unreadable)", `id="access-caddy-clear-dialog"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Domains section with an unreadable list lacks %q", want)
		}
	}
	if strings.Contains(page, ">"+components.StatusEverybody.Word+"<") || strings.Contains(page, ">"+components.StatusLimited.Word+"<") {
		t.Error("an unreadable list is shown as known")
	}
}

// shownRows renders the Domains panel of app shop with rows, to a person
// who may deploy it unless viewer.
func shownRows(t *testing.T, viewer bool, rows ...pages.DomainRow) string {
	t.Helper()
	var b bytes.Buffer
	p := pages.AppProps{Name: "shop", Section: pages.SecDomains, Domains: rows, Actions: pages.AppActions{CanDeploy: !viewer}}
	if err := pages.DomainsPanel(p).Render(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// domainRowOf is the table row of service in a rendered Domains panel.
func domainRowOf(t *testing.T, b, service string) string {
	t.Helper()
	for _, tr := range regexp.MustCompile(`(?s)<tr>.*?</tr>`).FindAllString(b, -1) {
		if strings.Contains(tr, "<td><b>"+service+"</b></td>") {
			return tr
		}
	}
	t.Fatalf("no row for %s", service)
	return ""
}

func badgeOf(s components.Status) string { return ">" + s.Word + "<" }

// Each service says why its own tokens are refused, from its own gate word:
// Closed only for the ingress node's words, with which its whole host is
// the fixed 403; an app's word (a token not admitted, a gate closed until a
// deploy) marks only the services it touches, and never as Closed. A word
// no page knows is Unknown. What a server says is escaped.
func TestAccessRowSaysEachServicesGate(t *testing.T) {
	exposed := func(service string, gate string, allow ...api.AccessEntry) api.ExposedDomain {
		return api.ExposedDomain{Service: service, Domain: service + ".example.net", FileDomain: service + ".example.net",
			Access: api.ServiceAccess{Service: service, Allow: allow, FileEverybody: true, Digest: "d-" + service, Gate: gate}}
	}
	office, gate := api.AccessEntry{IPs: []string{"203.0.113.0/24"}}, api.AccessEntry{Token: "GATE"}

	// A token of admin not admitted: admin's tokens are refused, its
	// sibling api is served in full.
	b := shownRows(t, false, accessRow(exposed("admin", api.GateTokenNotAdmitted, gate)), accessRow(exposed("api", "", office, gate)))
	admin, apiRow := domainRowOf(t, b, "admin"), domainRowOf(t, b, "api")
	if !strings.Contains(admin, badgeOf(components.StatusTokensRefused)) || !strings.Contains(admin, "("+api.GateTokenNotAdmitted+")") ||
		strings.Contains(admin, badgeOf(components.StatusClosed)) {
		t.Errorf("admin, a token not admitted: %s", admin)
	}
	if !strings.Contains(apiRow, badgeOf(components.StatusLimited)) || strings.Contains(apiRow, "token-not-admitted") ||
		strings.Contains(apiRow, badgeOf(components.StatusClosed)) || strings.Contains(apiRow, badgeOf(components.StatusTokensRefused)) {
		t.Errorf("api, fully served: %s", apiRow)
	}
	// The app's gate closed until a deploy: its tokens are refused, its
	// addresses still admit.
	b = shownRows(t, false, accessRow(exposed("api", api.GateClosedUntilDeploy, office, gate)))
	if r := domainRowOf(t, b, "api"); !strings.Contains(r, badgeOf(components.StatusTokensRefused)) || !strings.Contains(r, "("+api.GateClosedUntilDeploy+")") {
		t.Errorf("api, closed until a deploy: %s", r)
	}
	// The ingress node can't check tokens: every service with a token is
	// Closed, a service of addresses alone is not.
	b = shownRows(t, false, accessRow(exposed("admin", api.GateAgentTooOld, gate)), accessRow(exposed("www", "", office)))
	if r := domainRowOf(t, b, "admin"); !strings.Contains(r, badgeOf(components.StatusClosed)) || !strings.Contains(r, "("+api.GateAgentTooOld+")") {
		t.Errorf("admin, the node too old: %s", r)
	}
	if r := domainRowOf(t, b, "www"); !strings.Contains(r, badgeOf(components.StatusLimited)) {
		t.Errorf("www, addresses alone: %s", r)
	}
	b = shownRows(t, false, accessRow(exposed("admin", "a-word-of-later", gate)))
	if r := domainRowOf(t, b, "admin"); !strings.Contains(r, badgeOf(components.StatusUnknown)) || strings.Contains(r, "a-word-of-later") {
		t.Errorf("admin, a word no page knows: %s", r)
	}

	row := accessRow(exposed("web", "", office, gate))
	row.Open = &pages.AccessPlanView{Service: "web", From: "d1", Opens: []string{"opens it to `<script>`"}, Now: []string{"<i>"}}
	row.Access = append(row.Access, "<b>x")
	b = shownRows(t, false, row)
	for _, bad := range []string{"<b>x", "<script>", "<i>"} {
		if strings.Contains(b, bad) {
			t.Errorf("server text %q is not escaped", bad)
		}
	}
}

// Who may not deploy the app sees who may reach each service, and is
// offered no change: no action, plan or tick box, and nothing is planned.
func TestAccessHiddenWithoutDeploy(t *testing.T) {
	f := domainsFixture(t)
	if _, err := f.svc.SetAccess(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", "caddy", officeList); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, f.account(t, "vera", api.RoleViewer))
	page := getPage(t, f, "/apps/galerie/domains")
	if !strings.Contains(page, badgeOf(components.StatusLimited)) || !strings.Contains(page, "<code>ips=203.0.113.0/24</code>") {
		t.Error("a viewer does not see who may reach caddy")
	}
	for _, not := range []string{"access-caddy-dialog", "access-caddy-open-dialog", "access-caddy-clear-dialog", "Change who may reach it",
		"Open to everybody", "Back to the file", "It opens:", `action="/apps/galerie/access`} {
		if strings.Contains(page, not) {
			t.Errorf("a viewer is offered %q", not)
		}
	}
}

// A service without a domain is reached by nothing through the edge: no
// change of its list is offered, and the page says why.
func TestAccessNeedsADomain(t *testing.T) {
	row := accessRow(api.ExposedDomain{Service: "inner", Access: api.ServiceAccess{Service: "inner", Everybody: true, FileEverybody: true, Digest: "d"}})
	b := domainRowOf(t, shownRows(t, false, row), "inner")
	if strings.Contains(b, "access-inner-dialog") || strings.Contains(b, "Change who may reach it") || strings.Contains(b, "Open to everybody") {
		t.Errorf("a service without a domain is offered a change: %s", b)
	}
	if !strings.Contains(b, "has no domain, so nothing reaches it through the edge") {
		t.Errorf("the row does not say why: %s", b)
	}
}

// Every change is confirmed, and made from the list shown: nothing changes
// without the tick or the from.
func TestAccessEditNeedsConfirmation(t *testing.T) {
	f := domainsFixture(t)
	a := accessOf(t, f)
	before := f.auditCount(t)
	for _, c := range []struct {
		path string
		form url.Values
		to   string
		says string
	}{
		{"/apps/galerie/access", url.Values{"service": {"caddy"}, "entries": {"ips=203.0.113.0/24"}, "from": {a.Digest}}, "#access-caddy-notice", "Tick the confirmation"},
		{"/apps/galerie/access", url.Values{"service": {"caddy"}, "everybody": {"yes"}, "from": {a.Digest}}, "#access-caddy-open-notice", "Tick the confirmation"},
		{"/apps/galerie/access/clear", url.Values{"service": {"caddy"}, "from": {a.Digest}}, "#access-caddy-clear-notice", "Tick the confirmation"},
		// Confirmed, but not from a list the page showed.
		{"/apps/galerie/access", url.Values{"service": {"caddy"}, "entries": {"ips=203.0.113.0/24"}, "confirm": {"yes"}}, "#access-caddy-notice", "Preview the change"},
		{"/apps/galerie/access", url.Values{"service": {"caddy"}, "everybody": {"yes"}, "confirm": {"yes"}}, "#access-caddy-open-notice", "Preview the change"},
		{"/apps/galerie/access/clear", url.Values{"service": {"caddy"}, "confirm": {"yes"}}, "#access-caddy-clear-notice", "Preview the change"},
	} {
		res, b := f.hxPost(t, c.path, c.form)
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != c.to || !strings.Contains(b, c.says) {
			t.Errorf("%s %v: %d to %q: %s", c.path, c.form, res.StatusCode, res.Header.Get("HX-Retarget"), b)
		}
	}
	if got := accessOf(t, f); got.Overridden || !got.Everybody {
		t.Errorf("an unconfirmed change applied: %+v", got)
	}
	if n := f.auditCount(t) - before; n != 0 {
		t.Errorf("unconfirmed changes wrote %d audit entries", n)
	}
	// A service that is not there: the refusal goes to the section's notice,
	// the only place the page has for it.
	res, _ := f.hxPost(t, "/apps/galerie/access/clear", url.Values{"service": {"nosuch"}, "from": {"x"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") != "#domains-notice" {
		t.Errorf("unknown service: %d to %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
}

// The preview writes nothing: no route that shows a list or a plan reaches
// a service write, and posting one changes nothing.
func TestAccessPreviewIsARead(t *testing.T) {
	ix := uiIndex(t)
	for _, h := range []string{"UI.accessPreview", "UI.appDomainsPage"} {
		if hit, path := ix.Reaches(h, serviceWrites); hit != "" {
			t.Errorf("%s reaches (*api.Service).%s through %s", h, hit, strings.Join(path, " → "))
		}
	}
	f := domainsFixture(t)
	before, a := f.auditCount(t), accessOf(t, f)
	res, b := f.hxPost(t, "/apps/galerie/access/preview", url.Values{"service": {"caddy"}, "entries": {"ips=203.0.113.0/24"}, "from": {a.Digest}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, b)
	}
	if got := accessOf(t, f); got.Overridden || got.Digest != a.Digest {
		t.Errorf("a preview changed the list: %+v", got)
	}
	if n := f.auditCount(t) - before; n != 0 {
		t.Errorf("a preview wrote %d audit entries", n)
	}
}

// The whole change: preview in the dialog, what it closes and opens, then
// the confirmed change from the list shown; refusals in the dialog, in the
// server's words, never repeating what was typed.
func TestAccessChangedFromTheDialog(t *testing.T) {
	f := domainsFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)
	a := accessOf(t, f)

	typed := "ips=203.0.113.0/24\r\n\r\n  ips=198.51.100.0/24+2001:db8::/48  \r\n"
	res, b := f.hxPost(t, "/apps/galerie/access/preview", url.Values{"service": {"caddy"}, "entries": {typed}, "from": {a.Digest}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, b)
	}
	req := api.ServiceAccessRequest{Allow: []api.AccessEntry{{IPs: []string{"203.0.113.0/24"}}, {IPs: []string{"198.51.100.0/24", "2001:db8::/48"}}}}
	plan, err := f.svc.PlanAccessChange(ctx, owner, "galerie", "caddy", &req, a.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Closes) == 0 {
		t.Fatalf("a first list closes nothing: %+v", plan)
	}
	for _, want := range []string{markedHTML(plan.Closes[0]), "everybody", "<code>ips=198.51.100.0/24+2001:db8::/48</code>",
		`action="/apps/galerie/access"`, `name="confirm"`, `id="access-caddy-notice"`,
		`<input type="hidden" name="entries" value="ips=203.0.113.0/24"`, `<input type="hidden" name="entries" value="ips=198.51.100.0/24+2001:db8::/48"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	if got := hiddenValue(b, "/apps/galerie/access", "from"); got != plan.From.Digest {
		t.Errorf("the confirmation's from = %q, want the plan's %q", got, plan.From.Digest)
	}

	// Confirmed: stored, audited as the UI's, redeployed; the answer is the
	// section with the new list.
	form := url.Values{"service": {"caddy"}, "entries": {"ips=203.0.113.0/24", "ips=198.51.100.0/24+2001:db8::/48"}, "from": {plan.From.Digest}, "confirm": {"yes"}}
	res, b = f.hxPost(t, "/apps/galerie/access", form)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, b)
	}
	got := accessOf(t, f)
	if !got.Overridden || got.Everybody || len(got.Allow) != 2 || got.Allow[1].IPs[1] != "2001:db8::/48" {
		t.Errorf("after the change: %+v", got)
	}
	ds, _ := f.svc.Deployments(ctx, owner, "galerie", 1)
	for _, want := range []string{`id="domains-panel"`, ds[0].ID, ">" + components.StatusLimited.Word + "<", "<code>ips=198.51.100.0/24+2001:db8::/48</code>"} {
		if !strings.Contains(b, want) {
			t.Errorf("the answer lacks %q", want)
		}
	}
	if es := f.auditOf(t, "access.set"); len(es) != 1 || es[0].Source != api.SourceUI {
		t.Errorf("access.set audit = %+v", es)
	}

	// The same confirmation again is from a list that is no longer there:
	// refused in the dialog with the server's words, nothing changed.
	before := f.auditCount(t)
	form.Set("entries", "ips=192.0.2.0/24")
	res, b = f.hxPost(t, "/apps/galerie/access", form)
	if res.StatusCode != http.StatusConflict || res.Header.Get("HX-Retarget") != "#access-caddy-notice" || !strings.Contains(b, "changed meanwhile") {
		t.Errorf("stale from: %d to %q: %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	if n := f.auditCount(t) - before; n != 0 || len(accessOf(t, f).Allow) != 2 {
		t.Errorf("a stale change applied (%d audit entries)", n)
	}

	// A list the server would refuse is refused in the CLI's words, in the
	// dialog's plan, and a value pasted for a name is not repeated.
	cliErr, err := spec.ParseAllowList([]string{"ips=10.0.0.1/8"})
	if err == nil {
		t.Fatalf("the CLI's check took %v", cliErr)
	}
	for _, c := range []struct{ entries, says string }{
		{"ips=10.0.0.1/8", err.Error()},
		{"token=" + f.secretValues["app secret"], "is not a secret's name"},
		{"ips=203.0.113.0/24\ntoken=SKLIVE7Q2R9X4M1N8B5V3C6Z0L", "the token of entry 2 of service caddy names no secret of app galerie"},
		{"", "Give at least one entry"},
	} {
		res, b = f.hxPost(t, "/apps/galerie/access/preview", url.Values{"service": {"caddy"}, "entries": {c.entries}, "from": {got.Digest}})
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#access-caddy-plan" || !strings.Contains(b, htmlEsc(c.says)) {
			t.Errorf("%q: %d to %q: %s", c.entries, res.StatusCode, res.Header.Get("HX-Retarget"), b)
		}
		if strings.Contains(b, f.secretValues["app secret"]) || strings.Contains(b, "SKLIVE") {
			t.Errorf("%q: the refusal repeats the value", c.entries)
		}
	}

	// Open to everybody, confirmed from the list shown.
	got = accessOf(t, f)
	res, b = f.hxPost(t, "/apps/galerie/access", url.Values{"service": {"caddy"}, "everybody": {"yes"}, "from": {got.Digest}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("everybody: %d %s", res.StatusCode, b)
	}
	if got = accessOf(t, f); !got.Overridden || !got.Everybody {
		t.Errorf("after everybody: %+v", got)
	}
	// Back to the spec file's list, from the list shown.
	res, b = f.hxPost(t, "/apps/galerie/access/clear", url.Values{"service": {"caddy"}, "from": {got.Digest}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("clear: %d %s", res.StatusCode, b)
	}
	if got = accessOf(t, f); got.Overridden {
		t.Errorf("after the clear: %+v", got)
	}
	if es := f.auditOf(t, "access.clear"); len(es) != 1 || es[0].Source != api.SourceUI {
		t.Errorf("access.clear audit = %+v", es)
	}

	// Without scripts the preview is the page, with the dialog open on it.
	pres := f.post(t, "/apps/galerie/access/preview", url.Values{"service": {"caddy"}, "entries": {"ips=203.0.113.0/24"}, "from": {got.Digest}})
	pb := body(t, pres)
	dialog := regexp.MustCompile(`<dialog id="access-caddy-dialog"[^>]*>`).FindString(pb)
	if pres.StatusCode != http.StatusOK || !strings.Contains(pb, "<html") || !strings.Contains(dialog, " open") || !strings.Contains(pb, `name="confirm"`) {
		t.Errorf("plain preview: %d, dialog %q", pres.StatusCode, dialog)
	}
}

// The Domains page lists an app's routes with their lists, their gate's
// word and that they change by the file alone; a routes-only app is not
// said to have no domain.
func TestDomainsPageShowsRoutes(t *testing.T) {
	var b bytes.Buffer
	p := pages.AppProps{Name: "office", Section: pages.SecDomains, Actions: pages.AppActions{CanDeploy: true},
		Routes: routeRows([]api.RouteAccess{{Route: "back", Domain: "back.example.com", Port: 9100,
			Allow: []api.AccessEntry{{IPs: []string{"203.0.113.10/32"}}}, Gate: api.GatePortClash}})}
	if err := pages.DomainsPanel(p).Render(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, w := range []string{"back", "back.example.com", "9100", "ips=203.0.113.10/32", "(verify-port-clash)", "routes.back.allow"} {
		if !strings.Contains(out, w) {
			t.Errorf("the panel lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "so it has no domain") {
		t.Errorf("a routes-only app is said to have no domain:\n%s", out)
	}
}
