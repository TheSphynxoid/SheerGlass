package ui

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// An app's Domains section: each exposed service's domain, the picker
// (a name under one of the managed zones, read from the settings without
// calling Cloudflare), the preview of a change (PlanDomainChange) and its
// confirmation (SetDomain), and the reset to the spec file's domain
// (ResetDomain). The old host's DNS record is deleted only when the
// confirmation's "also delete the old DNS record" box is ticked (offered
// when the plan found one SheerGlass manages); otherwise the answer links
// to the DNS page, where an unused record can be deleted later.
//
// Who may reach each service is shown beside its domain and changed in
// dialogs: the entries typed one per line in the CLI's form, checked with
// the CLI's own code (spec.ParseAllowList), previewed (PlanAccessChange)
// with what the change closes and opens, then confirmed (SetAccess); opening
// it to everybody and going back to the spec file's list (ClearAccess) are
// confirmed actions of their own, their plans shown with them. Every change
// sends the digest of the list the page showed (from), so one made from a
// list somebody replaced meanwhile is refused, in its dialog.

// confirmRefusal is a change posted without its confirmation.
func confirmRefusal(what string) error {
	return &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to " + what + ". Nothing was changed."}
}

// domainsProps fills the Domains section of p from the app's detail d.
func (u *UI) domainsProps(r *http.Request, q *request, p *pages.AppProps, d api.AppDetail) {
	ctx := r.Context()
	for _, x := range d.Exposed {
		row := accessRow(x)
		if x.Overridden {
			// What a reset would do; not knowing is not fatal.
			if plan, err := u.svc.PlanDomainChange(ctx, q.actor, p.Name, x.Service, ""); err == nil {
				row.ResetGap = plan.Gap
				if plan.OldRecordManaged {
					row.ResetOldRecord = plan.From
				}
			}
		}
		if p.Actions.CanDeploy && row.Host != "" {
			// Only who may change the list is offered a change, with its
			// plans; a service without a domain has none to offer.
			u.accessPlans(r, q, p.Name, &row, x.Access)
		}
		p.Domains = append(p.Domains, row)
	}
	if o, ok := u.orgReads(q.actor); ok {
		// The organisation's settings: an app-scoped member types a whole host.
		p.Zones, p.DefaultZone = o.managedZones(r)
	}
	if len(p.Domains) > 0 {
		p.DomainForm.Service = p.Domains[0].Service
	}
	p.Routes = routeRows(d.Routes)
}

// routeRows are the app's routes as the Domains page lists them: each one's
// list in accessCell's form, its gate's word with it.
func routeRows(rs []api.RouteAccess) []pages.RouteRow {
	var out []pages.RouteRow
	for _, r := range rs {
		row := accessRow(api.ExposedDomain{Service: r.Route, Domain: r.Domain, FileDomain: r.Domain,
			Access: api.ServiceAccess{Service: r.Route, Domain: r.Domain, Everybody: r.Everybody, Allow: r.Allow,
				FileEverybody: r.Everybody, FileAllow: r.Allow, Gate: r.Gate}})
		out = append(out, pages.RouteRow{Route: r.Route, Host: r.Domain, Port: r.Port, Access: row})
	}
	return out
}

// managedZones are the names of the managed zones (cloudflare.zones) and
// the default one (the domain setting, when it is managed; else the
// first). Settings that cannot be read are no zones: the picker then asks
// for a whole host.
func (o orgReader) managedZones(r *http.Request) ([]string, string) {
	v, err := o.setting(r.Context(), "cloudflare.zones")
	if err != nil {
		log.Printf("sheerglassd: ui: managed zones: %v", err)
		return nil, ""
	}
	var zs []config.ZoneConf
	if len(v.Value) > 0 && string(v.Value) != "null" {
		if err := json.Unmarshal(v.Value, &zs); err != nil {
			log.Printf("sheerglassd: ui: managed zones: %v", err)
			return nil, ""
		}
	}
	var names []string
	for _, z := range zs {
		if z.Name != "" && !slices.Contains(names, z.Name) {
			names = append(names, z.Name)
		}
	}
	if len(names) == 0 {
		return nil, ""
	}
	def := names[0]
	if dv, err := o.setting(r.Context(), "domain"); err == nil {
		var d string
		if json.Unmarshal(dv.Value, &d) == nil && slices.Contains(names, d) {
			def = d
		}
	}
	return names, def
}

// domainForm is the picker's post.
func domainForm(r *http.Request) pages.DomainForm {
	return pages.DomainForm{Service: formValue(r, "service"), Name: formValue(r, "name"), Zone: formValue(r, "zone"), Host: formValue(r, "host")}
}

// formHost is the host f names: Host when given, else Name under Zone (the
// zone itself when Name is empty).
func formHost(f pages.DomainForm) string {
	switch {
	case f.Host != "":
		return f.Host
	case f.Zone == "":
		return f.Name
	case f.Name == "":
		return f.Zone
	}
	return f.Name + "." + f.Zone
}

// domainPreview shows what changing a service's domain would do, with its
// confirmation, changing nothing: the Domains panel (htmx) or section.
func (u *UI) domainPreview(w http.ResponseWriter, r *http.Request, q *request) {
	app, f := r.PathValue("app"), domainForm(r)
	host := formHost(f)
	var plan api.DomainPlan
	err := error(&api.ServiceError{Kind: api.KindInvalid, Message: "Type the host name to move to."})
	if host != "" {
		plan, err = u.svc.PlanDomainChange(r.Context(), q.actor, app, f.Service, host)
	}
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secDomains}, err)
		return
	}
	p, err := u.appProps(r, q, app, secDomains)
	if err != nil {
		appFailed(w, err)
		return
	}
	p.DomainForm = f
	p.Plan = &pages.DomainPlanView{Service: f.Service, Host: host, From: plan.From, To: plan.To, ZoneFrom: plan.ZoneFrom,
		ZoneTo: plan.ZoneTo, OldRecordKept: plan.OldRecordKept, OldRecordManaged: plan.OldRecordManaged, Gap: plan.Gap}
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.DomainsPanel(p))
		return
	}
	render(w, r, http.StatusOK, pages.App(p))
}

// setDomain moves a service to the previewed host once confirmed: the
// override is stored and the app redeployed with its current images; with
// delete_old ticked, the old host's DNS record is deleted after.
func (u *UI) setDomain(w http.ResponseWriter, r *http.Request, q *request) {
	app, svc, host := r.PathValue("app"), formValue(r, "service"), formValue(r, "host")
	deleteOld := formValue(r, "delete_old") == "yes"
	var plan api.DomainPlan
	var res api.DomainChangeResponse
	var err error
	switch {
	case formValue(r, "confirm") != "yes":
		err = confirmRefusal("change the domain")
	case host == "":
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "No host given. Nothing was changed."}
	default:
		// The plan names the host left behind, for the answer.
		if plan, err = u.svc.PlanDomainChange(r.Context(), q.actor, app, svc, host); err == nil {
			res, err = u.svc.SetDomain(r.Context(), u.actor(q), app, svc, host, deleteOld)
		}
	}
	u.appAnswer(w, r, q, app, domainAnswer(fmt.Sprintf("%s now answers on %s", svc, host), plan, deleteOld, res), err)
}

// resetDomain puts a service back on the spec file's domain once
// confirmed, redeploying the app's current images.
func (u *UI) resetDomain(w http.ResponseWriter, r *http.Request, q *request) {
	app, svc := r.PathValue("app"), formValue(r, "service")
	deleteOld := formValue(r, "delete_old") == "yes"
	var plan api.DomainPlan
	var res api.DomainChangeResponse
	var err error
	if formValue(r, "confirm") != "yes" {
		err = confirmRefusal("reset the domain")
	} else if plan, err = u.svc.PlanDomainChange(r.Context(), q.actor, app, svc, ""); err == nil {
		res, err = u.svc.ResetDomain(r.Context(), u.actor(q), app, svc, deleteOld)
	}
	u.appAnswer(w, r, q, app, domainAnswer(fmt.Sprintf("%s is back on the spec file's domain, %s", svc, plan.To), plan, deleteOld, res), err)
}

// domainAnswer is a domain change's answer: what moved and the redeploy,
// its warnings (a delete of the old record that did not happen among
// them), and the way to the DNS page when the old record is still there.
func domainAnswer(moved string, plan api.DomainPlan, deleteOld bool, res api.DomainChangeResponse) answered {
	a := answered{section: secDomains, stay: true, details: res.Warnings,
		note: fmt.Sprintf("%s: redeploying the current images as %s.", moved, res.DeploymentID)}
	switch {
	case res.OldRecordDeleted:
		a.note += fmt.Sprintf(" The DNS record of %s was deleted.", plan.From)
	case plan.OldRecordKept && plan.From != "":
		text := "The DNS record of " + plan.From + " is kept: delete the old record on the DNS page once nothing uses it"
		if deleteOld {
			text = "The DNS record of " + plan.From + " was not deleted (see the warnings): delete it on the DNS page once nothing uses it"
		}
		a.href, a.hrefText = "/dns", text
	}
	return a
}

// accessRow is the row of exposed service x: its domain, and who may reach
// it, with why its tokens are refused when they are (its own gate word).
func accessRow(x api.ExposedDomain) pages.DomainRow {
	a := x.Access
	row := pages.DomainRow{Service: x.Service, Host: x.Domain, FileHost: x.FileDomain, Overridden: x.Overridden,
		Access: accessLines(a.Allow), Everybody: a.Everybody && !a.Unreadable, AccessOverridden: a.Overridden,
		FileAccess: accessLines(a.FileAllow), FileEverybody: a.FileEverybody, AccessUnreadable: a.Unreadable, AccessDigest: a.Digest}
	if a.Gate != "" {
		row.AccessGate = a.Gate
		row.AccessGateNote, row.AccessHostClosed = gateNote(a.Gate)
	}
	return row
}

// gateNote is what a service's gate word means, in the page's own words
// with the word in parentheses, and whether its whole host is the fixed
// 403 (one of the ingress node's words); "" for a word the page does not
// know.
func gateNote(word string) (string, bool) {
	switch word {
	case api.GateAgentTooOld, api.GateNoNodeKey, api.GateKeyMissing, api.GateKeyUnreadable, api.GatePortClash,
		api.GateGatewayUnknown, api.GateGatewayRefused:
		return fmt.Sprintf("Every request to it gets the edge's 403 (%s): the ingress node can't check tokens; "+
			"`sheerglass status` says why and what to do.", word), true
	case api.GateNotListening:
		return fmt.Sprintf("Requests that carry a token, and its tailnet entries, get the edge's 403 (%s): the ingress node's verifier "+
			"can't listen at its port; `sheerglass status` says what to do. Its entries of addresses still admit.", word), false
	case api.GateTokenNotAdmitted:
		return fmt.Sprintf("A token its list names is refused (%s): its secret was deleted, or set to a value that can be no token; "+
			"set it again (`sheerglass secret set`). Its entries without that token still admit.", word), false
	case api.GateClosedUntilDeploy:
		return fmt.Sprintf("Its tokens are refused (%s): a token was set or deleted while its record couldn't be read, so SheerGlass closed "+
			"its gate; deploy the app again to open it. Its entries without a token still admit.", word), false
	}
	return "", false
}

// accessLines are the entries of l as the CLI writes them.
func accessLines(l []api.AccessEntry) []string {
	out := make([]string, 0, len(l))
	for _, e := range l {
		out = append(out, e.AllowEntry().String())
	}
	return out
}

// accessShown is a list in a plan: its entries, or "everybody", or that it
// can't be read; and where it is set.
func accessShown(a api.ServiceAccess) (entries []string, where string) {
	switch {
	case a.Unreadable:
		return []string{"a list that can't be read"}, "set in the dashboard"
	case a.Everybody:
		entries = []string{"everybody"}
	default:
		entries = accessLines(a.Allow)
	}
	if a.Overridden {
		return entries, "set in the dashboard"
	}
	return entries, "the spec file's"
}

// accessPlanView is plan as its dialog shows it; entries is the new list,
// as its confirmation sends it.
func accessPlanView(service string, plan api.AccessPlan, entries []string) *pages.AccessPlanView {
	v := &pages.AccessPlanView{Service: service, From: plan.From.Digest, Entries: entries, Opens: plan.Opens, Closes: plan.Closes}
	v.Now, v.NowWhere = accessShown(plan.From)
	v.After, v.AfterWhere = accessShown(plan.To)
	return v
}

// accessPlans offers, on row, opening its service to everybody (unless
// everybody reaches it) and going back to the spec file's list (when the
// dashboard's replaces it), each with its plan from the list a shows. A plan
// that can't be made is said in its dialog, not fatal.
func (u *UI) accessPlans(r *http.Request, q *request, app string, row *pages.DomainRow, a api.ServiceAccess) {
	plan := func(req *api.ServiceAccessRequest) *pages.AccessPlanView {
		p, err := u.svc.PlanAccessChange(r.Context(), q.actor, app, row.Service, req, a.Digest)
		if err != nil {
			_, msg := api.ErrorStatus(err)
			return &pages.AccessPlanView{Service: row.Service, From: a.Digest, Problem: msg}
		}
		return accessPlanView(row.Service, p, nil)
	}
	if !a.Everybody || a.Unreadable {
		row.Open = plan(&api.ServiceAccessRequest{Everybody: true})
	}
	if a.Overridden {
		row.Clear = plan(nil)
	}
}

// accessEntries reads the entries typed in an access dialog, one per line
// (each value of the field, split into lines; blank lines left out), with
// the CLI's own check: the list as the request sends it, and each entry as
// the CLI writes it.
func accessEntries(r *http.Request) ([]api.AccessEntry, []string, error) {
	var lines []string
	for _, v := range r.PostForm["entries"] {
		for _, l := range strings.Split(v, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
	}
	if len(lines) == 0 {
		return nil, nil, &api.ServiceError{Kind: api.KindInvalid, Message: "Give at least one entry, one per line; to let everybody reach the service, use Open to everybody. Nothing was changed."}
	}
	l, err := spec.ParseAllowList(lines)
	if err != nil {
		return nil, nil, &api.ServiceError{Kind: api.KindInvalid, Message: err.Error() + ". Nothing was changed."}
	}
	allow, shown := make([]api.AccessEntry, len(l)), make([]string, len(l))
	for i, e := range l {
		allow[i], shown[i] = api.AccessEntryOf(e), e.String()
	}
	return allow, shown, nil
}

// accessErrTo is where a refusal of an access form of app's service goes:
// part of the service's dialog (pages.AccessPlace), or the section's notice
// when the app exposes no such service, as the page then has no such dialog.
func (u *UI) accessErrTo(r *http.Request, q *request, app, service, part string) string {
	as, err := u.svc.AppAccess(r.Context(), q.actor, app)
	if err != nil || !slices.ContainsFunc(as, func(a api.ServiceAccess) bool { return a.Service == service }) {
		return ""
	}
	return "#" + pages.AccessPlace(service, part)
}

// notShownRefusal is a change posted without the digest of the list it was
// planned from.
func notShownRefusal() error {
	return &api.ServiceError{Kind: api.KindInvalid, Message: "Preview the change first: it is made only from the list the page showed. Nothing was changed."}
}

// accessPreview shows, in the service's dialog, what changing who may reach
// it to the typed entries would do, with its confirmation, changing
// nothing; without scripts, the section with the dialog open.
func (u *UI) accessPreview(w http.ResponseWriter, r *http.Request, q *request) {
	app, svc := r.PathValue("app"), formValue(r, "service")
	var plan api.AccessPlan
	allow, shown, err := accessEntries(r)
	if err == nil {
		plan, err = u.svc.PlanAccessChange(r.Context(), q.actor, app, svc, &api.ServiceAccessRequest{Allow: allow}, formValue(r, "from"))
	}
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secDomains, errTo: u.accessErrTo(r, q, app, svc, "plan")}, err)
		return
	}
	v := accessPlanView(svc, plan, shown)
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.AccessPlanBox(app, q.csrf(), *v))
		return
	}
	p, err := u.appProps(r, q, app, secDomains)
	if err != nil {
		appFailed(w, err)
		return
	}
	p.AccessEdit = v
	render(w, r, http.StatusOK, pages.App(p))
}

// setAccess changes who may reach a service once confirmed, from the list
// the page showed (from): to the entries previewed, or with everybody=yes to
// everybody. The override is stored with the app's redeploy.
func (u *UI) setAccess(w http.ResponseWriter, r *http.Request, q *request) {
	app, svc, from := r.PathValue("app"), formValue(r, "service"), formValue(r, "from")
	everybody := formValue(r, "everybody") == "yes"
	part, what := "notice", "change who may reach the service"
	if everybody {
		part, what = "open-notice", "open the service to everybody"
	}
	var res api.AccessChangeResponse
	var err error
	req := api.ServiceAccessRequest{Everybody: everybody, From: from}
	switch {
	case formValue(r, "confirm") != "yes":
		err = confirmRefusal(what)
	case from == "":
		err = notShownRefusal()
	case !everybody:
		req.Allow, _, err = accessEntries(r)
	}
	if err == nil {
		res, err = u.svc.SetAccess(r.Context(), u.actor(q), app, svc, req)
	}
	u.accessAnswer(w, r, q, app, svc, part, "Who may reach "+svc+" is changed", res, err)
}

// clearAccess puts a service back on the spec file's list once confirmed,
// from the list the page showed (from).
func (u *UI) clearAccess(w http.ResponseWriter, r *http.Request, q *request) {
	app, svc, from := r.PathValue("app"), formValue(r, "service"), formValue(r, "from")
	var res api.AccessChangeResponse
	var err error
	switch {
	case formValue(r, "confirm") != "yes":
		err = confirmRefusal("put the service back on the spec file's list")
	case from == "":
		err = notShownRefusal()
	default:
		res, err = u.svc.ClearAccess(r.Context(), u.actor(q), app, svc, from)
	}
	u.accessAnswer(w, r, q, app, svc, "clear-notice", svc+" is back on the spec file's list", res, err)
}

// accessAnswer answers a change of who may reach app's service: what
// changed and the redeploy, with its warnings; a refusal goes to part of the
// service's dialogs (accessErrTo).
func (u *UI) accessAnswer(w http.ResponseWriter, r *http.Request, q *request, app, svc, part, changed string, res api.AccessChangeResponse, err error) {
	a := answered{section: secDomains, stay: true, details: res.Warnings,
		note: fmt.Sprintf("%s: redeploying the current images as %s.", changed, res.DeploymentID)}
	if err != nil {
		a.errTo = u.accessErrTo(r, q, app, svc, part)
	}
	u.appAnswer(w, r, q, app, a, err)
}
