package ui

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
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

// confirmRefusal is a change posted without its confirmation.
func confirmRefusal(what string) error {
	return &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to " + what + ". Nothing was changed."}
}

// domainsProps fills the Domains section of p from the app's detail d.
func (u *UI) domainsProps(r *http.Request, q *request, p *pages.AppProps, d api.AppDetail) {
	ctx, org := r.Context(), q.sess.Org
	for _, x := range d.Exposed {
		row := pages.DomainRow{Service: x.Service, Host: x.Domain, FileHost: x.FileDomain, Overridden: x.Overridden}
		if x.Overridden {
			// What a reset would do; not knowing is not fatal.
			if plan, err := u.svc.PlanDomainChange(ctx, org, p.Name, x.Service, ""); err == nil {
				row.ResetGap = plan.Gap
				if plan.OldRecordManaged {
					row.ResetOldRecord = plan.From
				}
			}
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
		plan, err = u.svc.PlanDomainChange(r.Context(), q.sess.Org, app, f.Service, host)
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
		if plan, err = u.svc.PlanDomainChange(r.Context(), q.sess.Org, app, svc, host); err == nil {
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
	} else if plan, err = u.svc.PlanDomainChange(r.Context(), q.sess.Org, app, svc, ""); err == nil {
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
