package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The DNS page: the DNS records and tunnel routes SheerGlass created, and
// the delete of a record no app uses. Cloudflare is called for it, so the
// listing is bounded like the zone picker's (a slow Cloudflare gets a
// warning, not a hung page).

// dnsSection is the page's notice section.
const dnsSection = "dns"

// dnsProps reads the page. A Cloudflare that fails or does not answer in
// time becomes a warning banner and an empty list; a failure carries no
// secret (the service's errors never do).
func (u *UI) dnsProps(r *http.Request, q *request) pages.DNSProps {
	p := pages.DNSProps{Layout: u.shell(r, q, "DNS", "dns"), CSRF: q.csrf()}
	if items, err := u.svc.Checklist(r.Context(), q.actor); err == nil {
		for _, it := range items {
			if it.ID == "cloudflare" {
				p.NoCloudflare = !it.Done
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), u.zonesTimeout)
	defer cancel()
	v, err := u.svc.DNS(ctx, q.actor)
	if err != nil {
		_, msg := api.ErrorStatus(err) // an internal error is logged there, and says nothing
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = fmt.Sprintf("Cloudflare did not answer within %s", u.zonesTimeout)
		}
		p.Warnings = append(p.Warnings, pages.WarnLine{Word: "DNS", Message: "The DNS records could not be listed: " + msg})
		return p
	}
	for _, w := range v.Warnings {
		p.Warnings = append(p.Warnings, pages.WarnLine{Word: "Cloudflare", Message: w})
	}
	p.BoxPublished = v.BoxPublished
	for _, h := range v.AssignedHosts {
		row := pages.DNSAssignedRow{Host: h.Host, Subtree: h.Subtree}
		row.Kind, row.State = components.StatusNotInUse.Badge()
		if h.InUse {
			row.Kind, row.State = components.StatusInUse.Badge()
		}
		p.Assigned = append(p.Assigned, row)
	}
	for _, rec := range v.Records {
		row := pages.DNSRecordRow{Zone: rec.Zone, Host: rec.Host, Type: rec.Type, Target: rec.Target,
			App: rec.App, Deployment: rec.Deployment, UsedBy: rec.UsedBy, Created: when(rec.Created), Updated: when(rec.Modified), ZoneID: rec.ZoneID, ID: rec.ID,
			Assigned: rec.Assigned}
		switch {
		case !rec.Managed:
			row.Kind, row.State = components.StatusNotManaged.Badge()
		case rec.Assigned:
			// Published for another organisation: never offered for deletion.
			row.Kind, row.State = components.StatusAssigned.Badge()
		case rec.InUse:
			row.Kind, row.State = components.StatusInUse.Badge()
		default:
			row.Kind, row.State = components.StatusUnused.Badge()
			row.Deletable = true
		}
		p.Records = append(p.Records, row)
	}
	for _, rt := range v.Routes {
		row := pages.DNSRouteRow{Host: rt.Host, App: rt.App, UsedBy: rt.UsedBy, Assigned: rt.Assigned}
		row.Kind, row.State = components.StatusUnused.Badge()
		switch {
		case rt.InUse:
			row.Kind, row.State = components.StatusInUse.Badge()
		case rt.Assigned:
			row.Kind, row.State = components.StatusAssigned.Badge()
		}
		p.Routes = append(p.Routes, row)
	}
	return p
}

// dnsPage lists the records and routes.
func (u *UI) dnsPage(w http.ResponseWriter, r *http.Request, q *request) {
	render(w, r, http.StatusOK, pages.DNS(u.dnsProps(r, q)))
}

// dnsDelete deletes one record the form names, after the owner ticked the
// confirmation: a post without it changes nothing.
func (u *UI) dnsDelete(w http.ResponseWriter, r *http.Request, q *request) {
	var err error
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to delete the record. Nothing was deleted."}
	} else {
		err = u.svc.DeleteDNS(r.Context(), u.actor(q), formValue(r, "zone"), formValue(r, "id"))
	}
	if err == nil {
		http.Redirect(w, r, "/dns", http.StatusSeeOther)
		return
	}
	code, _ := api.ErrorStatus(err)
	n := appNotice(dnsSection, err)
	p := u.dnsProps(r, q)
	p.Notice = &n
	render(w, r, code, pages.DNS(p))
}
