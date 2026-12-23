package ui

import (
	"log"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The operator's box pages: which organisations may use each node, which
// hosts of the box's zones are assigned to which organisation, and the
// box's own secrets. Every action is an operator's: the platform guard
// answers anyone else 404, and the service checks the operator flag again
// (and refuses an agent).

// platformOrgChoices are every organisation, by slug, for the pages'
// selects.
func (u *UI) platformOrgChoices(r *http.Request, q *request) ([]pages.OrgOption, error) {
	orgs, err := u.svc.PlatformOrgs(r.Context(), q.actor)
	if err != nil {
		return nil, err
	}
	out := make([]pages.OrgOption, 0, len(orgs))
	for _, o := range orgs {
		out = append(out, pages.OrgOption{Slug: o.Slug, Name: o.Name})
	}
	return out, nil
}

// platformNodesPage is /platform/nodes.
func (u *UI) platformNodesPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.platformNodesWith(w, r, q, http.StatusOK, nil)
}

// platformNodesWith renders the nodes page with a note or a refusal.
func (u *UI) platformNodesWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	ns, err := u.svc.PlatformNodes(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	orgs, err := u.platformOrgChoices(r, q)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.PlatformNodesProps{Layout: u.platformShell(r, q, "Nodes", "platform-nodes"), CSRF: q.csrf(), Notice: n}
	for _, nd := range ns {
		row := platformNodeRow(nd, orgs)
		row.Proved = u.proved(q)
		p.Rows = append(p.Rows, row)
	}
	render(w, r, code, pages.PlatformNodes(p))
}

// platformAnswer ends a platform action: a refusal, or the note of what it
// did, on the page again.
func (u *UI) platformAnswer(w http.ResponseWriter, r *http.Request, q *request, err error, done string, again func(code int, n *pages.Notice)) {
	if err != nil {
		code, _ := api.ErrorStatus(err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		n := appNotice(secPlatform, err)
		again(code, &n)
		return
	}
	again(http.StatusOK, &pages.Notice{Section: secPlatform, Message: done})
}

// platformGrantNode lets an organisation (form: org) place its apps on the
// node.
func (u *UI) platformGrantNode(w http.ResponseWriter, r *http.Request, q *request) {
	node, org := r.PathValue("node"), formValue(r, "org")
	err := u.proveTypedOperator(r, q)
	var res api.NodeGrantResult
	if err == nil {
		res, err = u.svc.GrantNode(r.Context(), q.actor, node, org)
	}
	done := "Granted " + node + " to " + org + "."
	if res.KeyApproval != "" {
		done = "Granted " + node + " to " + org + ". It waits for an owner of " + org + " to approve its key " + res.KeyApproval +
			" (sheerglass nodes approve-key " + node + " " + res.KeyApproval + ", or their Nodes page): none of " + org + "'s apps goes there until then."
	}
	u.platformAnswer(w, r, q, err, done, u.answerOn(w, r, q, func(code int, n *pages.Notice) { u.platformNodesWith(w, r, q, code, n) }))
}

// platformRevokeNode ends an organisation's (form: org) use of the node,
// after the box was ticked.
func (u *UI) platformRevokeNode(w http.ResponseWriter, r *http.Request, q *request) {
	node, org := r.PathValue("node"), formValue(r, "org")
	var err error
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to revoke the node. Nothing was changed."}
	} else {
		err = u.svc.RevokeNodeGrant(r.Context(), q.actor, node, org)
	}
	u.platformAnswer(w, r, q, err, "Revoked "+node+" from "+org+".", u.answerOn(w, r, q, func(code int, n *pages.Notice) { u.platformNodesWith(w, r, q, code, n) }))
}

// platformHostsPage is /platform/hosts.
func (u *UI) platformHostsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.platformHostsWith(w, r, q, http.StatusOK, nil)
}

// platformHostsWith renders the hosts page with a note or a refusal.
func (u *UI) platformHostsWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	hs, err := u.svc.PlatformHosts(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	orgs, err := u.platformOrgChoices(r, q)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.PlatformHostsProps{Layout: u.platformShell(r, q, "Hosts", "platform-hosts"), CSRF: q.csrf(), Notice: n, Orgs: orgs}
	for _, h := range hs {
		p.Rows = append(p.Rows, pages.PlatformHostRow{Host: h.Host, Subtree: h.Subtree, Org: h.Org, InUse: h.InUse,
			Created: stamp(h.CreatedAt, ""), CreatedBy: h.CreatedBy})
	}
	render(w, r, code, pages.PlatformHosts(p))
}

// platformAssignHost assigns a host (form: host, subtree, org) to an
// organisation.
func (u *UI) platformAssignHost(w http.ResponseWriter, r *http.Request, q *request) {
	host, org := formValue(r, "host"), formValue(r, "org")
	_, err := u.svc.AssignHost(r.Context(), q.actor, host, api.HostAssignRequest{Org: org, Subtree: formValue(r, "subtree") == "yes"})
	u.platformAnswer(w, r, q, err, "Assigned "+host+" to "+org+".", func(code int, n *pages.Notice) { u.platformHostsWith(w, r, q, code, n) })
}

// platformUnassignHost ends a host's assignment, after the box was ticked.
func (u *UI) platformUnassignHost(w http.ResponseWriter, r *http.Request, q *request) {
	host := r.PathValue("host")
	var err error
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to unassign the host. Nothing was changed."}
	} else {
		err = u.svc.UnassignHost(r.Context(), q.actor, host)
	}
	u.platformAnswer(w, r, q, err, "Unassigned "+host+".", func(code int, n *pages.Notice) { u.platformHostsWith(w, r, q, code, n) })
}

// platformSetSecret stores or rotates one of the box's own secrets (form:
// name, value). The value is write-only: no answer, log or audit entry
// carries it, and the form is never filled back in.
func (u *UI) platformSetSecret(w http.ResponseWriter, r *http.Request, q *request) {
	name := formValue(r, "name")
	notice, err := u.svc.SetPlatformSecret(r.Context(), q.actor, name, r.PostFormValue("value"))
	u.platformAnswer(w, r, q, err, "Set the box secret "+name+"."+after(notice), func(code int, n *pages.Notice) { u.platformOverviewWith(w, r, q, code, n) })
}
