package ui

import (
	"log"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// The organisation's own actions, on the Account page: renaming it (its
// slug and display name) and deleting it. Each is offered to whoever the
// service would let do it; the service checks again.

// orgActions are what the Account page's Organisation panel offers q's
// actor: Rename with org.write, Delete with org.delete, never for the
// box's default organisation (the service refuses it).
func (u *UI) orgActions(q *request) (rename, del bool) {
	rename = q.actor.HoldsAll(authz.SetOf(authz.OrgWrite))
	if q.actor.HoldsAll(authz.SetOf(authz.OrgDelete)) {
		if o, ok := u.orgReads(q.actor); ok {
			del = !o.isDefault()
		}
	}
	return rename, del
}

// renameOrg changes the organisation's slug and display name (form: slug,
// name; an empty one stays) and answers with the Account page.
func (u *UI) renameOrg(w http.ResponseWriter, r *http.Request, q *request) {
	err := u.svc.RenameOrg(r.Context(), u.actor(q), formValue(r, "slug"), formValue(r, "name"))
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.accountPageWith(w, r, q, code, n, nil) })
		return
	}
	u.accountPageWith(w, r, q, http.StatusOK, &pages.Notice{Section: secAccount, Message: "Renamed the organisation."}, nil)
}

// deleteOrg deletes the organisation once its slug was typed (form:
// confirm). The service refuses the default organisation and one that
// still has apps or nodes. Its sessions end with it: the browser moves on
// to the account's next organisation, or, with none left, signs out.
func (u *UI) deleteOrg(w http.ResponseWriter, r *http.Request, q *request) {
	ctx := r.Context()
	orgs, err := u.svc.AccountOrgs(ctx, q.sess.AccountID)
	if err != nil {
		internalError(w, err)
		return
	}
	var slug string
	var next *api.OrgView
	for i := range orgs {
		if orgs[i].ID == q.sess.Org {
			slug = orgs[i].Slug
		} else if next == nil {
			next = &orgs[i]
		}
	}
	// The next organisation's session is made only if nothing ended every
	// session of the account meanwhile (a password change, an authenticator
	// replaced or reset, "sign out everywhere").
	stamp, serr := u.sessions.Stamp(ctx, q.cookie)
	if slug == "" || formValue(r, "confirm") != slug {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Type the organisation's slug to delete it. Nothing was changed."}
	} else {
		err = u.svc.DeleteOrg(ctx, u.actor(q))
	}
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.accountPageWith(w, r, q, code, n, nil) })
		return
	}
	if u.afterOrgLeft != nil {
		u.afterOrgLeft()
	}
	if next != nil && serr == nil {
		cookie, cerr := u.sessions.Continue(ctx, q.sess, next.ID, q.actor.Name, api.SessionCredential, session.Unended(q.sess.AccountID, stamp))
		if cerr == nil {
			setCookie(w, r, cookie, int(session.MaxAge.Seconds()))
			redirect(w, r, "/")
			return
		}
		log.Printf("sheerglassd: ui: starting the next organisation's session after deleting one: %v", cerr)
	}
	clearCookie(w, r)
	redirect(w, r, signInPath)
}
