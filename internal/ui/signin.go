package ui

import (
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/a-h/templ"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// routeOf is the route pattern r matched, for logs: never its path, which
// may carry a secret (an invite code).
func routeOf(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return "(no route)"
}

// render writes c as an HTML page with status code.
func render(w http.ResponseWriter, r *http.Request, code int, c templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := c.Render(r.Context(), w); err != nil {
		log.Printf("sheerglassd: ui: render %s: %v", routeOf(r), err)
	}
}

// versionForAnyone is the version as a page that needs no session shows it:
// empty on the public surface, where it isn't told to strangers.
func (u *UI) versionForAnyone() string {
	if u.surface.IsPublic() {
		return ""
	}
	return u.version
}

// signInProps is the sign-in page's props: the box's state decides whether
// it points at claim-owner.
func (u *UI) signInProps(r *http.Request) pages.SignInProps {
	p := pages.SignInProps{Assets: u.assets, Version: u.versionForAnyone()}
	has, err := u.svc.HasAccounts(r.Context())
	if err != nil {
		log.Printf("sheerglassd: ui: %v", err)
		return p
	}
	p.NoAccounts = !has
	return p
}

// signInPage shows the sign-in form, or sends a signed-in browser home (or
// back to the consent page it came from: next, checked by safeNext).
func (u *UI) signInPage(w http.ResponseWriter, r *http.Request, _ *request) {
	next := safeNext(r.URL.Query().Get("next"))
	if c := cookieValue(r); c != "" {
		if _, err := u.sessions.Lookup(r.Context(), c); err == nil {
			to := "/"
			if next != "" {
				to = next
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
	}
	p := u.signInProps(r)
	p.Next = next
	render(w, r, http.StatusOK, pages.SignInPage(p))
}

// remoteIP is the address r came from, without its port: what sign-in and
// invite limits count under (api.ClientAddr: the ingress's word on the
// public listener, the TCP peer on the private one).
func remoteIP(r *http.Request) string { return api.ClientAddr(r) }

// signInRequest is the sign-in of the form's account, password and code
// (spaces in the code, as authenticator apps group it, are dropped).
func signInRequest(r *http.Request) api.SignInRequest {
	return api.SignInRequest{
		Account:  formValue(r, "account"),
		Password: r.PostFormValue("password"),
		TOTP:     strings.Join(strings.Fields(r.PostFormValue("code")), ""),
		Addr:     remoteIP(r),
	}
}

// errNoOrganisation refuses a sign-in of an account that belongs to no
// organisation: a session acts in one.
var errNoOrganisation = errors.New("This account is not a member of any organisation yet, so there is nothing to show. Ask an owner for an invite.")

// startSession ends the session the browser holds (a sign-in always
// replaces it) and starts one for the account in the first of its
// organisations (by name), setting the cookie; an operator with no
// organisation gets a platform session and lands on /platform. name is the account's name
// as the sign-in checked it. next, when set (already checked by safeNext),
// is where a session in an organisation lands instead of the Overview.
func (u *UI) startSession(w http.ResponseWriter, r *http.Request, res api.SignInResult, name, next string) error {
	org, to := "", "/"
	switch {
	case len(res.Orgs) > 0:
		org = res.Orgs[0].ID
		if next != "" {
			to = next
		}
	case res.Operator && !api.IsPublic(r.Context()):
		// (Not on the public listener: the platform views are private, so a
		// session of no organisation would have nothing to show there.)
		// An operator of no organisation has the platform views alone.
		org, to = api.PlatformSessionOrg, platformPath
	default:
		return errNoOrganisation
	}
	if prior := cookieValue(r); prior != "" {
		if _, err := u.sessions.Lookup(r.Context(), prior); err == nil {
			if err := u.sessions.Delete(r.Context(), prior); err != nil {
				return err
			}
		}
	}
	// Only while the password is still the one checked: a change that
	// committed meanwhile ended every other sign-in.
	cookie, err := u.sessions.SignedIn(r.Context(), org, res.AccountID, name, res.StillValid)
	if err != nil {
		return err
	}
	setCookie(w, r, cookie, int(session.MaxAge.Seconds()))
	http.Redirect(w, r, to, http.StatusSeeOther)
	return nil
}

// signIn checks the form's account, password and authenticator code like
// the API's sign-in does, and starts a session in the account's first
// organisation. Any refusal is the one answer, 401 with the form again;
// neither the password nor the code is ever echoed. An account whose
// authenticator is not set up yet is refused like a wrong password: the
// page links to the set-up. A session the browser already holds is ended
// first, so a sign-in always replaces it.
func (u *UI) signIn(w http.ResponseWriter, r *http.Request, _ *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	req := signInRequest(r)
	res, err := u.svc.SignIn(r.Context(), req)
	p := u.signInProps(r)
	p.Account, p.Next = req.Account, safeNext(r.PostFormValue("next"))
	switch {
	case api.IsUnauthenticated(err):
		log.Printf("sheerglassd: ui: refused a sign-in from %s", remoteIP(r))
		p.Refused = true
		render(w, r, http.StatusUnauthorized, pages.SignInPage(p))
		return
	case err != nil:
		internalError(w, err)
		return
	}
	switch err := u.startSession(w, r, res, req.Account, p.Next); {
	case api.IsUnauthenticated(err):
		log.Printf("sheerglassd: ui: refused a sign-in from %s: the password changed meanwhile", remoteIP(r))
		p.Refused = true
		render(w, r, http.StatusUnauthorized, pages.SignInPage(p))
	case errors.Is(err, errNoOrganisation):
		p.Message = err.Error()
		render(w, r, http.StatusForbidden, pages.SignInPage(p))
	case err != nil:
		internalError(w, err)
	}
}

// signOut ends this browser's session.
func (u *UI) signOut(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.sessions.Delete(r.Context(), q.cookie); err != nil {
		internalError(w, err)
		return
	}
	clearCookie(w, r)
	redirect(w, r, signInPath)
}

// signOutEverywhere ends every session of the account, in every
// organisation, this one included.
func (u *UI) signOutEverywhere(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.sessions.DeleteAll(r.Context(), q.sess.Org, q.sess.AccountID, q.actor.Name); err != nil {
		internalError(w, err)
		return
	}
	clearCookie(w, r)
	redirect(w, r, signInPath)
}

// switchOrg moves the session to another organisation the account is a
// member of, named by its slug in the form. Any other is a 403 and the
// session stays where it is: an operator switches only among its own
// memberships (the platform views are the operator's own pages).
func (u *UI) switchOrg(w http.ResponseWriter, r *http.Request, q *request) {
	slug := formValue(r, "org")
	orgs, err := u.svc.AccountOrgs(r.Context(), q.sess.AccountID)
	if err != nil {
		internalError(w, err)
		return
	}
	i := slices.IndexFunc(orgs, func(o api.OrgView) bool { return o.Slug == slug })
	if slug == "" || i < 0 {
		http.Error(w, "forbidden: you are not a member of that organisation", http.StatusForbidden)
		return
	}
	if err := u.sessions.SetOrg(r.Context(), q.cookie, orgs[i].ID, q.actor.Name); err != nil {
		internalError(w, err)
		return
	}
	// The one page a switch may land on besides the home page: no
	// redirector to anywhere else.
	if formValue(r, "next") == "/settings/updates" {
		redirect(w, r, "/settings/updates")
		return
	}
	redirect(w, r, "/")
}

// shell is the app shell's props for a page: title, the active sidebar
// item, the organisation (by name) and node, the account, the organisations
// the switcher offers, and the session's CSRF token.
func (u *UI) shell(r *http.Request, q *request, title, active string) components.LayoutProps {
	l := components.LayoutProps{
		Title: title, Active: active, Org: q.sess.Org, Account: q.actor.Name,
		CSRF: q.csrf(), Assets: u.assets, Version: u.version, Operator: q.actor.Operator,
	}
	// The node and the update notice are the organisation's: shown only
	// through an orgReader (to an actor reading the organisation, or to an
	// operator's session of no organisation). Anyone else is an app-scoped
	// member, whose sidebar has only their screens.
	// Creating an organisation asks for org.write here (CreateOrg).
	l.NewOrg = q.actor.Holds(authz.OrgWrite)
	// Settings is offered to whoever may open it (its route's permissions),
	// on either listener.
	l.NoSettings = !q.actor.HoldsAll(authz.SetOf(authz.SettingsRead, authz.AppRead, authz.OrgRead))
	// Logs is offered to who reads the logs of at least one app.
	l.NoLogs = u.svc.Admit(r.Context(), q.actor, api.Check{Kind: api.CheckFilter, Perm: authz.LogsRead}, "") != nil
	if o, ok := u.orgReads(q.actor); ok {
		l.Node, l.UpdateNotice = o.nodeName(r.Context()), o.updateNotice()
	} else {
		l.AppScoped = true
	}
	if api.IsPublic(r.Context()) {
		// Nothing of the box's own: no operator screens, no update notice,
		// no node name.
		l.Public, l.Operator, l.UpdateNotice, l.Node = true, false, "", ""
	}
	l.Security = u.securityBanner(r.Context(), q.actor)
	if m, ok := u.memberReads(r.Context(), q.actor); ok && q.sess.Org != "" {
		// The requests waiting for this person (not an owner's view of others').
		l.Pending = m.pending(r)
	}
	// The bell: the person's unread notifications, across their
	// organisations (UnreadCount filters each by their access now).
	l.Unread = u.unread(r.Context(), q.actor)
	orgs, err := u.svc.AccountOrgs(r.Context(), q.sess.AccountID)
	if err != nil {
		log.Printf("sheerglassd: ui: organisations for the switcher: %v", err)
		return l
	}
	for _, o := range orgs {
		cur := o.ID == q.sess.Org
		if cur {
			l.Org = o.Name
		}
		l.Orgs = append(l.Orgs, components.OrgChoice{Slug: o.Slug, Name: o.Name, Current: cur})
	}
	return l
}
