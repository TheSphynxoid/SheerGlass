package ui

import (
	"errors"
	"log"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/qr"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// Accepting an invite and setting up an authenticator: the pages a person
// without a session uses. Each is the browser's form of an API route and a
// CLI command (accept-invite, login --confirm); the secret an invite makes,
// the authenticator's URI, is in the answer to the post that makes it and
// in no other response.

// invitePage shows the form that accepts an invite. A code in the link is
// put in the form (the visitor sent it; nothing else is looked up). A
// visitor signed in to an account is also offered to join with it.
func (u *UI) invitePage(w http.ResponseWriter, r *http.Request, _ *request) {
	p := pages.InviteProps{Assets: u.assets, Version: u.versionForAnyone(), Code: r.PathValue("code")}
	u.signedInVisitor(r, &p)
	render(w, r, http.StatusOK, pages.Invite(p))
}

// signedInVisitor fills in p's account and CSRF token when the visitor of
// a public invite page has a live session of an account: the page then
// offers "Join with this account". The invite code is not looked up.
func (u *UI) signedInVisitor(r *http.Request, p *pages.InviteProps) {
	cookie := cookieValue(r)
	if cookie == "" {
		return
	}
	sess, err := u.sessions.Lookup(r.Context(), cookie)
	if err != nil {
		return
	}
	a, err := u.actorOf(r.Context(), sess)
	if err != nil || a.Account == "" {
		return
	}
	p.Account, p.CSRF = a.Name, session.CSRFToken(cookie, sess.Org)
}

// joinOrg takes an organisation invite for the session's account
// (api.Service.JoinOrg): the account joins the invite's organisation, and
// the session moves to it. A refusal shows the invite page again with the
// answer.
func (u *UI) joinOrg(w http.ResponseWriter, r *http.Request, q *request) {
	code := formValue(r, "code")
	o, err := u.svc.JoinOrg(r.Context(), q.actor, code)
	if err != nil {
		status, msg := api.ErrorStatus(err)
		if status == http.StatusInternalServerError {
			internalError(w, err)
			return
		}
		render(w, r, status, pages.Invite(pages.InviteProps{Assets: u.assets, Version: u.versionForAnyone(), Code: code,
			Account: q.actor.Name, CSRF: q.csrf(), JoinMessage: msg}))
		return
	}
	if err := u.sessions.SetOrg(r.Context(), q.cookie, o.ID, q.actor.Name); err != nil {
		internalError(w, err)
		return
	}
	redirect(w, r, "/")
}

// acceptInvite makes the account the invite names, with the password, and
// answers with the authenticator's secret, once: the URI as text and as a
// QR code, beside the form that confirms it. A refusal shows the form
// again; the password is never echoed.
func (u *UI) acceptInvite(w http.ResponseWriter, r *http.Request, _ *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	code, name := formValue(r, "code"), formValue(r, "name")
	_, uri, err := u.svc.AcceptInvite(r.Context(), code, name, r.PostFormValue("password"), remoteIP(r))
	if err != nil {
		status, msg := api.ErrorStatus(err)
		if status == http.StatusInternalServerError {
			internalError(w, err)
			return
		}
		p := pages.InviteProps{Assets: u.assets, Version: u.versionForAnyone(), Code: code, Name: name, Message: msg}
		u.signedInVisitor(r, &p)
		render(w, r, status, pages.Invite(p))
		return
	}
	u.renderEnrol(w, r, http.StatusOK, pages.EnrolProps{Account: name, URI: uri, Created: true})
}

// enrolPage shows the form for an account without a confirmed
// authenticator.
func (u *UI) enrolPage(w http.ResponseWriter, r *http.Request, _ *request) {
	u.renderEnrol(w, r, http.StatusOK, pages.EnrolProps{})
}

// enrol is the first sign-in of an account whose authenticator is not
// confirmed: its password and a code from the secret confirm it and start a
// session; or, when an operator reset the authenticator, the password alone
// answers with a new secret (once). Any refusal is the one answer.
func (u *UI) enrol(w http.ResponseWriter, r *http.Request, _ *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	req := signInRequest(r)
	res, err := u.svc.ConfirmSignIn(r.Context(), req)
	switch {
	case api.IsUnauthenticated(err):
		log.Printf("sheerglassd: ui: refused an authenticator set-up from %s", remoteIP(r))
		u.renderEnrol(w, r, http.StatusUnauthorized, pages.EnrolProps{Account: req.Account, Refused: true})
		return
	case err != nil:
		internalError(w, err)
		return
	}
	if res.TOTPURI != "" {
		u.renderEnrol(w, r, http.StatusOK, pages.EnrolProps{Account: req.Account, URI: res.TOTPURI})
		return
	}
	switch err := u.startSession(w, r, res, req.Account, ""); {
	case api.IsUnauthenticated(err):
		u.renderEnrol(w, r, http.StatusUnauthorized, pages.EnrolProps{Account: req.Account, Refused: true})
	case errors.Is(err, errNoOrganisation):
		u.renderEnrol(w, r, http.StatusForbidden, pages.EnrolProps{Account: req.Account, Message: err.Error()})
	case err != nil:
		internalError(w, err)
	}
}

// renderEnrol renders the authenticator page, with the URI's QR code when
// it carries one. A URI the encoder cannot hold is shown as text only.
func (u *UI) renderEnrol(w http.ResponseWriter, r *http.Request, code int, p pages.EnrolProps) {
	p.Assets, p.Version = u.assets, u.versionForAnyone()
	if p.URI != "" {
		svg, err := qr.SVG(p.URI)
		if err != nil {
			log.Printf("sheerglassd: ui: the authenticator QR code: %v", err)
		}
		p.QR = svg
	}
	render(w, r, code, pages.Enrol(p))
}
