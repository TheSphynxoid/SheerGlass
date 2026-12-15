package ui

import (
	"log"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The account's own email address: set on the Account page (with a
// current authenticator code), verified there with the mailed code or on
// the page the mail's link opens, whose one button posts the link's token
// (opening it verifies nothing), and the one-time card on the Overview
// that offers to add one. Each change is the service call the API route
// and the CLI command make (SetAccountEmail, VerifyAccountEmail); putting
// the card off (DismissEmailPrompt) is the card's own state.

// emailPanel is the Account page's Email panel for the actor.
func (u *UI) emailPanel(r *http.Request, q *request) pages.EmailPanel {
	v, err := u.svc.AccountEmail(r.Context(), q.actor)
	if err != nil {
		log.Printf("sheerglassd: ui: the account's email: %v", err)
		return pages.EmailPanel{}
	}
	return pages.EmailPanel{Address: v.Email, Verified: v.Verified, Pending: v.Pending}
}

// emailPrompt reports whether the Overview shows the card that offers to
// add an address: none verified, and not put off.
func (u *UI) emailPrompt(r *http.Request, q *request) bool {
	v, err := u.svc.AccountEmail(r.Context(), q.actor)
	return err == nil && !v.Verified && !v.PromptDismissed
}

// setAccountEmail sets the address (unverified) with a current
// authenticator code; the service mails it a code.
func (u *UI) setAccountEmail(w http.ResponseWriter, r *http.Request, q *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	addr := formValue(r, "email")
	err := u.svc.SetAccountEmail(r.Context(), q.actor, api.EmailRequest{Email: addr, Code: formValue(r, "code")})
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.emailAnswer(w, r, q, code, n, "") })
		return
	}
	msg := "A code was mailed to the address; it expires in 24 hours. Enter it below."
	if addr == "" {
		msg = "Your email address was removed."
	}
	u.emailAnswer(w, r, q, http.StatusOK, &pages.Notice{Section: secAccount, Word: "Done", Message: msg}, "")
}

// verifyAccountEmail verifies the address with the mailed code, or the
// token the link's page posts.
func (u *UI) verifyAccountEmail(w http.ResponseWriter, r *http.Request, q *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	req := api.EmailVerifyRequest{Code: formValue(r, "code"), Token: formValue(r, "token")}
	if err := u.svc.VerifyAccountEmail(r.Context(), q.actor, req); err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.emailAnswer(w, r, q, code, n, "") })
		return
	}
	u.emailAnswer(w, r, q, http.StatusOK, &pages.Notice{Section: secAccount, Word: "Done",
		Message: "Your email address is verified: notifications the rules send you by email reach it."}, "")
}

// emailVerifyPage is the page the mail's link opens: one button that posts
// its token. It only reads.
func (u *UI) emailVerifyPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.emailVerifyPageWith(w, r, q, http.StatusOK, nil, r.URL.Query().Get("token"))
}

func (u *UI) emailVerifyPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, token string) {
	p := pages.EmailVerifyProps{CSRF: q.csrf(), Notice: n, Token: token}
	if q.sess.Org == api.PlatformSessionOrg {
		p.Layout = u.platformShell(r, q, "Verify your email", "")
	} else {
		p.Layout = u.shell(r, q, "Verify your email", "account")
		p.AccountPage = true
	}
	v, err := u.svc.AccountEmail(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p.Masked, p.Verified, p.Pending = maskEmail(v.Email), v.Verified, v.Pending
	render(w, r, code, pages.EmailVerify(p))
}

// emailAnswer ends an email action with the verify page and n: the
// address's state, and the form for the code while it waits. It reads
// only the account's own address, so any session may answer with it (an
// operator's of no organisation has no Account page).
func (u *UI) emailAnswer(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, token string) {
	u.emailVerifyPageWith(w, r, q, code, n, token)
}

// dismissEmailPrompt puts the Overview's card off for good.
func (u *UI) dismissEmailPrompt(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.svc.DismissEmailPrompt(r.Context(), q.actor); err != nil {
		internalError(w, err)
		return
	}
	redirect(w, r, "/")
}

// maskEmail hides most of an address's local part: "d***@example.net".
func maskEmail(addr string) string {
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || local == "" {
		return addr
	}
	_, n := utf8.DecodeRuneInString(local)
	return local[:n] + "***@" + domain
}
