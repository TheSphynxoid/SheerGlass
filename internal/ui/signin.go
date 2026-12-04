package ui

import (
	"log"
	"net/http"

	"github.com/a-h/templ"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// render writes c as an HTML page with status code.
func render(w http.ResponseWriter, r *http.Request, code int, c templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := c.Render(r.Context(), w); err != nil {
		log.Printf("sheerglassd: ui: render %s: %v", r.URL.Path, err)
	}
}

// signInPage shows the sign-in form, or sends a signed-in browser home.
func (u *UI) signInPage(w http.ResponseWriter, r *http.Request, _ *request) {
	if c := cookieValue(r); c != "" {
		if _, err := u.sessions.Lookup(r.Context(), c); err == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	render(w, r, http.StatusOK, pages.SignIn(pages.SignInProps{Assets: u.assets, Version: u.version}))
}

// signIn checks the owner token (form field token) like the API does and
// starts a session. A refused token gets the form again with 401; the
// token is never echoed. A session the browser already holds is ended
// first, so a sign-in always replaces it.
func (u *UI) signIn(w http.ResponseWriter, r *http.Request, _ *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	org, err := u.svc.AuthenticateOwner(r.Context(), r.PostFormValue("token"))
	switch {
	case api.IsUnauthenticated(err):
		log.Printf("sheerglassd: ui: refused a sign-in from %s", r.RemoteAddr)
		render(w, r, http.StatusUnauthorized, pages.SignIn(pages.SignInProps{Assets: u.assets, Version: u.version, Refused: true}))
		return
	case err != nil:
		internalError(w, err)
		return
	}
	if prior := cookieValue(r); prior != "" {
		if _, err := u.sessions.Lookup(r.Context(), prior); err == nil {
			if err := u.sessions.Delete(r.Context(), prior); err != nil {
				internalError(w, err)
				return
			}
		}
	}
	cookie, err := u.sessions.Create(r.Context(), org)
	if err != nil {
		internalError(w, err)
		return
	}
	setCookie(w, cookie, int(session.MaxAge.Seconds()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// signOut ends this browser's session.
func (u *UI) signOut(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.sessions.Delete(r.Context(), q.cookie); err != nil {
		internalError(w, err)
		return
	}
	clearCookie(w)
	redirect(w, r, signInPath)
}

// signOutEverywhere ends every session of the org, this one included.
func (u *UI) signOutEverywhere(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.sessions.DeleteAll(r.Context(), q.sess.Org); err != nil {
		internalError(w, err)
		return
	}
	clearCookie(w)
	redirect(w, r, signInPath)
}

// shell is the app shell's props for a page: title, the active sidebar
// item, the org and node, and the session's CSRF token.
func (u *UI) shell(r *http.Request, q *request, title, active string) components.LayoutProps {
	return components.LayoutProps{
		Title: title, Active: active, Org: q.sess.Org, Node: u.nodeName(r, q.sess.Org),
		CSRF: q.csrf(), Assets: u.assets, Version: u.version,
		UpdateNotice: u.svc.UpdateAvailable(q.sess.Org),
	}
}

// nodeName is the node the breadcrumb names: the first node by ID, by its
// name when it has one; "" when none has joined or the lookup fails.
func (u *UI) nodeName(r *http.Request, org string) string {
	nodes, err := u.svc.Nodes(r.Context(), org)
	if err != nil {
		log.Printf("sheerglassd: ui: nodes for the breadcrumb: %v", err)
		return ""
	}
	if len(nodes) == 0 {
		return ""
	}
	if nodes[0].Name != "" {
		return nodes[0].Name
	}
	return nodes[0].ID
}
