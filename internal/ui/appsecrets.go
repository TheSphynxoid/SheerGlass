package ui

import (
	"io"
	"net/http"
	"net/url"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// Showing a secret's value, downloading them all as a .env file and
// querying a database are for a person's own web session that proved its
// person within api.SecretsProofFor (its sign-in, or a code entered here):
// the service refuses anything else (needProof). Every answer that holds a
// value is kept by no cache.

// showSecret shows one secret's value (path: app, name) in this answer
// alone: the secrets panel, or the page without scripts.
func (u *UI) showSecret(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), r.PathValue("name")
	w.Header().Set("Cache-Control", "no-store")
	v, err := u.svc.RevealSecret(r.Context(), u.actor(q), app, name)
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secSecrets}, err)
		return
	}
	p, err := u.appProps(r, q, app, sectionOf(secSecrets))
	if err != nil {
		appFailed(w, err)
		return
	}
	p.Shown = &pages.ShownSecret{Name: name, Value: v}
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.SecretsPanel(p))
		return
	}
	render(w, r, http.StatusOK, pages.App(p))
}

// exportSecrets downloads every secret of the app as a .env file.
func (u *UI) exportSecrets(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	w.Header().Set("Cache-Control", "no-store")
	out, err := u.svc.ExportSecrets(r.Context(), u.actor(q), app)
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secSecrets}, err)
		return
	}
	// The service checked the app's name: letters, digits and dashes.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+out.App+`.env"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, out.Env)
}

// proveSecrets checks the authenticator code the person typed, which lets
// this session show and download values for api.SecretsProofFor. Wrong codes
// count as a sign-in's do. The code is never echoed.
func (u *UI) proveSecrets(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	if !u.prove(r, q, w, app, secSecrets) {
		return
	}
	u.appAnswer(w, r, q, app, answered{section: secSecrets, stay: true,
		note: "Code accepted: values can be shown and downloaded until " + provedUntilOf(q.sess.ProvedAt) + "."}, nil)
}

// prove checks the form's authenticator code for q's session and answers
// a refusal in section sec itself (false).
func (u *UI) prove(r *http.Request, q *request, w http.ResponseWriter, app, sec string) bool {
	if err := u.svc.Reauthenticate(r.Context(), u.actor(q), q.sess.IDHash, formValue(r, "code")); err != nil {
		u.appAnswer(w, r, q, app, answered{section: sec}, err)
		return false
	}
	q.sess.ProvedAt, q.sess.ReauthAt = u.now(), u.now()
	return true
}

// proved reports whether q's session proved its person within
// api.SecretsProofFor: a form that may lead to secrets' values then asks for
// no code (pages.ProofField).
func (u *UI) proved(q *request) bool { return provedUntil(q.sess.ProvedAt, u.now()) != "" }

// proveTyped checks the authenticator code typed with a form that may lead
// to secrets' values (a run given secrets, a copy out of a volume, a token,
// an agent's access, an invite or a role), when one was typed: with none,
// the service asks for it if the form's choices need it. Wrong codes count
// as a sign-in's do. The code is never echoed.
func (u *UI) proveTyped(r *http.Request, q *request) error {
	code := formValue(r, "code")
	if code == "" {
		return nil
	}
	if err := u.svc.Reauthenticate(r.Context(), u.actor(q), q.sess.IDHash, code); err != nil {
		return err
	}
	q.sess.ProvedAt, q.sess.ReauthAt = u.now(), u.now()
	return nil
}

// proveTypedOperator is proveTyped on the platform pages: an operator's
// session there needs no membership (api.Service.ProveOperator).
func (u *UI) proveTypedOperator(r *http.Request, q *request) error {
	code := formValue(r, "code")
	if code == "" {
		return nil
	}
	if err := u.svc.ProveOperator(r.Context(), q.actor, q.sess.IDHash, code); err != nil {
		return err
	}
	q.sess.ProvedAt, q.sess.ReauthAt = u.now(), u.now()
	return nil
}

// queryDatabase runs the form's SQL in one of the app's postgres resources
// (path: resource), read-only unless asked, and opens the run. A code typed
// with it is checked first.
func (u *UI) queryDatabase(w http.ResponseWriter, r *http.Request, q *request) {
	app, res := r.PathValue("app"), r.PathValue("resource")
	if formValue(r, "code") != "" && !u.prove(r, q, w, app, secResources) {
		return
	}
	info, err := u.svc.DBQuery(r.Context(), u.actor(q), app, api.DBQueryRequest{Resource: res, SQL: r.PostFormValue("sql"), Write: formValue(r, "write") == "yes"})
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secResources}, err)
		return
	}
	redirect(w, r, pages.SectionPath(app, secRuns)+"/"+url.PathEscape(info.ID))
}
