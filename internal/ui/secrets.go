package ui

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Secrets page: the organisation's own secrets, by name and time. An
// app's are on its Env and secrets page. A value is write-only: it goes in
// through setSecretPage and is never read back, so no page has a reveal
// action.

// newApp is the path segment of the New app form: not an app name, so the
// app comes from the form's app field.
const newApp = "-"

func appNames(apps []api.AppSummary) []string {
	out := make([]string, len(apps))
	for i, a := range apps {
		out[i] = a.Name
	}
	return out
}

// secretsGroup reads the organisation's own secrets through o.
func (u *UI) secretsGroup(r *http.Request, a api.Actor, o orgReader) (pages.SecretsGroup, error) {
	g := pages.SecretsGroup{App: backup.PlatformApp, CanSet: a.HoldsAll(authz.SetOf(authz.SecretsWrite))}
	ss, err := o.platformSecrets(r.Context())
	if err != nil {
		return g, err
	}
	for _, s := range ss {
		row := pages.SecretsRow{Name: s.Name, Set: when(s.UpdatedAt)}
		if s.ManagedBy != "" {
			row.Hint, row.SettingsHref = "Managed in Settings", "/settings/"+url.PathEscape(s.ManagedBy)
		} else if s.Name == backup.LocalPasswordSecret {
			row.Hint = "Cannot be replaced once set"
		} else if s.Box && !a.Operator {
			// The box's own: status only; the service refuses a set too.
			row.Hint = "Only an operator can change this"
		}
		g.Rows = append(g.Rows, row)
	}
	return g, nil
}

// secretsPage lists the secrets.
func (u *UI) secretsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.secretsPageWith(w, r, q, http.StatusOK, nil)
}

// secretsPageWith renders the page with an answer.
func (u *UI) secretsPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	o, ok := u.orgReads(q.actor)
	if !ok {
		http.Error(w, "forbidden: the organisation's secrets are for its members", http.StatusForbidden)
		return
	}
	g, err := u.secretsGroup(r, q.actor, o)
	if err != nil {
		internalError(w, err)
		return
	}
	g.Notice = n
	render(w, r, code, pages.Secrets(pages.SecretsProps{Layout: u.shell(r, q, "Secrets", "secrets"), CSRF: q.csrf(), Group: g}))
}

// setSecretPage stores or replaces a secret: the organisation's own from the
// Secrets page, or a new app's first one from the New app dialog. Its answer
// carries the name and the time, never the value. An app's own page has its
// own form (setSecret).
func (u *UI) setSecretPage(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), formValue(r, "name")
	if app == newApp {
		u.makeApp(w, r, q, formValue(r, "app"), name)
		return
	}
	sec := "secrets-" + app
	err := u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value"))
	switch {
	case app != backup.PlatformApp && err != nil:
		serviceRefusal(w, err)
		return
	case app != backup.PlatformApp:
		redirect(w, r, pages.SectionPath(app, pages.SecEnv))
		return
	case err != nil:
		code, _ := api.ErrorStatus(err)
		n := appNotice(sec, err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		if !isHTMX(r) {
			u.secretsPageWith(w, r, q, code, &n)
			return
		}
		w.Header().Set("HX-Retarget", "#"+sec+"-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		return
	case !isHTMX(r):
		http.Redirect(w, r, "/secrets", http.StatusSeeOther)
		return
	}
	o, _ := u.orgReads(q.actor)
	g, err := u.secretsGroup(r, q.actor, o)
	note := fmt.Sprintf("%s was set at %s.", name, time.Now().Local().Format("15:04"))
	if err != nil {
		// The write went through; only the list could not be read back.
		log.Printf("sheerglassd: ui: %s %s: reading the group after the set: %v", r.Method, routeOf(r), err)
		w.Header().Set("HX-Retarget", "#"+sec+"-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, http.StatusOK, pages.NoticeLine(pages.Notice{Section: sec, Message: note + " Reload the page to see it."}))
		return
	}
	g.Notice = &pages.Notice{Section: sec, Message: note}
	render(w, r, http.StatusOK, pages.SecretsGroupPanel(g, q.csrf()))
}

// makeApp makes the app called app by setting its first secret, and opens
// its page. A name that is taken is refused: "New app" must never replace
// the secret of an app that is there. A refusal is the Apps page with the
// dialog open, without the value.
func (u *UI) makeApp(w http.ResponseWriter, r *http.Request, q *request, app, name string) {
	apps, err := u.svc.Apps(r.Context(), q.actor)
	switch {
	case err != nil:
	case strings.HasPrefix(app, "_") || app == "":
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Give the app a name of small letters, digits and hyphens, starting with a letter."}
	case contains(appNames(apps), app):
		err = &api.ServiceError{Kind: api.KindConflict, Message: "There is an app called " + app + " already. Set its secrets on its own page."}
	default:
		err = u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value"))
	}
	if err != nil {
		code, _ := api.ErrorStatus(err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		n := appNotice(pages.SecNewApp, err)
		u.appsPageWith(w, r, q, code, nil, &pages.NewAppView{App: app, Name: name, Open: true, Notice: &n})
		return
	}
	redirect(w, r, pages.SectionPath(app, pages.SecOverview))
}
