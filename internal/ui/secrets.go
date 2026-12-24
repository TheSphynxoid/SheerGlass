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
		row := pages.SecretsRow{Name: s.Name, Set: when(s.UpdatedAt), Box: s.Box}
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
	u.secretsPageWith(w, r, q, http.StatusOK, nil, nil)
}

// deleteOwnSecretPage asks before one of the organisation's own secrets is
// deleted, as deleteSecretPage does for an app's.
func (u *UI) deleteOwnSecretPage(w http.ResponseWriter, r *http.Request, q *request) {
	plan, err := u.svc.PlanDeleteBackupSecret(r.Context(), q.actor, r.PathValue("name"))
	u.askOwnSecret(w, r, q, plan, false, err)
}

// deleteBoxSecretPage is deleteOwnSecretPage for one of the box's own.
func (u *UI) deleteBoxSecretPage(w http.ResponseWriter, r *http.Request, q *request) {
	plan, err := u.svc.PlanDeletePlatformSecret(r.Context(), q.actor, r.PathValue("name"))
	u.askOwnSecret(w, r, q, plan, true, err)
}

// askOwnSecret answers with the question plan is for, or with the refusal
// of one (err).
func (u *UI) askOwnSecret(w http.ResponseWriter, r *http.Request, q *request, plan api.SecretDeletePlan, box bool, err error) {
	if err != nil {
		u.ownSecretAnswer(w, r, q, "#secrets-"+backup.PlatformApp+"-notice", "", err)
		return
	}
	v := secretDeleteView(q, pages.OwnSecretDeletePath(plan.Name, box), "#secrets-"+backup.PlatformApp, plan)
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.SecretDeleteDialog(*v))
		return
	}
	v.Open = true
	u.secretsPageWith(w, r, q, http.StatusOK, nil, v)
}

// deleteOwnSecret deletes one of the organisation's own secrets, as the
// question the person answered said (form: plan, and confirm for a used one).
func (u *UI) deleteOwnSecret(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	now, err := u.svc.PlanDeleteBackupSecret(r.Context(), q.actor, name)
	if err = secretConfirmed(r, name, now, err); err == nil {
		err = u.svc.DeleteBackupSecret(r.Context(), u.actor(q), name, formValue(r, "plan"))
	}
	u.ownSecretAnswer(w, r, q, "#"+pages.SecretDeleteNotice, name+" was deleted.", err)
}

// deleteBoxSecret is deleteOwnSecret for one of the box's own.
func (u *UI) deleteBoxSecret(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	now, err := u.svc.PlanDeletePlatformSecret(r.Context(), q.actor, name)
	if err = secretConfirmed(r, name, now, err); err == nil {
		err = u.svc.DeletePlatformSecret(r.Context(), u.actor(q), name, formValue(r, "plan"))
	}
	u.ownSecretAnswer(w, r, q, "#"+pages.SecretDeleteNotice, name+" was deleted.", err)
}

// secretsPageWith renders the page with an answer, or with the question
// before a deletion open.
func (u *UI) secretsPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, del *pages.SecretDeleteView) {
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
	g.Notice, g.Delete = n, del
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
	notice, err := u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value"))
	switch {
	case app != backup.PlatformApp && err != nil:
		serviceRefusal(w, err)
		return
	case app != backup.PlatformApp:
		redirect(w, r, pages.SectionPath(app, pages.SecEnv))
		return
	}
	u.ownSecretAnswer(w, r, q, "#"+sec+"-notice", fmt.Sprintf("%s was set at %s.", name, time.Now().Local().Format("15:04"))+after(notice), err, notice)
}

// ownSecretAnswer ends an action on the organisation's own secrets: a
// refusal goes to errTo, a success is the group's panel with note. notice is
// what the service said besides (SetSecret): a page without htmx shows it
// rather than go back to the list, which would lose it.
func (u *UI) ownSecretAnswer(w http.ResponseWriter, r *http.Request, q *request, errTo, note string, err error, notice ...string) {
	sec := "secrets-" + backup.PlatformApp
	if err != nil {
		code, _ := api.ErrorStatus(err)
		n := appNotice(sec, err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		if !isHTMX(r) {
			u.secretsPageWith(w, r, q, code, &n, nil)
			return
		}
		w.Header().Set("HX-Retarget", errTo)
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		return
	}
	if !isHTMX(r) {
		if len(notice) > 0 && notice[0] != "" { // a redirect would lose it
			u.secretsPageWith(w, r, q, http.StatusOK, &pages.Notice{Section: sec, Message: note}, nil)
			return
		}
		http.Redirect(w, r, "/secrets", http.StatusSeeOther)
		return
	}
	o, _ := u.orgReads(q.actor)
	g, err := u.secretsGroup(r, q.actor, o)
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
// its page. A name that is taken is refused (MakeApp): "New app" never
// replaces the secret of an app that is there, also not of one made at the
// same moment. A refusal is the Apps page with the
// dialog open, without the value.
func (u *UI) makeApp(w http.ResponseWriter, r *http.Request, q *request, app, name string) {
	var err error
	if strings.HasPrefix(app, "_") || app == "" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Give the app a name of small letters, digits and hyphens, starting with a letter."}
	} else if err = u.svc.MakeApp(r.Context(), u.actor(q), app, name, r.PostFormValue("value")); api.CodeOf(err) == api.CodeConflict {
		err = &api.ServiceError{Kind: api.KindConflict, Message: "There is an app called " + app + " already. Set its secrets on its own page."}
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
