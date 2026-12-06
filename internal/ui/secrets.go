package ui

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Secrets page: every app's secrets and the platform's, by name and
// time. A value is write-only: it goes in through setSecretPage and is never
// read back, so no page has a reveal action.

// newApp is the path segment of the "new secret for an app" form: not an app
// name, so the app comes from the form's app field.
const newApp = "-"

// newSection is the notice section of that form; no app's section can equal it.
const newSection = "secrets_new"

// secretsGroups reads the groups: the apps with a spec and those that only
// hold secrets (not deployed yet), then the platform's. A group that cannot
// be read is said, not fatal.
func (u *UI) secretsGroups(r *http.Request, a api.Actor) ([]pages.SecretsGroup, error) {
	org := a.Org
	apps, err := u.svc.Apps(r.Context(), org)
	if err != nil {
		return nil, err
	}
	held, err := u.svc.SecretApps(r.Context(), org)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var names []string
	for _, n := range append(held, appNames(apps)...) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	names = append(names, backup.PlatformApp)
	var out []pages.SecretsGroup
	for _, app := range names {
		g, err := u.secretsGroup(r, a, app)
		if err != nil {
			log.Printf("sheerglassd: ui: secrets of %s: %v", app, err)
			g.Notice = &pages.Notice{Section: "secrets-" + app, Error: true, Word: "Failed", Message: "The secrets of " + app + " could not be read."}
		}
		out = append(out, g)
	}
	return out, nil
}

func appNames(apps []api.AppSummary) []string {
	out := make([]string, len(apps))
	for i, a := range apps {
		out[i] = a.Name
	}
	return out
}

func (u *UI) secretsGroup(r *http.Request, a api.Actor, app string) (pages.SecretsGroup, error) {
	g := pages.SecretsGroup{App: app, Platform: app == backup.PlatformApp}
	ss, err := u.svc.ListSecrets(r.Context(), a, app)
	if err != nil {
		return g, err
	}
	for _, s := range ss {
		row := pages.SecretsRow{Name: s.Name, Set: when(s.UpdatedAt)}
		if g.Platform {
			if s.ManagedBy != "" {
				row.Hint, row.SettingsHref = "Managed in Settings", "/settings/"+url.PathEscape(s.ManagedBy)
			} else if s.Name == backup.LocalPasswordSecret {
				row.Hint = "Cannot be replaced once set"
			}
		}
		g.Rows = append(g.Rows, row)
	}
	return g, nil
}

// secretsPage lists the secrets.
func (u *UI) secretsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.secretsPageWith(w, r, q, http.StatusOK, "", nil)
}

// secretsPageWith renders the page with an answer in the group of app.
func (u *UI) secretsPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, app string, n *pages.Notice) {
	gs, err := u.secretsGroups(r, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.SecretsProps{Layout: u.shell(r, q, "Secrets", "secrets"), CSRF: q.csrf(), Groups: gs}
	if app == newApp {
		p.NewNotice = n
	}
	for i := range gs {
		if gs[i].App == app && app != newApp {
			gs[i].Notice = n
		}
	}
	render(w, r, code, pages.Secrets(p))
}

// setSecretPage stores or rotates a secret from the Secrets page. Its answer
// carries the name and the time, never the value.
func (u *UI) setSecretPage(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), formValue(r, "name")
	sec, fresh := "secrets-"+app, app == newApp
	if fresh {
		app, sec = formValue(r, "app"), newSection
	}
	if err := u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value")); err != nil {
		code, _ := api.ErrorStatus(err)
		n := appNotice(sec, err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		if !isHTMX(r) {
			key := app
			if fresh {
				key = newApp
			}
			u.secretsPageWith(w, r, q, code, key, &n)
			return
		}
		w.Header().Set("HX-Retarget", "#"+sec+"-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		return
	}
	if fresh {
		redirect(w, r, "/secrets") // the page lists the new app
		return
	}
	if !isHTMX(r) {
		http.Redirect(w, r, "/secrets", http.StatusSeeOther)
		return
	}
	g, err := u.secretsGroup(r, q.actor, app)
	note := fmt.Sprintf("%s was set at %s. A deploy picks it up.", name, time.Now().Local().Format("15:04"))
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
