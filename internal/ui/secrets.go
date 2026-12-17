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

// The Secrets page: the platform's secrets and those of apps not deployed
// yet, by name and time; a deployed app's are on its Env and secrets page. A value is write-only: it goes in through setSecretPage and is never
// read back, so no page has a reveal action.

// newApp is the path segment of the "new secret for an app" form: not an app
// name, so the app comes from the form's app field.
const newApp = "-"

// newSection is the notice section of that form; no app's section can equal it.
const newSection = "secrets_new"

// secretsGroups reads the groups: the apps that only hold secrets (not
// deployed yet, so with no app page of their own), then the platform's. A
// deployed app's secrets are on its Env and secrets page; deployed lists
// those apps, to link there. A group that cannot be read is said, not fatal.
func (u *UI) secretsGroups(r *http.Request, a api.Actor) (groups []pages.SecretsGroup, deployed []string, err error) {
	apps, err := u.svc.Apps(r.Context(), a)
	if err != nil {
		return nil, nil, err
	}
	held, err := u.svc.SecretApps(r.Context(), a)
	if err != nil {
		return nil, nil, err
	}
	deployed = appNames(apps)
	sort.Strings(deployed)
	isApp := map[string]bool{}
	for _, n := range deployed {
		isApp[n] = true
	}
	var names []string
	for _, n := range held {
		if !isApp[n] && n != backup.PlatformApp {
			isApp[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	o, orgReader := u.orgReads(a)
	if orgReader {
		// The platform's own secrets are the organisation's: an app-scoped
		// member has no such group.
		names = append(names, backup.PlatformApp)
	}
	for _, app := range names {
		g, err := u.secretsGroup(r, a, o, app)
		if api.IsOldName(err) {
			continue // left by a refused first deploy under a former name: no app
		}
		if err != nil {
			log.Printf("sheerglassd: ui: secrets of %s: %v", app, err)
			g.Notice = &pages.Notice{Section: "secrets-" + app, Error: true, Word: "Failed", Message: "The secrets of " + app + " could not be read."}
		}
		groups = append(groups, g)
	}
	return groups, deployed, nil
}

func appNames(apps []api.AppSummary) []string {
	out := make([]string, len(apps))
	for i, a := range apps {
		out[i] = a.Name
	}
	return out
}

// secretsGroup reads app's group: the platform's through o (an orgReader;
// the caller asks for it only with one), an app's through an appReader.
func (u *UI) secretsGroup(r *http.Request, a api.Actor, o orgReader, app string) (pages.SecretsGroup, error) {
	g := pages.SecretsGroup{App: app, Platform: app == backup.PlatformApp}
	var ss []api.SecretInfo
	var err error
	switch {
	case g.Platform && o.u == nil:
		// No orgReader: the platform's group is not this reader's.
		err = &api.ServiceError{Kind: api.KindNotFound, Message: fmt.Sprintf("app %q not found", app)}
	case g.Platform:
		ss, err = o.platformSecrets(r.Context())
	default:
		ar, aerr := u.appReads(r.Context(), a, app)
		if err = aerr; err == nil {
			ss, err = ar.secrets(r.Context())
		}
	}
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
			} else if s.Box && !a.Operator {
				// The box's own: status only; the service refuses a set too.
				row.Hint = "Only an operator can change this"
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
	gs, deployed, err := u.secretsGroups(r, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.SecretsProps{Layout: u.shell(r, q, "Secrets", "secrets"), CSRF: q.csrf(), Groups: gs, Apps: deployed}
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
	notice, err := u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value"))
	if err != nil {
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
		if notice != "" { // a redirect would lose it
			u.secretsPageWith(w, r, q, http.StatusOK, app, &pages.Notice{Section: sec, Message: name + " was set." + after(notice)})
			return
		}
		http.Redirect(w, r, "/secrets", http.StatusSeeOther)
		return
	}
	o, _ := u.orgReads(q.actor)
	g, err := u.secretsGroup(r, q.actor, o, app)
	note := fmt.Sprintf("%s was set at %s. A deploy picks it up.", name, time.Now().Local().Format("15:04")) + after(notice)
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
