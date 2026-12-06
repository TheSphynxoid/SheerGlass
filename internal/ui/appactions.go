package ui

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The actions of an app's sections: each is one service call, like its API
// route and CLI command (see parity_test.go). Answers follow the other
// actions' convention: htmx gets the panel re-rendered (a refusal, with
// its status, goes to the panel's notice), a plain post is redirected
// back to the section (a refusal is the section with its banner).

// Panels of the app's sections that an action answers in.
const (
	secDeployments = pages.SecDeployments
	secEnv         = pages.SecEnv
	secSecrets     = "secrets"
	secBackups     = pages.SecBackups
	secDomains     = pages.SecDomains
)

// sectionOf is the section (page) panel sec is on.
func sectionOf(sec string) string {
	if sec == secSecrets {
		return pages.SecEnv
	}
	return sec
}

// planConflict is what the service's redeploy-plan conflict says (the spec
// moved after the plan); only that conflict gets the preview wording.
const planConflict = "changed since the redeploy was planned"

// answered is how an action ends: the panel it belongs to, the note a
// success shows (with details and a link), and (for htmx) where a refusal
// goes. stay answers a plain post's success with the section and its note
// instead of a redirect, for a note too important to lose.
type answered struct {
	section        string
	note           string
	details        []string
	href, hrefText string
	errTo          string // selector of a refusal's place; "" is the panel's notice
	stay           bool
}

// formValue is the trimmed form field name, the body bounded.
func formValue(r *http.Request, name string) string { return strings.TrimSpace(r.PostFormValue(name)) }

// appNotice is err as the section's refusal.
func appNotice(sec string, err error) pages.Notice {
	code, msg := api.ErrorStatus(err)
	word := "Refused"
	if code == http.StatusInternalServerError {
		word = "Failed"
	}
	var se *api.ServiceError
	if errors.As(err, &se) && se.Kind == api.KindConflict && sec == secDeployments && strings.Contains(se.Message, planConflict) {
		msg = "The app changed since the preview, so nothing was redeployed. Preview again to retry."
	}
	return pages.Notice{Section: sec, Error: true, Word: word, Message: msg}
}

// appAnswer ends an action of the app page.
func (u *UI) appAnswer(w http.ResponseWriter, r *http.Request, q *request, app string, a answered, err error) {
	if err != nil {
		code, _ := api.ErrorStatus(err)
		n := appNotice(a.section, err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		if !isHTMX(r) {
			u.appPageWith(w, r, q, app, sectionOf(a.section), code, &n, nil)
			return
		}
		to := a.errTo
		if to == "" {
			to = "#" + a.section + "-notice"
		}
		w.Header().Set("HX-Retarget", to)
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		return
	}
	n := pages.Notice{Section: a.section, Message: a.note, Details: a.details, Href: a.href, HrefText: a.hrefText}
	if !isHTMX(r) {
		if a.stay {
			u.appPageWith(w, r, q, app, sectionOf(a.section), http.StatusOK, &n, nil)
			return
		}
		http.Redirect(w, r, pages.SectionPath(app, sectionOf(a.section)), http.StatusSeeOther)
		return
	}
	p, perr := u.appProps(r, q, app, sectionOf(a.section))
	if perr != nil {
		// The write went through; only the page could not be read back.
		log.Printf("sheerglassd: ui: %s %s: reading the page after the action: %v", r.Method, routeOf(r), perr)
		w.Header().Set("HX-Retarget", "#"+a.section+"-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, http.StatusOK, pages.NoticeLine(pages.Notice{Section: a.section, Message: a.note + " Reload the page to see it."}))
		return
	}
	p.Notice = &n
	render(w, r, http.StatusOK, section(p, a.section))
}

// appPageWith renders section sec of the app with an answer in it.
func (u *UI) appPageWith(w http.ResponseWriter, r *http.Request, q *request, app, sec string, code int, n *pages.Notice, m *pages.RedeployModal) {
	p, err := u.appProps(r, q, app, sec)
	if err != nil {
		appFailed(w, err)
		return
	}
	p.Notice, p.Modal = n, m
	render(w, r, code, pages.App(p))
}

// section is the one panel of the page an answer replaces.
func section(p pages.AppProps, sec string) templ.Component {
	switch sec {
	case secDomains:
		return pages.DomainsPanel(p)
	case secEnv:
		return pages.EnvPanel(p)
	case secSecrets:
		return pages.SecretsPanel(p)
	case secBackups:
		return pages.BackupsPanel(p)
	case secRuns:
		return pages.RunsPanel(p)
	}
	return pages.DeploymentsPanel(p)
}

// setEnv sets a dashboard override: service and name from the form.
func (u *UI) setEnv(w http.ResponseWriter, r *http.Request, q *request) {
	app, svc, name := r.PathValue("app"), formValue(r, "service"), formValue(r, "name")
	err := u.svc.SetEnv(r.Context(), u.actor(q), app, svc+"."+name, r.PostFormValue("value"))
	u.appAnswer(w, r, q, app, answered{section: secEnv,
		note: fmt.Sprintf("%s.%s is set. It applies at the next deploy.", svc, name)}, err)
}

// resetEnv removes an override; name is "<service>.<NAME>".
func (u *UI) resetEnv(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), formValue(r, "name")
	err := u.svc.ResetEnv(r.Context(), u.actor(q), app, name)
	u.appAnswer(w, r, q, app, answered{section: secEnv,
		note: fmt.Sprintf("%s is back to the spec file's value, from the next deploy.", name)}, err)
}

// setSecret stores or rotates a secret. Its answer carries the name and the
// time, never the value.
func (u *UI) setSecret(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), formValue(r, "name")
	err := u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value"))
	u.appAnswer(w, r, q, app, answered{section: secSecrets,
		note: fmt.Sprintf("%s was set at %s. A deploy picks it up.", name, time.Now().Local().Format("15:04"))}, err)
}

// backupRun queues a backup of one of the app's resources now.
func (u *UI) backupRun(w http.ResponseWriter, r *http.Request, q *request) {
	req := backupRequest(r, r.PathValue("app"), false)
	out, err := u.svc.RunBackup(r.Context(), u.actor(q), req)
	u.appAnswer(w, r, q, req.App, answered{section: secBackups, note: backupNote("Backup", req, out)}, err)
}

// backupCheck queues a check of one of the app's backups now.
func (u *UI) backupCheck(w http.ResponseWriter, r *http.Request, q *request) {
	req := backupRequest(r, r.PathValue("app"), true)
	out, err := u.svc.CheckBackup(r.Context(), u.actor(q), req)
	u.appAnswer(w, r, q, req.App, answered{section: secBackups, note: backupNote("Check", req, out)}, err)
}

// backupRequest is the request of the run and check forms, shared by the
// app page and the Backups page: the resource from the form, and for a
// check the full box.
func backupRequest(r *http.Request, app string, check bool) api.BackupRunRequest {
	return api.BackupRunRequest{App: app, Resource: formValue(r, "resource"), Full: check && formValue(r, "full") != ""}
}

// backupNote is what a queued run or check says.
func backupNote(verb string, req api.BackupRunRequest, out api.BackupRunResponse) string {
	return fmt.Sprintf("%s of %s/%s queued (request %s).", verb, req.App, req.Resource, out.RequestID)
}

// redeployPreview shows what a redeploy would change, in a modal, without
// changing anything. The confirmation is pinned to plan.From (the latest when
// none was asked for), so it redeploys exactly what was previewed.
func (u *UI) redeployPreview(w http.ResponseWriter, r *http.Request, q *request) {
	app, id := r.PathValue("app"), formValue(r, "deployment_id")
	plan, err := u.svc.PlanRedeploy(r.Context(), q.sess.Org, app, id)
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secDeployments}, err)
		return
	}
	m := pages.RedeployModal{App: app, CSRF: q.csrf(), DeploymentID: plan.From, From: plan.From, Ignored: plan.Ignored}
	for _, c := range plan.Changes {
		from := c.From
		if from == "" {
			from = "—"
		}
		m.Changes = append(m.Changes, pages.ImageChangeRow{Service: c.Service, From: from, To: c.To})
	}
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.RedeployDialog(m))
		return
	}
	m.Open = true
	u.appPageWith(w, r, q, app, secDeployments, http.StatusOK, nil, &m)
}

// redeploy runs the redeploy the preview showed. The answer is the
// deployments section with the new deployment on top, so the page follows
// its timeline.
func (u *UI) redeploy(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	res, err := u.svc.Redeploy(r.Context(), u.actor(q), app, api.RedeployRequest{DeploymentID: formValue(r, "deployment_id")})
	u.appAnswer(w, r, q, app, answered{section: secDeployments, errTo: "#redeploy-notice",
		note: fmt.Sprintf("Redeploying as %s.", res.DeploymentID)}, err)
}
