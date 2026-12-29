package ui

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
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
	if sec == secDeployments && api.CodeOf(err) == api.CodePlanChanged {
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
	case secResources:
		return pages.ResourcesPanel(p)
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

// confirmEnv records that the person has seen a variable an agent set;
// name is "<service>.<NAME>", sha256 the hash of the value the page showed.
func (u *UI) confirmEnv(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), formValue(r, "name")
	err := u.svc.ConfirmEnv(r.Context(), u.actor(q), app, []api.EnvConfirmVar{{Name: name, ValueSHA256: formValue(r, "sha256")}})
	u.appAnswer(w, r, q, app, answered{section: secEnv,
		note: fmt.Sprintf("%s is confirmed with the value you saw.", name)}, err)
}

// setSecret stores or rotates a secret. Its answer carries the name and the
// time, never the value.
func (u *UI) setSecret(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), formValue(r, "name")
	notice, err := u.svc.SetSecret(r.Context(), u.actor(q), app, name, r.PostFormValue("value"))
	u.appAnswer(w, r, q, app, answered{section: secSecrets,
		note: fmt.Sprintf("%s was set at %s. A deploy picks it up.", name, time.Now().Local().Format("15:04")) + after(notice)}, err)
}

// secretConfirmed refuses the deletion of the secret name that the form asks
// for while something uses it, unless its name was typed. plan and err are
// what its deletion does now. One that changed since the form was shown is
// left to the deletion to refuse.
func secretConfirmed(r *http.Request, name string, plan api.SecretDeletePlan, err error) error {
	if err != nil {
		return err
	}
	if len(plan.Uses) > 0 && plan.Digest == formValue(r, "plan") && formValue(r, "confirm") != name {
		return &api.ServiceError{Kind: api.KindInvalid, Message: "Type " + name + " to confirm: it is still used. Nothing was deleted."}
	}
	return nil
}

// secretDeleteView is plan as the question shows it; action is its own
// path, target what the answer replaces.
func secretDeleteView(q *request, action, target string, plan api.SecretDeletePlan) *pages.SecretDeleteView {
	v := &pages.SecretDeleteView{Action: action, Target: target, CSRF: q.csrf(),
		Name: plan.Name, Lost: plan.Lost, After: plan.After, Digest: plan.Digest}
	for _, u := range plan.Uses {
		v.Uses = append(v.Uses, u.Text)
	}
	return v
}

// deleteSecretPage asks before one of the app's secrets is deleted: what
// still uses it and what follows. htmx gets the dialog alone, a page
// without scripts the app's secrets with it open. Nothing is written.
func (u *UI) deleteSecretPage(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	plan, err := u.svc.PlanDeleteSecret(r.Context(), q.actor, app, r.PathValue("name"))
	if err != nil {
		u.appAnswer(w, r, q, app, answered{section: secSecrets}, err)
		return
	}
	v := secretDeleteView(q, pages.SecretDeletePath(app, plan.Name), "#secrets-panel", plan)
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.SecretDeleteDialog(*v))
		return
	}
	p, err := u.appProps(r, q, app, pages.SecEnv)
	if err != nil {
		appFailed(w, err)
		return
	}
	v.Open = true
	p.SecretDelete = v
	render(w, r, http.StatusOK, pages.App(p))
}

// deleteSecret deletes one of the app's secrets, as the question the person
// answered said (form: plan, and confirm for a used one).
func (u *UI) deleteSecret(w http.ResponseWriter, r *http.Request, q *request) {
	app, name := r.PathValue("app"), r.PathValue("name")
	now, err := u.svc.PlanDeleteSecret(r.Context(), q.actor, app, name)
	notice := ""
	if err = secretConfirmed(r, name, now, err); err == nil {
		notice, err = u.svc.DeleteSecret(r.Context(), u.actor(q), app, name, formValue(r, "plan"))
	}
	u.appAnswer(w, r, q, app, answered{section: secSecrets, errTo: "#" + pages.SecretDeleteNotice, note: name + " was deleted." + after(notice)}, err)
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
	plan, err := u.svc.PlanRedeploy(r.Context(), q.actor, app, id)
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

// Renaming and moving an app (its page's own Actions menu). Rename is
// offered to a person holding app.manage at organisation scope; Move to an
// operator holding app.move at organisation scope here and in another
// organisation. The service refuses anyone else whatever the page offers.

// secApp is the notice place under the app page's title.
const secApp = "app"

// appActions are what the app page's Actions menu (and its resources'
// rows) offer q's actor on app.
func (u *UI) appActions(r *http.Request, q *request, app string) pages.AppActions {
	return pages.AppActions{CanRename: q.actor.HoldsAll(authz.SetOf(authz.AppManage)), Targets: u.moveTargets(r.Context(), q),
		CanDeploy: u.admits(r, q, authz.Deploy, app), CanImport: u.admits(r, q, authz.DataImport, app),
		NodeSources: u.nodeSources(q), CanCopy: u.admits(r, q, authz.SecretsRead, app),
		CanReveal: u.admits(r, q, authz.SecretsRead, app), CanWriteSecrets: u.admits(r, q, authz.SecretsWrite, app),
		CanQuery:      u.admits(r, q, authz.DBRead, app),
		CanQueryWrite: u.admits(r, q, authz.SecretsRead, app) && u.admits(r, q, authz.Deploy, app),
		ProvedUntil:   provedUntil(q.sess.ProvedAt, u.now())}
}

// provedUntil is when a session that proved its person at at may no longer
// read secrets' values ("15:04"); "" when it may not now.
func provedUntil(at, now time.Time) string {
	until := at.Add(api.SecretsProofFor)
	if at.IsZero() || !until.After(now) || at.After(now.Add(time.Minute)) {
		return ""
	}
	return provedUntilOf(at)
}

// provedUntilOf is when a proof made at at lapses, as the page words it: in
// UTC, said so, as the UI's exact times are (the server's zone is not the
// reader's).
func provedUntilOf(at time.Time) string {
	return at.Add(api.SecretsProofFor).UTC().Format("15:04 UTC")
}

// moveTargets are the organisations q's actor may move an app into: for an
// operator holding app.move here, each other organisation of the account
// where it holds app.move at organisation scope too (the owner's role);
// none for anyone else.
func (u *UI) moveTargets(ctx context.Context, q *request) []pages.OrgOption {
	a := q.actor
	need := authz.SetOf(authz.AppMove)
	if !a.Operator || !a.HoldsAll(need) {
		return nil
	}
	orgs, err := u.svc.AccountOrgs(ctx, q.sess.AccountID)
	if err != nil {
		log.Printf("sheerglassd: ui: organisations to move into: %v", err)
		return nil
	}
	var out []pages.OrgOption
	for _, o := range orgs {
		if o.ID == a.Org {
			continue
		}
		there, err := u.svc.SessionActor(ctx, q.sess.AccountID, o.ID)
		if err != nil || !there.HoldsAll(need) {
			continue
		}
		out = append(out, pages.OrgOption{Slug: o.Slug, Name: o.Name})
	}
	return out
}

// appRefused answers a refused rename or move: htmx gets the refusal in
// the dialog (at to), a plain post the app page with it under the title.
func (u *UI) appRefused(w http.ResponseWriter, r *http.Request, q *request, app, to string, err error) {
	code, _ := api.ErrorStatus(err)
	if code == http.StatusInternalServerError {
		log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
	}
	n := appNotice(secApp, err)
	if isHTMX(r) {
		w.Header().Set("HX-Retarget", to)
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		return
	}
	p, perr := u.appProps(r, q, app, pages.SecOverview)
	if perr != nil {
		appFailed(w, perr)
		return
	}
	p.Notice = &n
	render(w, r, code, pages.App(p))
}

// renameApp renames the app (form: name) and goes to its page under the
// new name.
func (u *UI) renameApp(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	res, err := u.svc.RenameApp(r.Context(), u.actor(q), app, api.RenameRequest{Name: formValue(r, "name")})
	if err != nil {
		u.appRefused(w, r, q, app, "#app-rename-notice", err)
		return
	}
	redirect(w, r, pages.SectionPath(res.To, pages.SecOverview))
}

// removeAppPage asks before an app that was never deployed is removed, with
// everything that goes with it. htmx gets the dialog alone, a page without
// scripts the app's page with it open. Nothing is written.
func (u *UI) removeAppPage(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	plan, err := u.svc.PlanRemoveApp(r.Context(), q.actor, app)
	if oldNameAnswer(w, err) {
		return
	}
	if err != nil {
		u.appRefused(w, r, q, app, "#"+secApp+"-notice", err)
		return
	}
	v := &pages.AppRemoveView{App: app, CSRF: q.csrf(), Secrets: plan.Secrets, Overrides: plan.Overrides, Dropped: plan.Dropped,
		Rules: plan.Rules, Mutes: plan.Mutes, Approvals: plan.Approvals, Requests: plan.Requests, Digest: plan.Digest}
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.AppRemoveDialog(*v))
		return
	}
	p, err := u.appProps(r, q, app, pages.SecOverview)
	if err != nil {
		appFailed(w, err)
		return
	}
	v.Open = true
	p.Actions.Remove = v
	render(w, r, http.StatusOK, pages.App(p))
}

// removeApp removes the app, as the question the person ticked said (form:
// plan, confirm), and goes to the apps.
func (u *UI) removeApp(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	var err error
	if formValue(r, "confirm") == "yes" {
		_, err = u.svc.RemoveApp(r.Context(), u.actor(q), app, formValue(r, "plan"))
	} else if _, err = u.svc.PlanRemoveApp(r.Context(), q.actor, app); !api.IsOldName(err) {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the box to confirm. Nothing was removed."}
	}
	if oldNameAnswer(w, err) {
		return
	}
	if err != nil {
		u.appRefused(w, r, q, app, "#app-remove-notice", err)
		return
	}
	redirect(w, r, "/apps?removed="+url.QueryEscape(app))
}

// movePage is the Move dialog: with to set (?to=&name=), the plan of
// moving the app there (PlanMove), every line of it, with the confirmation
// carrying its digest. htmx gets the plan (or the refusal) alone; a page
// without scripts the app page with the dialog open. Nothing is written.
func (u *UI) movePage(w http.ResponseWriter, r *http.Request, q *request) {
	ctx := r.Context()
	app, to, name := r.PathValue("app"), strings.TrimSpace(r.URL.Query().Get("to")), strings.TrimSpace(r.URL.Query().Get("name"))
	m := pages.MoveDialogView{App: app, CSRF: q.csrf(), Targets: u.moveTargets(ctx, q), To: to, Name: name, Open: true}
	code := http.StatusOK
	switch {
	case to != "":
		plan, err := u.svc.PlanMove(ctx, q.actor, app, api.MoveRequest{To: to, Name: name})
		if err != nil {
			code, _ = api.ErrorStatus(err)
			if code == http.StatusInternalServerError {
				log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
			}
			n := appNotice(secApp, err)
			m.Notice = &n
			break
		}
		m.Plan = movePlanView(plan, m.Targets, q.csrf())
		m.Plan.Proved = u.proved(q)
	case len(m.Targets) == 0:
		m.Notice = &pages.Notice{Section: secApp, Message: "There is no organisation to move this app into: a move needs the operator flag and the owner role (app.move) here and in the other organisation."}
	}
	if isHTMX(r) {
		if code >= 400 {
			w.Header().Set("HX-Retarget", "#app-move-plan")
			w.Header().Set("HX-Reswap", "innerHTML")
		}
		render(w, r, code, pages.MovePlanSlot(m))
		return
	}
	p, err := u.appProps(r, q, app, pages.SecOverview)
	if err != nil {
		appFailed(w, err)
		return
	}
	if len(m.Targets) == 0 {
		// The dialog needs a target to offer; the reason goes under the title.
		p.Notice = m.Notice
		if p.Notice == nil {
			p.Notice = &pages.Notice{}
		}
		p.Notice.Section = secApp
		render(w, r, code, pages.App(p))
		return
	}
	p.Actions.Move = &m
	render(w, r, code, pages.App(p))
}

// movePlanView is plan as the Move dialog shows it.
func movePlanView(plan api.MovePlan, targets []pages.OrgOption, csrf string) *pages.MovePlanView {
	v := &pages.MovePlanView{App: plan.App, CSRF: csrf, To: plan.To, ToName: plan.To, Name: plan.Name,
		GrantNodes: plan.GrantNodes, Dropped: plan.Dropped, Secrets: plan.Secrets,
		PreMoveSnapshots: plan.PreMoveSnapshots, Warnings: plan.Warnings, Digest: plan.Digest}
	for _, t := range targets {
		if t.Slug == plan.To {
			v.ToName = t.Name
		}
	}
	for _, h := range plan.Hosts {
		v.Hosts = append(v.Hosts, h.Host+": "+hostChangeWord(h.Action, plan.To))
	}
	return v
}

// hostChangeWord says what a move does to a host's assignment.
func hostChangeWord(action, to string) string {
	switch action {
	case api.HostAssign:
		return "assigned to " + to
	case api.HostReassign:
		return "reassigned to " + to
	case api.HostUnassign:
		return "unassigned (back to the default organisation)"
	}
	return action
}

// moveUnderstand is the refusal of a confirmation whose plan warns and
// whose "I understand" box is not ticked.
const moveUnderstand = "the plan has warnings: tick \"I understand\" to confirm it; nothing was moved"

// moveChanged is the refusal of an unticked confirmation whose plan is no
// longer the one shown: the box is then judged on the plan the person saw.
const moveChanged = "what this move does changed since it was planned; plan it again to see the new plan; nothing was moved"

// moveApp carries out the plan the person confirmed (form: to, name, plan,
// and understand when the plan warns). The app is then in the target, so
// the answer is the result alone, with the way to the target: the app is
// never read again through this organisation.
func (u *UI) moveApp(w http.ResponseWriter, r *http.Request, q *request) {
	ctx := r.Context()
	app := r.PathValue("app")
	req := api.MoveRequest{To: formValue(r, "to"), Name: formValue(r, "name"), Plan: formValue(r, "plan")}
	if formValue(r, "understand") != "yes" {
		// The box is required only when the plan warns: read whether it does.
		plan, err := u.svc.PlanMove(ctx, q.actor, app, api.MoveRequest{To: req.To, Name: req.Name})
		if err != nil {
			u.appRefused(w, r, q, app, "#app-move-notice", err)
			return
		}
		// Only the plan the person saw may go without the box: a plan
		// that changed since may warn where the shown one did not.
		if plan.Digest != req.Plan {
			u.appRefused(w, r, q, app, "#app-move-notice", &api.ServiceError{Kind: api.KindConflict, Code: api.CodePlanChanged, Message: moveChanged})
			return
		}
		if len(plan.Warnings) > 0 {
			u.appRefused(w, r, q, app, "#app-move-notice", &api.ServiceError{Kind: api.KindInvalid, Message: moveUnderstand})
			return
		}
	}
	if err := u.proveTyped(r, q); err != nil {
		u.appRefused(w, r, q, app, "#app-move-notice", err)
		return
	}
	res, err := u.svc.MoveApp(ctx, u.actor(q), app, req)
	if err != nil {
		u.appRefused(w, r, q, app, "#app-move-notice", err)
		return
	}
	v := pages.MoveDoneView{App: res.App, To: res.To, ToName: res.To, Name: res.Name, Secrets: res.Secrets,
		Settling: res.State != "", CSRF: q.csrf(), Next: res.Next}
	if orgs, err := u.svc.AccountOrgs(ctx, q.sess.AccountID); err == nil {
		for _, o := range orgs {
			if o.Slug == res.To {
				v.ToName = o.Name
			}
		}
	}
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.MoveDone(v))
		return
	}
	render(w, r, http.StatusOK, pages.MoveDonePage(u.shell(r, q, res.App+" moved", "apps"), v))
}
