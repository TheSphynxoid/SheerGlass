package ui

import (
	"errors"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Deploys from CI page: the organisation's trust rules, which say what
// GitHub Actions runs may deploy which apps (Deploy from Git, Part A).
// Anyone who reads the organisation reads them, and each rule's workflow
// template; a person holding ci.manage makes, changes and deletes them,
// each write with a current authenticator code, which no page ever shows
// again. The run that sent a CI deploy is shown where the deploy is: on
// Approvals while it waits, and on the app's deployments.

const secCI = "ci"

// The New rule form's defaults (Ruling 19): the store's, which
// TestCIFormDefaultsAreTheStores keeps them equal to (the UI does not
// import the store).
var (
	ciEvents     = []string{"push", "workflow_dispatch", "release"}
	ciMaxPerHour = 30
)

// ciExpiresLayouts are the forms a datetime-local field sends (UTC here).
var ciExpiresLayouts = []string{"2006-01-02T15:04", "2006-01-02T15:04:05"}

// runURLRe is the run page of a GitHub Actions run attempt, as the server
// builds it (ciauth.Provenance.RunURL): owner, repository, run, attempt.
var runURLRe = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/([A-Za-z0-9._-]{1,100})/actions/runs/([0-9]{1,20})/attempts/([0-9]{1,6})$`)

// runLink is u, a run attempt's page, when it has exactly the form the
// server builds; ok is false for anything else, which the page shows as
// no link at all.
func runLink(u string) (run string, ok bool) {
	m := runURLRe.FindStringSubmatch(u)
	if m == nil || m[1] == "." || m[1] == ".." {
		return "", false
	}
	return m[2], true
}

// ciRun is the run p records, as the pages show it; nil for none.
func ciRun(p *api.CIProvenance) *pages.CIRun {
	if p == nil {
		return nil
	}
	c := &pages.CIRun{Rule: p.Rule, Repository: p.Repository, SHA: p.SHA[:min(len(p.SHA), 7)], Actor: p.Actor, Attempt: p.RunAttempt}
	if run, ok := runLink(p.RunURL); ok {
		c.RunURL, c.Run = p.RunURL, run
	}
	return c
}

// ciPage lists the rules.
func (u *UI) ciPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.ciPageWith(w, r, q, http.StatusOK, nil, nil)
}

// ciPageWith renders the page with an answer: a note, or a rule dialog
// shown again, open, with its refusal. A refusal whose dialog the page
// does not hold (a rule gone) is a notice instead.
func (u *UI) ciPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, d *pages.CIDialog) {
	rules, err := u.svc.CIRules(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.CIProps{Layout: u.shell(r, q, "Deploys from CI", "ci"), CSRF: q.csrf(), Manage: q.actor.Holds(authz.CIManage),
		Events: ciEvents, New: newCIRuleForm(), Notice: n}
	// Every rule carries the audience: "" while the public entry is off.
	p.NoPublic = len(rules) > 0 && rules[0].Audience == ""
	held := d != nil && d.Op == "new"
	for _, v := range rules {
		row := ciRuleRow(v)
		if d != nil && d.Rule == v.ID {
			held = true
			d.Form.PinnedRepoID, d.Form.PinnedOwnerID = row.Form.PinnedRepoID, row.Form.PinnedOwnerID
		}
		p.Rows = append(p.Rows, row)
	}
	if d != nil && (!held || !p.Manage) {
		p.Notice, d = &pages.Notice{Section: secCI, Error: true, Word: "Refused", Message: d.Message}, nil
	}
	p.Dialog = d
	if p.Manage {
		// The apps a rule may name: through the organisation reader, which
		// every organisation role (the route's org.read) admits.
		if o, ok := u.orgReads(q.actor); ok {
			if p.Apps, err = o.appNames(r.Context()); err != nil {
				internalError(w, err)
				return
			}
		}
	}
	render(w, r, code, pages.CI(p))
}

// newCIRuleForm is the New rule dialog's form: the defaults.
func newCIRuleForm() pages.CIRuleForm {
	return pages.CIRuleForm{Events: ciEvents, Mode: "images", MaxPerHour: strconv.Itoa(ciMaxPerHour)}
}

// ciRuleRow is v as the table shows it, with its Edit form.
func ciRuleRow(v api.CIRuleView) pages.CIRuleRow {
	row := pages.CIRuleRow{ID: v.ID, Name: v.Name, Repository: v.Repository, Pinned: v.Pinned, Refs: strings.Join(v.Refs, ", "),
		Workflow: v.Workflow, Environment: v.Environment, Apps: ciAppsLabel(v), Mode: v.Mode, LastUsed: stamp(v.LastUsedAt, "never")}
	if !v.Enabled {
		row.State = "disabled"
		if v.DisabledReason != "" {
			row.State += " (" + v.DisabledReason + ")"
		}
	}
	row.Form = pages.CIRuleForm{Name: v.Name, Repository: v.Repository, Refs: strings.Join(v.Refs, "\n"), Workflow: v.Workflow,
		Environment: v.Environment, JobWorkflowRef: v.JobWorkflowRef, JobWorkflowSHA: v.JobWorkflowSHA, Events: v.Events,
		SelfHosted: v.SelfHosted, AllApps: v.AllApps, Apps: v.Apps, Mode: v.Mode, ImageSources: strings.Join(v.ImageSources, "\n"),
		MaxPerHour: strconv.Itoa(v.MaxPerHour), PinnedRepoID: v.RepositoryID, PinnedOwnerID: v.OwnerID}
	if !v.ExpiresAt.IsZero() {
		row.Form.ExpiresAt = v.ExpiresAt.UTC().Format(ciExpiresLayouts[0])
	}
	return row
}

// ciAppsLabel says which apps a rule deploys.
func ciAppsLabel(v api.CIRuleView) string {
	switch {
	case v.AllApps:
		return "every app"
	case len(v.Apps) == 0:
		return "none (its apps are gone)"
	}
	return strings.Join(v.Apps, ", ")
}

// ciList is a list field: one value per line, also split at commas and
// spaces.
func ciList(s string) []string {
	return strings.FieldsFunc(s, func(c rune) bool { return c == ',' || unicode.IsSpace(c) })
}

// ciRuleForm reads a posted rule form: as typed, to show again on a
// refusal, and as the request. Nothing is defaulted silently: no event
// ticked or a limit below one is refused here, so a form never widens a
// rule to every event or to the default limit. The code is in the request
// only.
func ciRuleForm(r *http.Request) (pages.CIRuleForm, api.CIRuleRequest, error) {
	_ = r.ParseForm()
	var apps []string
	for _, a := range r.PostForm["apps"] {
		if a = strings.TrimSpace(a); a != "" && !slices.Contains(apps, a) {
			apps = append(apps, a)
		}
	}
	var events []string
	for _, e := range r.PostForm["events"] {
		if e = strings.TrimSpace(e); e != "" && !slices.Contains(events, e) {
			events = append(events, e)
		}
	}
	f := pages.CIRuleForm{Name: formValue(r, "name"), Repository: formValue(r, "repository"), RepositoryID: formValue(r, "repository_id"),
		OwnerID: formValue(r, "owner_id"), Refs: formValue(r, "refs"), Workflow: formValue(r, "workflow"), Environment: formValue(r, "environment"),
		JobWorkflowRef: formValue(r, "job_workflow_ref"), JobWorkflowSHA: formValue(r, "job_workflow_sha"), Events: events,
		SelfHosted: formValue(r, "self_hosted") == "yes", AllApps: formValue(r, "all_apps") == "yes", Apps: apps, Mode: formValue(r, "mode"),
		ImageSources: formValue(r, "image_sources"), MaxPerHour: formValue(r, "max_per_hour"), ExpiresAt: formValue(r, "expires_at")}
	req := api.CIRuleRequest{Name: f.Name, Repository: f.Repository, RepositoryID: f.RepositoryID, OwnerID: f.OwnerID, Refs: ciList(f.Refs),
		Workflow: f.Workflow, Environment: f.Environment, JobWorkflowRef: f.JobWorkflowRef, JobWorkflowSHA: f.JobWorkflowSHA, Events: events,
		SelfHosted: f.SelfHosted, AllApps: f.AllApps, Apps: apps, Mode: f.Mode, ImageSources: ciList(f.ImageSources), Code: formValue(r, "code")}
	if len(events) == 0 {
		return f, req, &api.ServiceError{Kind: api.KindInvalid, Message: "events: tick at least one event. Nothing was changed."}
	}
	n, err := strconv.Atoi(f.MaxPerHour)
	if err != nil || n < 1 {
		return f, req, &api.ServiceError{Kind: api.KindInvalid, Message: "max_per_hour: a whole number from 1 to 1000. Nothing was changed."}
	}
	req.MaxPerHour = n
	if f.ExpiresAt != "" {
		for _, layout := range ciExpiresLayouts {
			if t, err := time.ParseInLocation(layout, f.ExpiresAt, time.UTC); err == nil {
				req.ExpiresAt = t
				break
			}
		}
		if req.ExpiresAt.IsZero() {
			return f, req, &api.ServiceError{Kind: api.KindInvalid, Message: "expires_at: a date and time (UTC), or empty for never. Nothing was changed."}
		}
	}
	return f, req, nil
}

// ciRefused shows the page again with the dialog d open and the refusal of
// err in it. The code is not put back.
func (u *UI) ciRefused(w http.ResponseWriter, r *http.Request, q *request, err error, d *pages.CIDialog) {
	code, msg := api.ErrorStatus(err)
	if code == http.StatusInternalServerError {
		log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
	}
	d.Message = msg
	u.ciPageWith(w, r, q, code, nil, d)
}

// createCIRule makes a rule from the New rule form.
func (u *UI) createCIRule(w http.ResponseWriter, r *http.Request, q *request) {
	f, req, err := ciRuleForm(r)
	if err == nil {
		var v api.CIRuleView
		if v, err = u.svc.CreateCIRule(r.Context(), u.actor(q), req); err == nil {
			msg := "Rule " + v.Name + " created."
			if !v.Pinned {
				msg += " GitHub did not show the repository's IDs (a private repository): the first token that matches pins them."
			}
			u.ciPageWith(w, r, q, http.StatusOK, &pages.Notice{Section: secCI, Message: msg}, nil)
			return
		}
	}
	u.ciRefused(w, r, q, err, &pages.CIDialog{Op: "new", Form: f})
}

// updateCIRule replaces every field of a rule with its Edit form's. A rule
// changed since the page was read is refused (409), and the dialog says
// so.
func (u *UI) updateCIRule(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	f, req, err := ciRuleForm(r)
	if err == nil {
		var v api.CIRuleView
		if v, err = u.svc.UpdateCIRule(r.Context(), u.actor(q), id, req); err == nil {
			u.ciPageWith(w, r, q, http.StatusOK, &pages.Notice{Section: secCI, Message: "Rule " + v.Name + " saved."}, nil)
			return
		}
	}
	u.ciRefused(w, r, q, err, &pages.CIDialog{Op: "edit", Rule: id, Form: f})
}

// deleteCIRule deletes a rule, after the box was ticked and with a code.
func (u *UI) deleteCIRule(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	var err error
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to delete the rule. Nothing was changed."}
	} else {
		err = u.svc.DeleteCIRule(r.Context(), u.actor(q), id, formValue(r, "code"))
	}
	if err != nil {
		u.ciRefused(w, r, q, err, &pages.CIDialog{Op: "delete", Rule: id})
		return
	}
	u.ciPageWith(w, r, q, http.StatusOK, &pages.Notice{Section: secCI, Message: "Rule deleted."}, nil)
}

// ciWorkflowPage shows a rule's workflow template, to copy into its
// repository; a rule the template cannot be written for shows why.
func (u *UI) ciWorkflowPage(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	v, err := u.svc.CIRule(r.Context(), q.actor, id)
	var se *api.ServiceError
	if errors.As(err, &se) && se.Kind == api.KindNotFound {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.CIWorkflowProps{Layout: u.shell(r, q, "Workflow of "+v.Name, "ci"), Rule: v.Name, Repository: v.Repository, WorkflowPath: v.Workflow}
	code := http.StatusOK
	text, err := u.svc.CIWorkflow(r.Context(), q.actor, id)
	if err != nil {
		if code, _ = api.ErrorStatus(err); code == http.StatusInternalServerError {
			internalError(w, err)
			return
		}
		n := appNotice(secCI, err)
		p.Notice = &n
	} else {
		p.Text = text
	}
	render(w, r, code, pages.CIWorkflow(p))
}
