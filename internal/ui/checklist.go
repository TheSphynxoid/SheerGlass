package ui

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"

	"github.com/a-h/templ"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The first-run checklist on the Overview, and its three actions.

// dismissedKey is the setting that holds the dismissed items.
const dismissedKey = "ui.checklist.dismissed"

// overviewChecklist is the checklist slot's content: the panel while some
// item is open and not dismissed, or while a dismissed item is still open
// (then only its folded list, so it can be restored); nil when nothing is
// left to do. open is the items the panel lists as still to do.
func (u *UI) overviewChecklist(ctx context.Context, a api.Actor, csrf string) (c templ.Component, open map[string]bool, err error) {
	items, err := u.svc.Checklist(ctx, a)
	if err != nil {
		return nil, nil, err
	}
	open = map[string]bool{}
	p := pages.ChecklistProps{CSRF: csrf}
	// The dismissed list is an organisation setting (settings.write at
	// organisation scope changes it): anyone else, an app-scoped member
	// above all, neither dismisses nor restores, so a save of theirs never
	// rewrites the organisation's list.
	change := a.Holds(authz.SettingsWrite)
	var todo bool // an item is open and not dismissed
	for _, it := range items {
		row := pages.ChecklistRow{ID: it.ID, Title: it.Title, Explain: it.Explain, Link: it.Link,
			Done: it.Done, Dismissable: it.Dismissable && change}
		switch {
		case it.Dismissed && (it.Done || !change):
			// nothing left to restore
		case it.Dismissed:
			p.Dismissed = append(p.Dismissed, row)
		default:
			p.Items = append(p.Items, row)
			todo = todo || !it.Done
			open[it.ID] = !it.Done
		}
	}
	if !todo && len(p.Dismissed) == 0 {
		return nil, open, nil
	}
	if !todo {
		p.Items = nil
	}
	return pages.Checklist(p), open, nil
}

// dismissChecklist dismisses item: ui.checklist.dismissed gains it. The
// setting's own validation refuses an item that cannot be dismissed.
func (u *UI) dismissChecklist(w http.ResponseWriter, r *http.Request, q *request) {
	list, changed, err := u.dismissedWith(r.Context(), q.actor, r.PathValue("item"), true)
	if err != nil {
		u.answer(w, r, q, nil, err)
		return
	}
	if !changed { // already as asked: save nothing, audit nothing
		u.answer(w, r, q, nil, nil)
		return
	}
	res, err := u.svc.SaveSettings(r.Context(), u.actor(q), dismissedRequest(list), false)
	u.answer(w, r, q, res.Warnings, err)
}

// restoreChecklist restores item: ui.checklist.dismissed loses it.
func (u *UI) restoreChecklist(w http.ResponseWriter, r *http.Request, q *request) {
	list, changed, err := u.dismissedWith(r.Context(), q.actor, r.PathValue("item"), false)
	if err != nil {
		u.answer(w, r, q, nil, err)
		return
	}
	if !changed { // already as asked: save nothing, audit nothing
		u.answer(w, r, q, nil, nil)
		return
	}
	res, err := u.svc.SaveSettings(r.Context(), u.actor(q), dismissedRequest(list), false)
	u.answer(w, r, q, res.Warnings, err)
}

// confirmRecoveryKey records that the owner stored the recovery key.
func (u *UI) confirmRecoveryKey(w http.ResponseWriter, r *http.Request, q *request) {
	err := u.svc.ConfirmRecoveryKey(r.Context(), u.actor(q))
	u.answer(w, r, q, nil, err)
}

// actor is who the request's session acts as (wrap sets it), through the UI.
func (u *UI) actor(q *request) api.Actor { return q.actor }

// dismissedWith is the dismissed items with id added (dismiss) or removed;
// an id that is not a checklist item is a 404.
func (u *UI) dismissedWith(ctx context.Context, a api.Actor, id string, dismiss bool) (list []string, changed bool, err error) {
	items, err := u.svc.Checklist(ctx, a)
	if err != nil {
		return nil, false, err
	}
	known, was := false, false
	list = []string{} // never nil: it saves as [], not null (which would reset)
	for _, it := range items {
		known = known || it.ID == id
		was = was || it.ID == id && it.Dismissed
		if it.ID != id && it.Dismissed {
			list = append(list, it.ID)
		}
	}
	if !known {
		return nil, false, &api.ServiceError{Kind: api.KindNotFound, Message: "no such checklist item"}
	}
	if dismiss {
		list = append(list, id)
	}
	slices.Sort(list)
	return list, was != dismiss, nil
}

func dismissedRequest(list []string) api.SettingsRequest {
	b, _ := json.Marshal(list)
	return api.SettingsRequest{Values: map[string]json.RawMessage{dismissedKey: b}}
}

// answer ends a checklist action. A refusal is an error line over the
// Overview, with its status; success is the re-rendered Overview for htmx
// (swapped in place), a 303 home otherwise. warnings are what the service
// could not apply, shown as a warning.
func (u *UI) answer(w http.ResponseWriter, r *http.Request, q *request, warnings []string, err error) {
	var notices []pages.WarnLine
	if err != nil {
		code, msg := api.ErrorStatus(err)
		notices = []pages.WarnLine{{Error: true, Word: "Refused", Message: msg}}
		if code == http.StatusInternalServerError {
			notices[0].Word = "Failed"
		}
		u.answerPage(w, r, q, code, notices)
		return
	}
	if len(warnings) == 0 && !isHTMX(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	for _, m := range warnings {
		notices = append(notices, pages.WarnLine{Word: "Settings", Message: m})
	}
	u.answerPage(w, r, q, http.StatusOK, notices)
}

// answerPage renders the Overview as the answer: the whole page without
// htmx. For htmx a refusal is only its notice, swapped into
// #overview-notice (outside the live-swapped #overview, so the next stream
// event cannot wipe it); a success is the re-rendered content, with the
// notice slot replaced out of band (cleared when there is nothing to say).
func (u *UI) answerPage(w http.ResponseWriter, r *http.Request, q *request, code int, notices []pages.WarnLine) {
	if !isHTMX(r) {
		u.overviewPage(w, r, q, code, notices)
		return
	}
	if code >= 400 { // htmx swaps an error answer only where told
		w.Header().Set("HX-Retarget", "#overview-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.OverviewNotices(notices))
		return
	}
	body, err := u.overviewBody(r.Context(), q.actor, q.csrf())
	if err != nil {
		// The write went through; only the page could not be read back.
		log.Printf("sheerglassd: ui: %s %s: reading the page after the action: %v", r.Method, routeOf(r), err)
		w.Header().Set("HX-Retarget", "#overview-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, http.StatusOK, templ.Join(pages.NoticeLine(pages.Notice{Message: "Done. Reload the page to see it."}), pages.OverviewNotices(notices)))
		return
	}
	render(w, r, code, templ.Join(pages.OverviewContent(body), pages.OverviewNoticesOOB(notices)))
}
