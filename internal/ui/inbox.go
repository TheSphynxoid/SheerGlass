package ui

import (
	"cmp"
	"context"
	"log"
	"net/http"
	"strings"

	"github.com/a-h/templ"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Inbox page: the person's notifications across their organisations
// (an operator's, the box's too), each filtered by their access now, and
// their mutes in the session's organisation. Every change is one service
// call like its API route and CLI command: marking read (MarkRead), muting
// (SetMute) and unmuting (DeleteMute). The bell in the top bar links here.

const secInbox = "inbox"

// inboxPage shows the inbox, narrowed by the query's org, app, severity
// and unread.
func (u *UI) inboxPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.inboxPageWith(w, r, q, http.StatusOK, nil)
}

// inboxFilter is the page's filter, from its query.
func inboxFilter(r *http.Request) pages.InboxFilter {
	v := r.URL.Query()
	return pages.InboxFilter{Org: strings.TrimSpace(v.Get("org")), App: strings.TrimSpace(v.Get("app")),
		Severity: strings.TrimSpace(v.Get("severity")), Unread: v.Get("unread") == "true"}
}

// inboxPageWith renders the page with a notice (an action's answer). A
// filter the service refuses (an app the person reads nowhere, answered
// as an unknown one) is the page with its refusal and no rows.
func (u *UI) inboxPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	ctx := r.Context()
	f := inboxFilter(r)
	p := pages.InboxProps{CSRF: q.csrf(), Filter: f, Notice: n,
		Severities: []string{string(notify.Critical), string(notify.Warning), string(notify.Info)}}
	if q.sess.Org == api.PlatformSessionOrg {
		p.Layout = u.platformShell(r, q, "Inbox", "")
	} else {
		p.Layout = u.shell(r, q, "Inbox", "")
	}
	p.Unread = p.Layout.Unread
	ns, err := u.svc.Inbox(ctx, q.actor, api.InboxQuery{Org: f.Org, App: f.App, Severity: f.Severity, Unread: f.Unread})
	if err != nil {
		c, _ := api.ErrorStatus(err)
		if c == http.StatusInternalServerError {
			internalError(w, err)
			return
		}
		notice := appNotice(secInbox, err)
		p.Notice, code = &notice, c
	}
	for _, x := range ns {
		where := x.OrgName
		if x.Box {
			where = "Box"
		}
		if x.App != "" {
			where += " / " + x.App
		}
		p.Rows = append(p.Rows, pages.InboxRow{ID: x.ID, When: stamp(x.At, ""), Severity: x.Severity, Where: where,
			Title: x.Title, Body: x.Body, Link: inboxLink(x.Link), Read: x.Read})
	}
	orgs, err := u.svc.AccountOrgs(ctx, q.sess.AccountID)
	if err != nil {
		log.Printf("sheerglassd: ui: organisations for the inbox filter: %v", err)
	}
	for _, o := range orgs {
		p.Orgs = append(p.Orgs, pages.OrgOption{Slug: o.Slug, Name: cmp.Or(o.Name, o.Slug)})
	}
	if m, ok := u.memberReads(ctx, q.actor); ok {
		p.CanMute = true
		for _, k := range notify.Kinds() {
			p.Kinds = append(p.Kinds, string(k))
		}
		mutes, err := m.mutes(ctx)
		if err != nil {
			internalError(w, err)
			return
		}
		for _, mu := range mutes {
			p.Mutes = append(p.Mutes, pages.MuteRow{ID: mu.ID, Kind: cmp.Or(mu.Kind, "any"), App: cmp.Or(mu.App, "any"),
				Until: stamp(mu.Until, "removed")})
		}
	}
	render(w, r, code, pages.Inbox(p))
}

// inboxLink is a notification's link as the page links it: a path of this
// UI, or an https address; anything else is shown without a link.
func inboxLink(l string) templ.SafeURL {
	l = strings.TrimSpace(l)
	switch {
	case strings.HasPrefix(l, "/") && !strings.HasPrefix(l, "//") && !strings.HasPrefix(l, "/\\"):
		return templ.SafeURL(l)
	case strings.HasPrefix(l, "https://"):
		return templ.SafeURL(l)
	}
	return ""
}

// inboxAnswer ends an action of the Inbox page: a plain post is
// redirected to the page; a refusal is the page with its banner.
func (u *UI) inboxAnswer(w http.ResponseWriter, r *http.Request, q *request, err error) {
	if err == nil {
		http.Redirect(w, r, "/notifications", http.StatusSeeOther)
		return
	}
	code, _ := api.ErrorStatus(err)
	if code == http.StatusInternalServerError {
		internalError(w, err)
		return
	}
	n := appNotice(secInbox, err)
	// The page after a post shows every notification, not the post's
	// form as a filter.
	r.URL.RawQuery = ""
	u.inboxPageWith(w, r, q, code, &n)
}

// markRead marks the posted ids read, or all of them (all=yes).
func (u *UI) markRead(w http.ResponseWriter, r *http.Request, q *request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	req := api.MarkReadRequest{All: formValue(r, "all") == "yes"}
	for _, id := range r.PostForm["id"] {
		if id = strings.TrimSpace(id); id != "" {
			req.IDs = append(req.IDs, id)
		}
	}
	u.inboxAnswer(w, r, q, u.svc.MarkRead(r.Context(), q.actor, req))
}

// setMute mutes the posted kind, app, or both, for the posted while.
func (u *UI) setMute(w http.ResponseWriter, r *http.Request, q *request) {
	_, err := u.svc.SetMute(r.Context(), q.actor, api.MuteRequest{Kind: formValue(r, "kind"), App: formValue(r, "app"), For: formValue(r, "for")})
	u.inboxAnswer(w, r, q, err)
}

// deleteMute removes the mute of the path's id.
func (u *UI) deleteMute(w http.ResponseWriter, r *http.Request, q *request) {
	u.inboxAnswer(w, r, q, u.svc.DeleteMute(r.Context(), q.actor, r.PathValue("id")))
}

// unread is the shell's bell count: the person's unread notifications, 0
// when they cannot be read (logged).
func (u *UI) unread(ctx context.Context, a api.Actor) int {
	n, err := u.svc.UnreadCount(ctx, a)
	if err != nil {
		if code, _ := api.ErrorStatus(err); code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: unread notifications for the bell: %v", err)
		}
		return 0
	}
	return n
}
