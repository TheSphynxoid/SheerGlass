package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The inbox, the bell and muting. A person's inbox spans their
// organisations: in each, the rows the router wrote for them, read through
// a handle of the apps they read there now (app.read), so an alert about
// an app they no longer reach is hidden, and an organisation's own events
// need app.read at organisation scope. An operator also reads the box's
// rows, kept in the default organisation and read apart from its own
// (store.InboxFilter.BoxOnly), so a row is never shown or counted twice.
// An agent reads its grant's organisation alone, through the grant's
// access; an integration token (no account) has no inbox.
//
// A mute is a person's, in one organisation: a kind, an app, or both, for
// a while or until removed. It stops email only (the router's
// keepMailable): the inbox always gets the event, a critical one above
// all.

// inboxLimit and inboxMax are an inbox read's default and largest page.
const (
	inboxLimit = 50
	inboxMax   = 200
)

// errNoInbox refuses an actor of no account (an integration token, the
// owner token, the box): notifications are a person's.
var errNoInbox = serviceErr(KindForbidden, "forbidden: notifications are a person's: this needs a member's own token, not an integration or owner token")

// errUnknownKind and errNoMute refuse a kind and a mute id without
// echoing what was typed (a slip may have put a secret there).
var (
	errUnknownKind = serviceErr(KindInvalid, "unknown notification kind; the kinds are %s", kindNames())
	errNoMute      = serviceErr(KindNotFound, "no such mute")
)

// kindNames is every notification kind, comma-separated.
func kindNames() string {
	var ks []string
	for _, k := range notify.Kinds() {
		ks = append(ks, string(k))
	}
	return strings.Join(ks, ", ")
}

// inboxSource is one place a person's inbox is read: an organisation,
// through the handle of the apps the person reads there, or the box's
// rows (box) through the default organisation's.
type inboxSource struct {
	org store.Org
	sc  *store.Scoped
	box bool
}

// inboxSources are where a's inbox is read: each organisation a belongs to
// (an agent: its grant's alone), with the access a holds there now,
// narrowed by a's own limits; and the box's rows for an operator. With
// named, each source carries its organisation's row (slug and name), which
// only a listing needs; a count or a mark leaves it out.
func (s *Service) inboxSources(ctx context.Context, a Actor, named bool) ([]inboxSource, error) {
	if a.Account == "" {
		return nil, errNoInbox
	}
	var orgs []string
	if a.IsAgent() {
		orgs = []string{a.Org}
	} else {
		ms, err := s.st.Memberships(ctx, a.Account)
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			orgs = append(orgs, m.OrgID)
		}
	}
	var out []inboxSource
	for _, id := range orgs {
		p := a.Access
		if id != a.Org || a.Access.Org != a.Org {
			// Another of the person's organisations: their access there,
			// re-read now, under the same limits as the token's (a token
			// limited to apps reaches none of another organisation's).
			var err error
			if p, err = s.loadAccess(ctx, id, a.Account, a.Access.Limits...); errors.Is(err, errNotMember) {
				continue
			} else if err != nil {
				return nil, err
			}
			p.Agent, p.Integration = a.Access.Agent, a.Access.Integration
		}
		sc, err := authz.StoreScope(ctx, authorizer, p, authz.AppRead)
		if errors.Is(err, authz.ErrNoAccess) {
			continue
		}
		if err != nil {
			return nil, err
		}
		o := store.Org{ID: id}
		if named {
			if o, err = s.st.Org(ctx, id); errors.Is(err, store.ErrNotFound) {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		out = append(out, inboxSource{org: o, sc: s.st.For(sc)})
	}
	if a.Operator && !a.IsAgent() {
		out = append(out, inboxSource{sc: s.systemScope(s.settings.DefaultOrg()), box: true})
	}
	return out, nil
}

// Inbox lists a's notifications, newest first, narrowed by q: across a's
// organisations (and the box's, for an operator), each filtered by a's
// access there now. An app a reaches in none of them answers as an
// unknown app.
func (s *Service) Inbox(ctx context.Context, a Actor, q InboxQuery) ([]Notification, error) {
	if q.Kind != "" && !notify.Kind(q.Kind).Valid() {
		return nil, errUnknownKind
	}
	if q.Severity != "" && !notify.Severity(q.Severity).Valid() {
		return nil, serviceErr(KindInvalid, "unknown severity; the severities are critical, warning, info")
	}
	limit := q.Limit
	switch {
	case limit < 0:
		return nil, serviceErr(KindInvalid, "limit must not be negative")
	case limit == 0:
		limit = inboxLimit
	case limit > inboxMax:
		limit = inboxMax
	}
	srcs, err := s.inboxSources(ctx, a, true)
	if err != nil {
		return nil, err
	}
	out := []Notification{}
	appFound := false
	for _, src := range srcs {
		if (q.Org != "" || q.App != "") && src.box {
			continue // the box's rows are of no organisation and no app
		}
		if q.Org != "" && src.org.Slug != q.Org {
			continue
		}
		f := store.InboxFilter{Unread: q.Unread, BoxOnly: src.box, Kind: q.Kind, Severity: q.Severity, Before: q.Before,
			BeforeID: q.BeforeID, Limit: limit}
		names := map[string]string{}
		if !src.box {
			apps, err := src.sc.Apps(ctx)
			if err != nil {
				return nil, err
			}
			for _, ap := range apps {
				names[ap.ID] = ap.Name
				if q.App != "" && ap.Name == q.App {
					f.AppID = ap.ID
				}
			}
			if q.App != "" && f.AppID == "" {
				continue
			}
			appFound = true
		}
		es, err := src.sc.Inbox(ctx, a.Account, f)
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			n := Notification{ID: e.Event.ID, Box: src.box, Kind: e.Event.Kind, Severity: e.Event.Severity,
				Node: e.Event.NodeID, Subject: e.Event.Subject, Title: e.Event.Title, Body: e.Event.Body, Link: e.Event.Link,
				Read: !e.ReadAt.IsZero(), At: e.Event.At}
			if !src.box {
				n.Org, n.OrgName = src.org.Slug, src.org.Name
				if e.Event.AppID != "" {
					// The app's name now; an app since deleted keeps the
					// name it had.
					n.App = cmp.Or(names[e.Event.AppID], e.Event.App)
				}
			}
			out = append(out, n)
		}
	}
	if q.App != "" && !appFound {
		return nil, s.orOldName(ctx, a, q.App, appNotFound(q.App))
	}
	slices.SortStableFunc(out, func(x, y Notification) int {
		if c := y.At.Compare(x.At); c != 0 {
			return c
		}
		return cmp.Compare(y.ID, x.ID)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// UnreadCount is how many of a's notifications a has not read: what the
// bell shows. Each organisation is counted once through a's handle there
// (its own rows), and the box's rows once more for an operator.
func (s *Service) UnreadCount(ctx context.Context, a Actor) (int, error) {
	srcs, err := s.inboxSources(ctx, a, false)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, src := range srcs {
		n, err := src.sc.UnreadCount(ctx, a.Account, src.box)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// MarkRead marks a's notifications read: those of req.IDs, or with
// req.All every one a reads now. An id that is not a's, or that a no
// longer reads, changes nothing and is not told apart from one that does
// not exist. An agent's mark leaves critical notifications unread.
func (s *Service) MarkRead(ctx context.Context, a Actor, req MarkReadRequest) error {
	var ids []string
	switch {
	case req.All && len(req.IDs) > 0:
		return serviceErr(KindInvalid, "give ids or all, not both")
	case req.All:
		ids = nil // every row
	case len(req.IDs) == 0:
		return serviceErr(KindInvalid, "give the ids to mark read, or all")
	default:
		ids = slices.Clone(req.IDs)
	}
	srcs, err := s.inboxSources(ctx, a, false)
	if err != nil {
		return err
	}
	// An agent never marks a critical alert read: it stays unread, on the
	// bell, until the person sees it.
	keep := ""
	if a.IsAgent() {
		keep = string(notify.Critical)
	}
	now := s.now()
	for _, src := range srcs {
		if _, err := src.sc.MarkRead(ctx, a.Account, ids, src.box, keep, now); err != nil {
			return err
		}
	}
	return nil
}

// muteScope is the handle a's mutes are read and written through (its
// organisation, the apps it reads), for a member with an account.
func (s *Service) muteScope(ctx context.Context, a Actor) (*store.Scoped, error) {
	if err := needMember(a); err != nil {
		return nil, err
	}
	if a.Account == "" {
		return nil, errNoInbox
	}
	return s.memberScope(ctx, a)
}

// muteViews are a's mutes in force at now, through sc: a mute on an app a
// no longer reads (or one since deleted) is left out, as if it did not
// exist.
func (s *Service) muteViews(ctx context.Context, sc *store.Scoped, a Actor, now time.Time) ([]MuteView, error) {
	ms, err := sc.NotifyMutes(ctx, a.Account)
	if err != nil {
		return nil, err
	}
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, ap := range apps {
		names[ap.ID] = ap.Name
	}
	out := []MuteView{}
	for _, m := range ms {
		if !m.Until.IsZero() && !now.Before(m.Until) {
			continue
		}
		v := MuteView{ID: m.ID, Kind: m.Kind, Until: m.Until}
		if m.AppID != "" {
			name, ok := names[m.AppID]
			if !ok {
				continue
			}
			v.App = name
		}
		out = append(out, v)
	}
	return out, nil
}

// Mutes lists a's mutes in a's organisation that are in force.
func (s *Service) Mutes(ctx context.Context, a Actor) ([]MuteView, error) {
	sc, err := s.muteScope(ctx, a)
	if err != nil {
		return nil, err
	}
	return s.muteViews(ctx, sc, a, s.now())
}

// checkMute refuses a mute for what is in it, and gives how long it is for, 0
// for until removed.
func checkMute(req MuteRequest) (time.Duration, error) {
	if req.Kind == "" && req.App == "" {
		return 0, serviceErr(KindInvalid, "a mute names a kind, an app, or both")
	}
	if req.Kind != "" && !notify.Kind(req.Kind).Valid() {
		return 0, errUnknownKind
	}
	if req.For == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(req.For)
	if err != nil || d <= 0 {
		return 0, serviceErr(KindInvalid, "for must be a positive duration (2h, 30m), or empty for until removed")
	}
	return d, nil
}

// SetMute mutes a kind, an app a reads, or both, in a's organisation, for
// req.For or until removed. It stops email only. An app a does not read
// answers as an unknown app. Audited as notify.mute (on the app, for an
// app's mute).
func (s *Service) SetMute(ctx context.Context, a Actor, req MuteRequest) (MuteView, error) {
	ctx = a.with(ctx)
	sc, err := s.muteScope(ctx, a)
	if err != nil {
		return MuteView{}, err
	}
	d, err := checkMute(req)
	if err != nil {
		return MuteView{}, err
	}
	now := s.now()
	m := store.NotifyMute{AccountID: a.Account, Kind: req.Kind, CreatedAt: now}
	if d > 0 {
		m.Until = now.Add(d)
	}
	if req.App != "" {
		id, err := sc.AppIDByName(ctx, req.App)
		if errors.Is(err, store.ErrNotFound) {
			return MuteView{}, s.orOldName(ctx, a, req.App, appNotFound(req.App))
		}
		if err != nil {
			return MuteView{}, err
		}
		m.AppID = id
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		mt := sc.In(tx)
		// The same kind and app again replaces the mute's end, so the list
		// never holds two of one mute.
		ms, err := mt.NotifyMutes(ctx, a.Account)
		if err != nil {
			return err
		}
		for _, old := range ms {
			if old.Kind == m.Kind && old.AppID == m.AppID {
				m.ID, m.CreatedAt = old.ID, old.CreatedAt
				break
			}
		}
		if m.ID == "" {
			if m.ID, err = newNotifyID(); err != nil {
				return err
			}
		}
		if err := mt.PutNotifyMute(ctx, m); err != nil {
			return err
		}
		data := map[string]any{"id": m.ID, "kind": m.Kind}
		if !m.Until.IsZero() {
			data["until"] = m.Until.UTC().Format(time.RFC3339)
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, App: req.App, Action: "notify.mute", Target: m.ID, Data: data})
		return err
	})
	if err != nil {
		return MuteView{}, err
	}
	return MuteView{ID: m.ID, Kind: m.Kind, App: req.App, Until: m.Until}, nil
}

// DeleteMute removes one of a's mutes, by id. Another's mute, or one on an
// app a no longer reads, answers as one that does not exist. Audited as
// notify.unmute.
func (s *Service) DeleteMute(ctx context.Context, a Actor, id string) error {
	ctx = a.with(ctx)
	sc, err := s.muteScope(ctx, a)
	if err != nil {
		return err
	}
	vs, err := s.muteViews(ctx, sc, a, s.now())
	if err != nil {
		return err
	}
	i := slices.IndexFunc(vs, func(v MuteView) bool { return v.ID == id })
	if i < 0 {
		return errNoMute
	}
	return s.st.Tx(ctx, func(tx *store.Store) error {
		if err := sc.In(tx).DeleteNotifyMute(ctx, a.Account, id); errors.Is(err, store.ErrNotFound) {
			return errNoMute
		} else if err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, App: vs[i].App, Action: "notify.unmute", Target: id,
			Data: map[string]any{"id": id, "kind": vs[i].Kind}})
		return err
	})
}

// The HTTP handlers of the inbox and mute routes.

func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request, p principal) {
	v := r.URL.Query()
	q := InboxQuery{Org: v.Get("org"), Kind: v.Get("kind"), App: v.Get("app"), Severity: v.Get("severity")}
	switch v.Get("unread") {
	case "", "0", "false":
	case "1", "true":
		q.Unread = true
	default:
		writeError(w, http.StatusBadRequest, "unread must be true or false")
		return
	}
	q.BeforeID = v.Get("before_id")
	if b := v.Get("before"); b != "" {
		t, err := time.Parse(time.RFC3339Nano, b)
		if err != nil {
			writeError(w, http.StatusBadRequest, "before must be a time (RFC 3339)")
			return
		}
		q.Before = t
	}
	if l := v.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a non-negative number")
			return
		}
		q.Limit = n
	}
	ns, err := s.Inbox(r.Context(), p.as(r.Context()), q)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ns)
}

func (s *Server) handleUnread(w http.ResponseWriter, r *http.Request, p principal) {
	n, err := s.UnreadCount(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, UnreadResponse{Unread: n})
}

func (s *Server) handleMarkRead(w http.ResponseWriter, r *http.Request, p principal) {
	var req MarkReadRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.MarkRead(r.Context(), p.as(r.Context()), req); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMutes(w http.ResponseWriter, r *http.Request, p principal) {
	ms, err := s.Mutes(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}

func (s *Server) handleSetMute(w http.ResponseWriter, r *http.Request, p principal) {
	var req MuteRequest
	if !readJSON(w, r, &req) {
		return
	}
	m, err := s.SetMute(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, m)
}

func (s *Server) handleDeleteMute(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteMute(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
