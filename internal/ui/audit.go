package ui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Audit page: the org's audit chain, newest first, filterable, paged by
// a seq cursor ("Older than #seq"), with a badge saying whether the whole
// log checks out, and when that was checked.

// auditPageSize is how many entries one page lists.
const auditPageSize = 50

// auditDataMax caps one entry's data text on the page (bytes).
const auditDataMax = 4096

// auditVerifyTTL bounds how long a verification result is reused for an
// unchanged head. A new entry (a new head) always re-verifies at once; the
// bound only limits how long a silent edit of an older row can go unseen by
// the page. /v1/audit/verify and `sheerglass audit --verify` never cache.
const auditVerifyTTL = 5 * time.Minute

// verifyCache remembers each org's chain verification, keyed by the head's
// seq and hash. It is safe for concurrent use.
type verifyCache struct {
	mu sync.Mutex
	m  map[string]verified // by org
}

type verified struct {
	seq  int64
	hash string
	logState
}

// logState is what a check of a log found (api's AuditVerifyResponse).
type logState struct {
	state    string // "intact", "broken" or "unknown"
	firstBad int64
	at       time.Time
	breaks   []api.AuditBreak // accepted by an operator, oldest first
}

// get returns the cached state for org's head, if it is still current.
func (c *verifyCache) get(org string, seq int64, hash string, now time.Time) (logState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[org]
	if !ok || v.seq != seq || v.hash != hash || now.Sub(v.at) > auditVerifyTTL {
		return logState{}, false
	}
	return v.logState, true
}

func (c *verifyCache) put(org string, v verified) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]verified{}
	}
	c.m[org] = v
}

// chainState is what the badge of the page says. The result is reused while the
// head (seq and hash) is the same. It is read through an orgReader (audit.read
// at organisation scope, what VerifyAudit asks), so the cached organisation's
// result reaches no one else; an app-scoped reader's page has no badge.
func (o orgReader) chainState(r *http.Request) (logState, error) {
	ctx, org, a := r.Context(), o.a.Org, o.a
	head, err := o.u.svc.Audit(ctx, a, api.AuditQuery{Newest: true, Limit: 1})
	if err != nil {
		return logState{}, err
	}
	var seq int64
	var hash string
	if len(head) > 0 {
		if head[0].Unreadable {
			// No hash to keep a result under.
			return o.verifyAudit(ctx)
		}
		seq, hash = head[0].Seq, head[0].Hash
	}
	if s, ok := o.u.verify.get(org, seq, hash, time.Now()); ok {
		return s, nil
	}
	s, err := o.verifyAudit(ctx)
	if err != nil {
		return logState{}, err
	}
	o.u.verify.put(org, verified{seq, hash, s})
	return s, nil
}

// auditHref is the page's own link for the filters and a cursor.
func auditHref(f pages.AuditFilters, before int64) string {
	v := url.Values{}
	for k, s := range map[string]string{"app": f.App, "actor": f.Actor, "source": f.Source, "action": f.Action} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if before > 0 {
		v.Set("before", strconv.FormatInt(before, 10))
	}
	if len(v) == 0 {
		return "/audit"
	}
	return "/audit?" + v.Encode()
}

// auditBadge is the badge of a log's state, with breaks the number of breaks
// an operator accepted: an intact log with one is never shown Intact alone.
func auditBadge(state string, breaks int) (components.BadgeKind, string) {
	switch {
	case state == "intact" && breaks > 0:
		return components.StatusIntactSinceBreak.Badge()
	case state == "intact":
		return components.StatusIntact.Badge()
	case state == "broken":
		return components.StatusBroken.Badge()
	}
	return components.StatusCantBeChecked.Badge()
}

// auditPage is the page, for ?app=&actor=&source=&action=&before=.
func (u *UI) auditPage(w http.ResponseWriter, r *http.Request, q *request) {
	qs := r.URL.Query()
	f := pages.AuditFilters{App: qs.Get("app"), Actor: qs.Get("actor"), Source: qs.Get("source"), Action: qs.Get("action")}
	var before int64
	if v := qs.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			http.Error(w, "before must be a non-negative number", http.StatusBadRequest)
			return
		}
		before = n
	}
	// The service says whether an older page exists: a page of large
	// entries ends before auditPageSize.
	var more bool
	es, err := u.svc.Audit(r.Context(), q.actor, api.AuditQuery{App: f.App, Actor: f.Actor, Source: f.Source,
		Action: f.Action, Newest: true, Before: before, Limit: auditPageSize}.TellingMore(&more))
	if err != nil {
		var se *api.ServiceError
		if errors.As(err, &se) && se.Kind == api.KindInvalid {
			http.Error(w, se.Message, http.StatusBadRequest)
			return
		}
		internalError(w, err)
		return
	}
	p := pages.AuditProps{Layout: u.shell(r, q, "Audit", "audit"), Filters: f, Before: before}
	// The chain is the organisation's whole log: its badge is for an
	// organisation reader alone.
	if o, ok := u.orgReads(q.actor); ok {
		s, err := o.chainState(r)
		if err != nil {
			internalError(w, err)
			return
		}
		p.ChainKind, p.ChainWord = auditBadge(s.state, len(s.breaks))
		p.ChainOK = s.state == "intact"
		p.ChainNote = "Checked on " + s.at.UTC().Format("2006-01-02 15:04") + " UTC."
		at := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }
		for _, b := range s.breaks {
			row := pages.AuditBreakRow{At: at(b.At), What: "The logs were signed anew, for a break that was not in this log."}
			if b.FirstBad > 0 {
				row.What = "This log was broken from entry #" + strconv.FormatInt(b.FirstBad, 10) + " on."
			}
			p.Breaks = append(p.Breaks, row)
		}
		switch {
		case s.state == "intact" && len(s.breaks) > 0:
			p.ChainNote = "Intact since the break accepted on " + at(s.breaks[len(s.breaks)-1].At) + ". " + p.ChainNote
		}
		switch s.state {
		case "broken":
			p.ChainNote += " Something is wrong from entry #" + strconv.FormatInt(s.firstBad, 10) + " on. A restored backup explains it as well as somebody changing the log. " +
				"Ask an operator of this server; if nobody knows of a cause, treat it as a break-in."
		case "unknown":
			p.ChainNote += " Something that the check needs can't be read, or concerns all logs of this server. Nothing says that this log was changed. An operator of this server sees more."
		}
	}
	if more && len(es) > 0 {
		p.OlderHref = auditHref(f, es[len(es)-1].Seq)
		p.OlderSeq = es[len(es)-1].Seq
	}
	if before > 0 {
		p.NewestHref = auditHref(f, 0)
	}
	p.Rows = auditRows(es)
	render(w, r, http.StatusOK, pages.Audit(p))
}

// auditRows are es as the page's rows, each entry's data as readable JSON
// capped at auditDataMax.
func auditRows(es []api.AuditEntry) []pages.AuditRow {
	var rows []pages.AuditRow
	for _, e := range es {
		row := pages.AuditRow{Seq: e.Seq, At: e.At.UTC().Format("2006-01-02 15:04:05"), Actor: e.Actor, Source: e.Source,
			Action: e.Action, Target: e.Target, Unreadable: e.Unreadable}
		if len(e.Data) > 0 {
			// Readable JSON; templ escapes it for the page.
			var sb strings.Builder
			enc := json.NewEncoder(&sb)
			enc.SetEscapeHTML(false)
			if enc.Encode(e.Data) == nil {
				row.Data = strings.TrimSpace(sb.String())
				if len(row.Data) > auditDataMax {
					row.Data = strings.ToValidUTF8(row.Data[:auditDataMax], "") + "\u2026"
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// auditHead is the newest entry of the organisation's log as one line, to keep
// on another machine and compare with later (`sheerglass audit verify --head`).
// The server says what it is: whoever controls it could say otherwise, which a
// line kept elsewhere shows later.
func (u *UI) auditHead(w http.ResponseWriter, r *http.Request, q *request) {
	o, ok := u.orgReads(q.actor)
	if !ok {
		http.NotFound(w, r)
		return
	}
	line, err := o.auditHeadLine(r.Context())
	if err != nil {
		// Only a service refusal is asked its status: ErrorStatus logs
		// whatever else it is given, which internalError logs once.
		var se *api.ServiceError
		if errors.As(err, &se) {
			if code, _ := api.ErrorStatus(err); code != http.StatusInternalServerError {
				http.Error(w, http.StatusText(code), code)
				return
			}
		}
		internalError(w, err)
		return
	}
	if line == "" {
		line = "# The audit log isn't signed yet, so it has no head to keep. A server signs it a quarter of an hour after it starts."
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-head.txt"`)
	_, _ = io.WriteString(w, line+"\n")
}
