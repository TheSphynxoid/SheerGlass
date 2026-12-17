package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The server checks its audit logs by itself: everything after a start, the
// newest part every 15 minutes, and once a day more. What it finds in an
// organisation's log goes to that organisation; what concerns the signing keys,
// the platform's log or all logs goes to the operators, once, with the number of
// organisations that have findings of their own. Nothing here stops anything.

const (
	// auditSlow is how long the daily check of everything may take. Beyond it,
	// everything is checked once a week, and daily what was written since: a
	// log only grows, and an entry that was checked is covered by the
	// signatures after it.
	auditSlow   = time.Minute
	auditWeekly = 7 * 24 * time.Hour
	// auditUnknownFor is how long a log may be one that can't be checked before
	// that is critical.
	auditUnknownFor = 24 * time.Hour
	// auditAgain is the least time between two alerts about one log, for a
	// break that keeps changing.
	auditAgain = time.Hour
	// auditIntactKey is the state that has when everything was last intact.
	auditIntactKey = "audit/intact"
	// auditToldKey is the state that has the log id under which people were
	// last told of a problem: another one when it is over says that an
	// operator accepted it.
	auditToldKey = "audit/told"
)

// auditWatch is what the checks remember, in memory.
type auditWatch struct {
	mu     sync.Mutex // one check at a time
	last   *audit.BoxResult
	fullAt time.Time // of the last check of everything
	took   time.Duration
	period int64 // the newest one then

	shown atomic.Pointer[shownAudit] // the newest check of everything, the pages' too

	witnesses witnessed // how far the nodes hold each log (auditwitness.go)
}

type shownAudit struct {
	r  audit.BoxResult
	at time.Time
}

// CheckAudit checks the audit logs at now and raises what it finds. from is the
// signing period from which on to check; daily asks for more than that. It is
// sheerglassd's loop's, and changes nothing but the notifications' own state.
func (s *Service) CheckAudit(ctx context.Context, now time.Time, from int64, daily bool) error {
	w := &s.audits
	if !w.mu.TryLock() {
		return nil
	}
	defer w.mu.Unlock()
	full := w.last == nil || daily && (w.took <= auditSlow || !now.Before(w.fullAt.Add(auditWeekly)))
	if !full {
		if daily {
			from = w.period
		}
		r, err := s.log.CheckAll(ctx, from)
		// A part tells of no problem before it. With anything else than is
		// known, everything is looked at.
		full = err != nil || !knownFindings(*w.last, r)
	}
	if full {
		p, _, err := s.st.AuditPeriod(ctx, 0)
		if err != nil {
			return s.auditUnfinished(ctx, now, err)
		}
		began := time.Now()
		r, err := s.log.CheckAll(ctx, 0)
		if err != nil {
			return s.auditUnfinished(ctx, now, err)
		}
		w.shown.Store(&shownAudit{r, now})
		w.last, w.fullAt, w.took, w.period = &r, now, time.Since(began), p.Number
		if r.State() == audit.Intact {
			if err := s.watchScope(s.settings.DefaultOrg()).PutNotifyState(ctx, store.NotifyState{Key: auditIntactKey, PendingSince: now}); err != nil {
				return err
			}
		}
	}
	return s.raiseAudit(ctx, now, *w.last)
}

// knownFindings reports whether part, a check of the newest part, finds nothing
// that last doesn't have, and the same about the keys.
func knownFindings(last, part audit.BoxResult) bool {
	if audit.Same(last.Findings("")) != audit.Same(part.Findings("")) {
		return false
	}
	for _, org := range part.Orgs() {
		had := last.Findings(org)
		for _, p := range part.Findings(org) {
			if !slices.ContainsFunc(had, func(q audit.Problem) bool { return q.Reason == p.Reason && q.From == p.From }) {
				return false
			}
		}
	}
	return true
}

// auditUnfinished tells the operators that the check could not finish. That
// never counts as intact.
func (s *Service) auditUnfinished(ctx context.Context, now time.Time, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.audits.last = nil // the next check is of everything
	sc := s.watchScope(s.settings.DefaultOrg())
	text := auditMessage{what: []string{"The check of the audit logs could not finish. The server's journal says why."}, unsure: true, box: true}
	return errors.Join(fmt.Errorf("api: check the audit logs: %w", err),
		s.auditAlert(ctx, sc, now, "unfinished", notify.Warning, text.String(s.lastIntact(ctx), now), true, auditLogUnknown))
}

// lastIntact is when the server's check of everything last found nothing.
func (s *Service) lastIntact(ctx context.Context) time.Time {
	st, _, err := s.watchScope(s.settings.DefaultOrg()).NotifyStateOf(ctx, auditIntactKey)
	if err != nil {
		return time.Time{}
	}
	return st.PendingSince
}

// raiseAudit raises r: to each organisation what is in its own log, to the
// operators the rest.
func (s *Service) raiseAudit(ctx context.Context, now time.Time, r audit.BoxResult) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	intact := s.lastIntact(ctx)
	var errs []error
	for _, o := range orgs {
		errs = append(errs, s.raiseFindings(ctx, s.watchScope(o.ID), now, r.Findings(o.ID), 0, nil, intact, false, r.LogID))
	}
	own := append(r.Findings(""), r.Findings(platformOrg)...)
	others := 0
	for _, org := range r.Orgs() {
		if org != platformOrg {
			others++ // a deleted organisation's log too
		}
	}
	errs = append(errs, s.raiseFindings(ctx, s.watchScope(s.settings.DefaultOrg()), now, own, others, r.Schema, intact, true, r.LogID))
	return errors.Join(errs...)
}

func (s *Service) raiseFindings(ctx context.Context, sc *store.Scoped, now time.Time, fs []audit.Problem, others int, foreign []store.SchemaChange, intact time.Time, box bool, logID string) error {
	if len(fs) == 0 && others == 0 {
		return s.auditAlert(ctx, sc, now, "", "", "", box, logID)
	}
	text := auditMessage{box: box, unsure: audit.StateOf(fs) != audit.Broken && others == 0}
	for _, p := range fs[:min(len(fs), 5)] {
		text.what = append(text.what, auditFinding(p))
	}
	if n := len(fs) - 5; n > 0 {
		text.what = append(text.what, fmt.Sprintf("And %d more.", n))
	}
	// Entries that are gone: whether the recorded rollback or restore explains
	// them is said, and decides nothing.
	// What is missing is what lies beyond where the log ends now: a signed head
	// that doesn't fit leaves the entries before it unvouched, not missing.
	gone := map[string][]int64{}
	var ends map[string]int64
	for _, p := range fs {
		if p.Reason != audit.ReasonGone || p.From <= 0 {
			continue
		}
		if ends == nil {
			ends = map[string]int64{}
			if all, err := s.st.AuditLogs(ctx); err == nil {
				for _, e := range all {
					ends[e.Org] = e.Seq
				}
			}
		}
		if from := max(p.From, ends[p.Org]+1); from <= p.To {
			gone[p.Org] = append(gone[p.Org], from, p.To)
		}
	}
	for _, o := range slices.Sorted(maps.Keys(gone)) {
		if says := s.wentBackSays(o, gone[o]); says != "" {
			text.what = append(text.what, says)
		}
	}
	if len(foreign) > 0 {
		// Counted: their names were chosen by whoever made them, and are on the
		// page and in the CLI alone.
		text.what = append(text.what, "In the database, "+foreignCounts(foreign)+
			". The Platform audit page and `sheerglass platform audit verify` name them.")
	}
	name := audit.Same(fs)
	if others > 0 {
		name += fmt.Sprintf("+%d", others)
		text.what = append(text.what, fmt.Sprintf("The logs of %d organisation(s) have problems of their own. Their people are told which.", others))
	}
	severity := notify.Critical
	if text.unsure {
		severity = notify.Warning
	}
	return s.auditAlert(ctx, sc, now, name, severity, text.String(intact, now), box, logID)
}

// foreignCounts is what is foreign in the database, counted by type and how,
// such as "1 trigger added, 2 tables changed".
func foreignCounts(cs []store.SchemaChange) string {
	type kind struct{ typ, how string }
	n := map[kind]int{}
	var order []kind
	for _, c := range cs {
		k := kind{"object", c.How}
		if slices.Contains([]string{"table", "index", "trigger", "view"}, c.Type) {
			k.typ = c.Type
		}
		if !slices.Contains([]string{store.Added, store.Changed, store.Missing}, k.how) {
			k.how = "changed"
		}
		if n[k] == 0 {
			order = append(order, k)
		}
		n[k]++
	}
	var parts []string
	for _, k := range order {
		typ := k.typ
		if n[k] > 1 {
			typ += "s"
			if k.typ == "index" {
				typ = "indexes"
			}
		}
		parts = append(parts, fmt.Sprintf("%d %s %s", n[k], typ, k.how))
	}
	return strings.Join(parts, ", ")
}

// auditFinding is p as a person reads it: numbers and a fixed sentence.
func auditFinding(p audit.Problem) string {
	where := "All logs"
	switch {
	case p.From > 0 && p.From == p.To:
		where = fmt.Sprintf("Entry %d", p.From)
	case p.From > 0:
		where = fmt.Sprintf("Entries %d to %d", p.From, p.To)
	}
	if p.Org == platformOrg {
		where = "The platform's log, " + strings.ToLower(where[:1]) + where[1:]
	}
	return where + ": " + p.Reason + "."
}

// auditMessage is the body of an alert: what was found and since when, what it may
// mean, and what to do.
type auditMessage struct {
	what        []string
	unsure, box bool
}

func (t auditMessage) String(intact, now time.Time) string {
	const at = "2006-01-02 15:04 UTC"
	var b strings.Builder
	b.WriteString(strings.Join(t.what, "\n"))
	fmt.Fprintf(&b, "\n\nFound on %s.", now.UTC().Format(at))
	if !intact.IsZero() {
		fmt.Fprintf(&b, " The last check of everything that found nothing was on %s.", intact.UTC().Format(at))
	}
	if t.unsure {
		b.WriteString("\n\nWhat it may mean: something can't be read, such as a file or a damaged entry. Nothing says that the log was changed, but it can't be ruled out either.")
	} else {
		b.WriteString("\n\nWhat it may mean: a backup of the database was put back, an upgrade was rolled back, the database was damaged, or somebody changed it.")
	}
	if t.box {
		b.WriteString("\n\nWhat to do: if you know the cause, accept it on the Platform audit page, or with `sheerglass platform audit accept`. " +
			"If nobody does, treat it as a break-in, and keep a copy of the server's state folder first. " +
			"`sheerglass platform audit verify` shows every problem, and \"The audit log's signatures\" in docs/install.md explains each.")
	} else {
		b.WriteString("\n\nWhat to do: ask an operator of this server whether one of these happened. If nobody knows of a cause, treat it as a break-in. " +
			"`sheerglass audit verify` shows the details.")
	}
	b.WriteString("\n\nSheerGlass goes on working, and new entries are written as before.")
	return b.String()
}

// auditLogUnknown is the log id of a check that could not finish.
const auditLogUnknown = "?"

// auditAlert brings what people were told of sc's log (or with box, of the
// box's) to name: "" is nothing wrong. They hear once of one problem, again when
// another one appears, or when a log can't be checked for a day, and once when
// it is over, with whether an operator accepted it: then the log id differs
// from logID when they were told.
func (s *Service) auditAlert(ctx context.Context, sc *store.Scoped, now time.Time, name string, severity notify.Severity, body string, box bool, logID string) error {
	e := notify.Event{Kind: notify.AuditBroken, Org: sc.Org(), Subject: name, Severity: severity, Body: body, Link: "/audit"}
	over := notify.AuditAccepted
	if box {
		e.Kind, e.Box, e.Link, over = notify.AuditBoxBroken, true, "/platform/audit", notify.AuditBoxAccepted
	}
	prefix := throttleKey(e, string(e.Kind)+"///")
	all, err := sc.NotifyStates(ctx, prefix)
	if err != nil {
		return err
	}
	var open []store.NotifyState
	for _, st := range all {
		if st.Open {
			open = append(open, st)
		}
	}
	slices.SortFunc(open, func(a, b store.NotifyState) int { return b.LastSentAt.Compare(a.LastSentAt) })
	subject := func(st store.NotifyState) string {
		s, _, _ := strings.Cut(strings.TrimPrefix(st.Key, prefix), "/")
		return s
	}
	closeAll := func(sts []store.NotifyState) error {
		for _, st := range sts {
			st.Open = false
			if err := sc.PutNotifyState(ctx, st); err != nil {
				return err
			}
		}
		return nil
	}
	if name == "" {
		if len(open) == 0 {
			return nil
		}
		// One message, for the newest; the others were replaced by it.
		if err := closeAll(open[1:]); err != nil {
			return err
		}
		e.Kind, e.Subject, e.Severity = over, subject(open[0]), ""
		e.Body = "The check finds nothing wrong any more."
		if told, ok, err := sc.NotifyStateOf(ctx, auditToldKey); err == nil && ok {
			if string(told.Data) != logID {
				e.Body += " An operator accepted the break, which stays named in every later check."
				if !box {
					e.Body += " Ask an operator of this server who did, and why."
				}
			} else {
				e.Body += " What was found went away by itself, and nobody accepted it. A file that could not be read and is back explains that, " +
					"and so does somebody who undid a change. If nobody knows of such a cause, ask about it."
			}
		}
		return s.raiseIfDue(ctx, sc, e, now)
	}
	var told notify.Severity
	for _, st := range open {
		if subject(st) == name {
			told = notify.Max(told, notify.Severity(st.Severity))
			if severity == notify.Warning && now.Sub(st.LastSentAt) >= auditUnknownFor {
				e.Severity = notify.Critical
			}
		}
	}
	if told == e.Severity || told == notify.Critical {
		return nil
	}
	if told == "" && len(open) > 0 && now.Sub(open[0].LastSentAt) < auditAgain && notify.Max(e.Severity, notify.Severity(open[0].Severity)) == notify.Severity(open[0].Severity) {
		return nil // it keeps changing: the next check after an hour tells
	}
	if err := closeAll(open); err != nil {
		return err
	}
	if logID != auditLogUnknown {
		if err := sc.PutNotifyState(ctx, store.NotifyState{Key: auditToldKey, Data: []byte(logID)}); err != nil {
			return err
		}
	}
	return s.raiseIfDue(ctx, sc, e, now)
}

// PlatformAuditVerify checks every audit log and the signing keys, and says
// what it finds: numbers and fixed sentences, never anything from an entry. It
// needs PermOperator.
func (s *Service) PlatformAuditVerify(ctx context.Context, a Actor) (*PlatformAuditVerify, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	return s.platformAuditVerify(ctx)
}

// maxAuditProblems bounds an answer's problems.
const maxAuditProblems = 200

func (s *Service) platformAuditVerify(ctx context.Context) (*PlatformAuditVerify, error) {
	r, err := s.log.CheckAll(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("api: check the audit logs: %w", err)
	}
	c := &shownAudit{r, s.now()}
	s.audits.shown.Store(c)
	return s.auditAnswer(ctx, c)
}

// LastPlatformAudit is PlatformAuditVerify's answer as of the last check of
// everything, whoever asked for it; it checks only if there was none since the
// start. For a page, which must not wait for a check each time. It needs
// PermOperator.
func (s *Service) LastPlatformAudit(ctx context.Context, a Actor) (*PlatformAuditVerify, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	if c := s.audits.shown.Load(); c != nil {
		return s.auditAnswer(ctx, c)
	}
	return s.platformAuditVerify(ctx)
}

func (s *Service) auditAnswer(ctx context.Context, c *shownAudit) (*PlatformAuditVerify, error) {
	r := c.r
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return nil, err
	}
	slug := map[string]string{}
	for _, o := range orgs {
		slug[o.ID] = o.Slug
	}
	out := &PlatformAuditVerify{State: string(r.State()), LogID: r.LogID, CheckedAt: c.at.UTC(), LastIntact: s.lastIntact(ctx), Locked: r.Locked, Hint: r.Hint,
		Problems: []PlatformAuditProblem{}, Breaks: []PlatformAuditBreak{}}
	for _, org := range append([]string{""}, r.Orgs()...) {
		for _, p := range r.Findings(org) {
			name := "" // all logs
			if n, ok := slug[p.Org]; ok {
				name = n
			} else if p.Org != "" {
				name = store.Printed(p.Org)
			}
			out.FromUpdate = out.FromUpdate || p.Reason == audit.ReasonWorded
			if len(out.Problems) < maxAuditProblems {
				out.Problems = append(out.Problems, PlatformAuditProblem{Org: name, From: p.From, To: p.To, Reason: p.Reason})
			}
		}
	}
	if len(r.Problems) > 0 {
		out.ProblemsID = r.Fingerprint()
	}
	for _, c := range r.Schema[:min(len(r.Schema), maxAuditProblems)] {
		out.Foreign = append(out.Foreign, c.String())
	}
	for _, b := range r.Breaks {
		out.Breaks = append(out.Breaks, PlatformAuditBreak{At: b.At, By: b.By, Reason: b.Reason})
	}
	if out.Witnesses, err = s.auditWitnesses(ctx, slug); err != nil {
		return nil, err
	}
	return out, nil
}

// AcceptAuditBreak accepts the problems that req names: the logs are sealed as
// they are and signed with a new key, under a new log id, and every later check
// still names the break. It needs PermOperator and a reason, and is never an
// agent's. What was shown must still be what is there (KindConflict).
func (s *Service) AcceptAuditBreak(ctx context.Context, a Actor, req PlatformAuditAcceptRequest) (*PlatformAuditVerify, error) {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "AcceptAuditBreak"); err != nil {
		return nil, err
	}
	if err := needOperator(a); err != nil {
		return nil, err
	}
	if err := checkReason(req.Reason); err != nil {
		return nil, err
	}
	const again = "the problems are not the ones you were shown any more; look at them again. Nothing was changed"
	if now, err := s.platformAuditVerify(ctx); err != nil {
		return nil, err
	} else if len(now.Problems) > 0 && now.LogID != req.LogID {
		return nil, serviceErr(KindConflict, again)
	}
	removed, err := s.log.Accept(ctx, audit.Acceptance{By: a.Name, Reason: req.Reason, Seen: req.ProblemsID, LeaveOutLocked: req.LeaveOutLocked, WithoutText: req.WithoutText})
	switch {
	case errors.Is(err, audit.ErrOtherProblems):
		return nil, serviceErr(KindConflict, again)
	case errors.Is(err, audit.ErrIntact):
		return nil, serviceErr(KindConflict, "the audit logs are intact: there is nothing to accept")
	case errors.Is(err, audit.ErrStandsStill):
		return nil, serviceErr(KindConflict, "the signing key only hasn't moved for two days, which accepting doesn't change. If the server's clock is wrong, set it; otherwise the server's journal says why the key doesn't move")
	case errors.Is(err, audit.ErrEvidence):
		log.Printf("sheerglassd: %v", err)
		return nil, serviceErr(KindConflict, "what would be removed from the database can't be kept whole, because it is too large or the disk is full, so nothing was removed. "+
			"Copy the server's state folder first, with the server stopped. Then make room on the disk, or go on without the whole text (--without-text)")
	case errors.Is(err, audit.ErrLocked):
		return nil, serviceErr(KindConflict, "the key of an organisation's records is missing from the database, so its entries can't be judged; nothing was changed. "+
			"Put a backup back that has it, or, if it is lost for good, say so (--leave-out-locked)")
	case errors.Is(err, store.ErrSchemaChanged):
		return nil, serviceErr(KindConflict, "a table of the database was changed, which can't be put right here; nothing was changed. Put a backup of the database back")
	case errors.Is(err, audit.ErrNotErased):
		log.Printf("sheerglassd: %v", err)
	case err != nil:
		return nil, fmt.Errorf("api: accept a break in the audit logs: %w", err)
	}
	// Tell who was told of it, and look at everything again.
	if err := s.CheckAudit(context.WithoutCancel(ctx), s.now(), 0, true); err != nil {
		log.Printf("sheerglassd: %v", err)
	}
	out, err := s.platformAuditVerify(ctx)
	if err != nil {
		return nil, err
	}
	out.RemovedFile = removed
	return out, nil
}

func (s *Server) handlePlatformAuditVerify(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.PlatformAuditVerify(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAcceptAuditBreak(w http.ResponseWriter, r *http.Request, p principal) {
	var req PlatformAuditAcceptRequest
	if !readJSON(w, r, &req) {
		return
	}
	out, err := s.AcceptAuditBreak(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
