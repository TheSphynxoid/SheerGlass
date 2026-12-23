package ui

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The operator's Platform section: every organisation's names, members and
// apps with their state, the accounts, and the platform log. An operator
// sees names, never content (no env, secrets, logs or an organisation's own
// audit), and every account action needs a reason, shown for confirmation
// before it acts. A non-operator gets 404 on every route (the platform
// guard); the service checks the operator permission again.

// secPlatform is the section id of the platform notices.
const secPlatform = "platform"

// platformShell is the app shell of a platform page. An operator with a
// membership keeps its organisation's shell with the Platform group beside
// the pages; one of no organisation has the group alone.
func (u *UI) platformShell(r *http.Request, q *request, title, active string) components.LayoutProps {
	if q.sess.Org == api.PlatformSessionOrg {
		l := components.LayoutProps{
			Title: title, Active: active, Org: "Platform", Account: q.actor.Name,
			CSRF: q.csrf(), Assets: u.assets, Version: u.version, Operator: true, PlatformOnly: true,
			Unread: u.unread(r.Context(), q.actor), Security: u.securityBanner(r.Context(), q.actor),
		}
		// An account that has since become a member of an organisation can
		// switch into it without signing in again.
		if orgs, err := u.svc.AccountOrgs(r.Context(), q.sess.AccountID); err != nil {
			log.Printf("sheerglassd: ui: organisations for the switcher: %v", err)
		} else {
			for _, o := range orgs {
				l.Orgs = append(l.Orgs, components.OrgChoice{Slug: o.Slug, Name: o.Name})
			}
		}
		return l
	}
	l := u.shell(r, q, title, active)
	l.Operator = true
	return l
}

// platformOverview is /platform. To app.js, which asks for it once a minute,
// it answers with the parts that show figures alone.
func (u *UI) platformOverview(w http.ResponseWriter, r *http.Request, q *request) {
	if isHTMX(r) {
		u.platformParts(w, r, q)
		return
	}
	u.platformOverviewWith(w, r, q, http.StatusOK, nil)
}

// platformOverviewWith renders the overview with a note or a refusal (of
// setting a box secret).
func (u *UI) platformOverviewWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	o, err := u.svc.PlatformOverview(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.PlatformProps{Layout: u.platformShell(r, q, "Platform", "platform"), CSRF: q.csrf(), Notice: n}
	// The box's secrets to suggest: the tunnel token, and the password
	// of the target backup.self_target names (the names SetPlatformSecret
	// takes), read from the box's organisation's settings only when the
	// session is in it.
	p.BoxSecretNames = []string{ingress.TunnelTokenSecret}
	if b, ok := u.orgReads(q.actor); ok && b.isDefault() {
		if name := b.selfTargetPassword(r); name != "" && name != ingress.TunnelTokenSecret {
			p.BoxSecretNames = append(p.BoxSecretNames, name)
		}
	}
	p.Figures = platformFigures(o, u.boxLinks(q), u.now())
	if st := u.security(r.Context(), q.actor); st != nil {
		v := securityView(st, u.version)
		p.Security, p.Layout.Security = &v, u.bannerOf(st, q.actor)
	}
	render(w, r, code, pages.PlatformOverview(p))
}

// platformParts answers the Platform page's refresh.
func (u *UI) platformParts(w http.ResponseWriter, r *http.Request, q *request) {
	o, err := u.svc.PlatformOverview(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	render(w, r, http.StatusOK, pages.PlatformParts(platformFigures(o, u.boxLinks(q), u.now())))
}

// stateCounts is the apps' states counted, "Failed 1, Running 2", in the
// order the states first appear by name.
func stateCounts(apps []api.AppState) string {
	var order []string
	n := map[string]int{}
	for _, a := range apps {
		if n[a.Status] == 0 {
			order = append(order, a.Status)
		}
		n[a.Status]++
	}
	slices.Sort(order)
	parts := make([]string, len(order))
	for i, s := range order {
		parts[i] = statusWord(s) + " " + strconv.Itoa(n[s])
	}
	return strings.Join(parts, ", ")
}

// statusWord is an app status in the words of the app's own pages. The API
// tells an operator less than those pages know: two of its values stand for
// two words each.
func statusWord(s string) string {
	switch s {
	case api.StatusNone:
		return components.StatusNotDeployed.Word
	case api.StatusDeploying:
		return components.StatusDeploying.Word
	case api.StatusFailed:
		return components.StatusFailed.Word
	case api.StatusDegraded:
		return components.StatusUnhealthy.Word + " or " + strings.ToLower(components.StatusRestarting.Word)
	case api.StatusRunning:
		return components.StatusRunning.Word
	case api.StatusUnknown:
		return components.StatusUnknown.Word + " or " + strings.ToLower(components.StatusWaiting.Word)
	}
	return components.StatusUnknown.Word
}

// platformOrgsPage is /platform/orgs.
func (u *UI) platformOrgsPage(w http.ResponseWriter, r *http.Request, q *request) {
	orgs, err := u.svc.PlatformOrgs(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.PlatformOrgsProps{Layout: u.platformShell(r, q, "Organisations", "platform-orgs")}
	for _, o := range orgs {
		p.Rows = append(p.Rows, pages.PlatformOrgRow{Slug: o.Slug, Name: o.Name, Members: o.Usage.Members, Apps: o.Usage.Apps,
			States: stateCounts(o.Apps), Nodes: o.Usage.Nodes})
	}
	render(w, r, http.StatusOK, pages.PlatformOrgs(p))
}

// platformOrgPage is /platform/orgs/{slug}: the organisation's members and
// apps. The form into its own pages shows only to a member.
func (u *UI) platformOrgPage(w http.ResponseWriter, r *http.Request, q *request) {
	slug := r.PathValue("slug")
	orgs, err := u.svc.PlatformOrgs(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	i := slices.IndexFunc(orgs, func(o api.PlatformOrg) bool { return o.Slug == slug })
	if i < 0 {
		http.NotFound(w, r)
		return
	}
	o := orgs[i]
	p := pages.PlatformOrgProps{Layout: u.platformShell(r, q, o.Name, "platform-orgs"), CSRF: q.csrf(),
		Slug: o.Slug, Name: o.Name, Nodes: o.Usage.Nodes}
	for _, m := range o.Members {
		p.Members = append(p.Members, pages.PlatformMember{Account: m.Account, Role: m.Role})
	}
	for _, a := range o.Apps {
		p.Apps = append(p.Apps, pages.PlatformApp{Name: a.Name, Status: statusWord(a.Status), Node: a.Node})
	}
	mine, err := u.svc.AccountOrgs(r.Context(), q.sess.AccountID)
	if err != nil {
		internalError(w, err)
		return
	}
	p.Open = slices.ContainsFunc(mine, func(m api.OrgView) bool { return m.Slug == slug })
	render(w, r, http.StatusOK, pages.PlatformOrg(p))
}

// platformAccountsPage is /platform/accounts.
func (u *UI) platformAccountsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.platformAccountsWith(w, r, q, http.StatusOK, nil, nil, nil, nil)
}

// platformAccountsWith renders the accounts page with an answer: a note or
// refusal, the preview of an action, or the invite just made (the only
// response that carries its link).
func (u *UI) platformAccountsWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, c *pages.PlatformConfirm, inv *pages.InviteLink, as []api.AccountView) {
	unread := false
	if as == nil {
		var err error
		if as, err = u.svc.Accounts(r.Context(), q.actor); err != nil {
			if inv == nil {
				internalError(w, err)
				return
			}
			unread = notRead(r, err)
		}
	}
	p := pages.PlatformAccountsProps{Layout: u.platformShell(r, q, "Accounts", "platform-accounts"), CSRF: q.csrf(),
		Notice: n, Confirm: c, Invite: inv, NotRead: unread}
	if vs, err := u.svc.PlatformInvites(r.Context(), q.actor); err != nil {
		p.InvitesNotRead = true
	} else {
		p.Invites = openInviteRows(vs)
	}
	for _, a := range as {
		p.Rows = append(p.Rows, pages.PlatformAccountRow{Name: a.Name, Operator: a.Operator, TOTP: a.TOTP,
			Email: a.Email, EmailVerified: a.EmailVerified, WrongCodes: a.WrongCodes, Orgs: a.Orgs})
	}
	render(w, r, code, pages.PlatformAccounts(p))
}

// platformRefused answers a refused platform action with the accounts page
// and the refusal.
func (u *UI) platformRefused(w http.ResponseWriter, r *http.Request, q *request, err error) {
	code, _ := api.ErrorStatus(err)
	if code == http.StatusInternalServerError {
		log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
	}
	n := appNotice(secPlatform, err)
	u.platformAccountsWith(w, r, q, code, &n, nil, nil, nil)
}

// accountAction is one of the account actions: its note after it acted, the
// preview's title and button, and what it will do to an account.
type accountAction struct {
	// endsSession: acting on one's own account ends this session (the
	// authenticator reset); demotes: turning the flag off removes the
	// operator's own platform access.
	endsSession, demotes bool
	// proves: the action needs the proof of the person (needProof), as
	// recovering an account does; making an operator needs it too.
	proves bool
	// done is the note after it acted.
	done func(name string, on bool) string
	// title and button word the confirmation.
	title, button func(name string, on bool) string
	// effects is what the action will do to the account (as it is now).
	effects func(a api.AccountView, on bool, self bool) []string
}

var (
	actionOperator = accountAction{
		demotes: true,
		done: func(name string, on bool) string {
			if on {
				return name + " is now an operator."
			}
			return name + " is no longer an operator."
		},
		title: func(name string, on bool) string {
			if on {
				return "Make " + name + " an operator"
			}
			return "Remove " + name + " as an operator"
		},
		button: func(name string, on bool) string {
			if on {
				return "Make an operator"
			}
			return "Remove as an operator"
		},
		effects: func(a api.AccountView, on bool, self bool) []string {
			if on {
				out := []string{a.Name + " will see every organisation's names, members and apps (never their content) and manage accounts, and will be able to turn others into operators."}
				if !a.TOTP {
					out = append(out, a.Name+" has not confirmed an authenticator, so this will be refused: an operator must.")
				}
				if a.Operator {
					out = append(out, a.Name+" is an operator already.")
				}
				return out
			}
			out := []string{a.Name + " will lose the operator powers and its platform tokens will be revoked."}
			if self {
				out = append(out, "This is your own account: your platform access ends with it.")
			}
			out = append(out, "It is refused when "+a.Name+" is the last operator who can sign in.")
			if !a.Operator {
				out = append(out, a.Name+" is not an operator.")
			}
			return out
		},
	}
	actionUnlock = accountAction{
		proves: true,
		done:   func(name string, _ bool) string { return "Unlocked " + name + "." },
		title:  func(name string, _ bool) string { return "Unlock " + name },
		button: func(string, bool) string { return "Unlock" },
		effects: func(a api.AccountView, _ bool, _ bool) []string {
			out := []string{"Clears the failed sign-ins counted for " + a.Name + ", so its sign-ins stop waiting. Failures never lock an account."}
			if a.WrongCodes > 0 {
				out = append(out, fmt.Sprintf("Clears the %d wrong authenticator codes that followed its right password, "+
					"so no address is refused its codes; whoever sent them knows the password.", a.WrongCodes))
			}
			return out
		},
	}
	actionResetTOTP = accountAction{
		endsSession: true,
		proves:      true,
		done:        func(name string, _ bool) string { return "Reset the authenticator of " + name + "." },
		title:       func(name string, _ bool) string { return "Reset the authenticator of " + name },
		button:      func(string, bool) string { return "Reset the authenticator" },
		effects: func(a api.AccountView, _ bool, self bool) []string {
			out := []string{
				"Removes the authenticator of " + a.Name + " and ends its sessions and API tokens in every organisation.",
				"At its next sign-in its password alone sets up a new authenticator; until then it cannot sign in.",
			}
			if self {
				out = append(out, "This is your own account: this session ends.")
			}
			if !a.TOTP {
				out = append(out, a.Name+" has no confirmed authenticator now.")
			}
			return out
		},
	}
)

// platformOperator turns an account's operator flag on or off ("on" in the
// form).
func (u *UI) platformOperator(w http.ResponseWriter, r *http.Request, q *request) {
	name, on := r.PathValue("account"), formValue(r, "on") == "true"
	u.accountAction(w, r, q, actionOperator, on, func(reason string) error {
		if err := u.proveTypedOperator(r, q); err != nil {
			return err
		}
		return u.svc.SetOperator(r.Context(), q.actor, name, on, reason)
	})
}

// platformUnlock clears an account's failed sign-ins.
func (u *UI) platformUnlock(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("account")
	u.accountAction(w, r, q, actionUnlock, false, func(reason string) error {
		if err := u.proveTypedOperator(r, q); err != nil {
			return err
		}
		return u.svc.UnlockAccount(r.Context(), q.actor, name, reason)
	})
}

// platformResetTOTP resets an account's authenticator.
func (u *UI) platformResetTOTP(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("account")
	u.accountAction(w, r, q, actionResetTOTP, false, func(reason string) error {
		if err := u.proveTypedOperator(r, q); err != nil {
			return err
		}
		return u.svc.ResetTOTP(r.Context(), q.actor, name, reason)
	})
}

// accountAction runs an account action in two steps. A post with a reason
// and no confirmation answers with what it will do and changes nothing; the
// post that carries the confirmation (the preview's form) acts. A reason is
// required either way, and the service records it.
func (u *UI) accountAction(w http.ResponseWriter, r *http.Request, q *request, act accountAction, on bool, run func(reason string) error) {
	name, reason := r.PathValue("account"), formValue(r, "reason")
	if err := api.CheckReason(reason); err != nil {
		u.platformRefused(w, r, q, err)
		return
	}
	if formValue(r, "confirm") == "yes" {
		if err := run(reason); err != nil {
			u.platformRefused(w, r, q, err)
			return
		}
		if name == q.actor.Name && (act.endsSession || !on && act.demotes) {
			// The change ended this account's own access: the page would be
			// rendered for a stale actor.
			if act.endsSession {
				clearCookie(w, r)
				redirect(w, r, signInPath)
			} else {
				redirect(w, r, "/")
			}
			return
		}
		n := pages.Notice{Section: secPlatform, Message: act.done(name, on)}
		u.platformAccountsWith(w, r, q, http.StatusOK, &n, nil, nil, nil)
		return
	}
	as, err := u.svc.Accounts(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	i := slices.IndexFunc(as, func(a api.AccountView) bool { return a.Name == name })
	if i < 0 {
		u.platformRefused(w, r, q, &api.ServiceError{Kind: api.KindNotFound, Message: fmt.Sprintf("no account %q", name)})
		return
	}
	c := pages.PlatformConfirm{Path: r.URL.Path, Title: act.title(name, on), Reason: reason,
		Effects: act.effects(as[i], on, name == q.actor.Name), Button: act.button(name, on)}
	if act.title(name, true) != act.title(name, false) {
		c.On = strconv.FormatBool(on)
	}
	c.Proof = (act.proves || act.demotes && on) && !u.proved(q) // recovering an account, or making an operator
	u.platformAccountsWith(w, r, q, http.StatusOK, nil, &c, nil, as)
}

// platformInvite makes an operator invite in two steps, like the account
// actions: a post with a reason and no confirmation answers with what it
// will do and makes nothing; the confirmation makes the invite and answers
// with its link, once: this response is the only one that carries it. The
// platform log keeps the reason.
func (u *UI) platformInvite(w http.ResponseWriter, r *http.Request, q *request) {
	reason := formValue(r, "reason")
	if err := api.CheckReason(reason); err != nil {
		u.platformRefused(w, r, q, err)
		return
	}
	if formValue(r, "confirm") != "yes" {
		c := pages.PlatformConfirm{Path: r.URL.Path, Title: "Make an operator invite", Reason: reason,
			Effects: []string{
				"Makes a single-use invite code that expires in 72 hours; its link is shown once, on the next page.",
				"Whoever accepts it gets an operator account that belongs to no organisation: it sees every organisation's names, members and apps (never their content) and manages accounts.",
			}, Button: "Make the invite", Proof: !u.proved(q)}
		u.platformAccountsWith(w, r, q, http.StatusOK, nil, &c, nil, nil)
		return
	}
	err := u.proveTypedOperator(r, q)
	var code string
	if err == nil {
		code, err = u.svc.CreatePlatformInvite(r.Context(), q.actor, reason)
	}
	if err != nil {
		u.platformRefused(w, r, q, err)
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	inv := pages.InviteLink{
		URL: scheme + "://" + r.Host + "/invite/" + code, Code: code, Role: "operator",
		Expires: time.Now().Add(api.InviteTTL).UTC().Format("2006-01-02 15:04 UTC"),
	}
	u.platformAccountsWith(w, r, q, http.StatusOK, nil, nil, &inv, nil)
}

// platformAuditPageSize is how many entries one page of the platform log lists.
const platformAuditPageSize = 50

// platformAuditHref is the page's own link for the filters and a cursor.
func platformAuditHref(actor, action string, before int64) string {
	v := url.Values{}
	if actor != "" {
		v.Set("actor", actor)
	}
	if action != "" {
		v.Set("action", action)
	}
	if before > 0 {
		v.Set("before", strconv.FormatInt(before, 10))
	}
	if len(v) == 0 {
		return "/platform/audit"
	}
	return "/platform/audit?" + v.Encode()
}

// platformAuditPage is /platform/audit, for ?actor=&action=&before=: the
// platform log, newest first, below the state of all audit logs (?check=now
// checks them first). Reading it is itself recorded there.
func (u *UI) platformAuditPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.platformAuditWith(w, r, q, http.StatusOK, nil)
}

// platformAcceptAudit accepts the problems of the audit logs that the form
// names.
func (u *UI) platformAcceptAudit(w http.ResponseWriter, r *http.Request, q *request) {
	v, err := u.svc.AcceptAuditBreak(r.Context(), q.actor, api.PlatformAuditAcceptRequest{LogID: formValue(r, "log_id"), ProblemsID: formValue(r, "problems_id"),
		Reason: formValue(r, "reason"), LeaveOutLocked: formValue(r, "leave_out_locked") == "true", WithoutText: formValue(r, "without_text") == "true"})
	if err != nil {
		code, _ := api.ErrorStatus(err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		n := appNotice(secPlatform, err)
		u.platformAuditWith(w, r, q, code, &n)
		return
	}
	n := pages.Notice{Section: secPlatform, Message: "Accepted. The logs are signed again from here on, under a new log id. The command line tool on people\u2019s computers will say that the log began anew: tell them."}
	if v.RemovedFile != "" {
		n.Details = append(n.Details, "What was removed from the database is in "+v.RemovedFile+" in the server's state folder.")
	}
	u.platformAuditWith(w, r, q, http.StatusOK, &n)
}

// auditCheckProps is v as the page shows it.
func auditCheckProps(v *api.PlatformAuditVerify) pages.AuditCheck {
	at := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }
	c := pages.AuditCheck{LogID: v.LogID, ProblemsID: v.ProblemsID, CheckedAt: at(v.CheckedAt), Foreign: v.Foreign, Locked: v.Locked, Worded: v.FromUpdate, Hint: v.Hint}
	c.Kind, c.Word = auditBadge(v.State, len(v.Breaks))
	if !v.LastIntact.IsZero() && v.State != "intact" {
		c.LastIntact = at(v.LastIntact)
	}
	for _, p := range v.Problems {
		row := pages.AuditProblem{Log: p.Org, Reason: p.Reason}
		switch {
		case p.Org == "":
			row.Log = "All logs"
		case p.Org == api.PlatformSessionOrg:
			row.Log = "The platform's log"
		}
		if p.From > 0 {
			if row.Entries = "#" + strconv.FormatInt(p.From, 10); p.To > p.From {
				row.Entries += " to #" + strconv.FormatInt(p.To, 10)
			}
		}
		c.Problems = append(c.Problems, row)
	}
	for _, b := range v.Breaks {
		c.Breaks = append(c.Breaks, pages.AcceptedBreak{At: at(b.At), By: b.By, Reason: b.Reason})
	}
	for _, w := range v.Witnesses {
		row := pages.AuditWitness{Node: w.Node, Log: w.Org, Entry: "#" + strconv.FormatInt(w.Seq, 10), At: at(w.At), Stale: w.Stale}
		if w.At.IsZero() {
			row.Entry, row.At = "-", "-"
		}
		for i, n := range w.Conflicts {
			if i > 0 {
				row.Conflicts += ", "
			}
			row.Conflicts += "#" + strconv.FormatInt(n, 10)
		}
		if w.Org == api.PlatformSessionOrg {
			row.Log = "The platform's log"
		}
		c.Witnesses = append(c.Witnesses, row)
	}
	return c
}

func (u *UI) platformAuditWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	qs := r.URL.Query()
	actor, action := qs.Get("actor"), qs.Get("action")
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
	// entries ends before platformAuditPageSize.
	var more bool
	es, err := u.svc.PlatformAudit(r.Context(), q.actor, api.AuditQuery{Actor: actor, Action: action, Newest: true,
		Before: before, Limit: platformAuditPageSize}.TellingMore(&more))
	if err != nil {
		var se *api.ServiceError
		if errors.As(err, &se) && se.Kind == api.KindInvalid {
			http.Error(w, se.Message, http.StatusBadRequest)
			return
		}
		internalError(w, err)
		return
	}
	p := pages.PlatformAuditProps{Layout: u.platformShell(r, q, "Platform audit", "platform-audit"), Actor: actor, Action: action, CSRF: q.csrf(), Notice: n}
	check := u.svc.LastPlatformAudit
	if qs.Get("check") == "now" || code == http.StatusConflict { // refused: it may have changed
		check = u.svc.PlatformAuditVerify
	}
	if v, err := check(r.Context(), q.actor); err != nil {
		log.Printf("sheerglassd: ui: the check of the audit logs: %v", err)
		p.Check = pages.AuditCheck{Kind: components.BadgeWarn, Word: "Can’t be checked", Failed: true}
	} else {
		p.Check = auditCheckProps(v)
	}
	if more && len(es) > 0 {
		p.OlderHref = platformAuditHref(actor, action, es[len(es)-1].Seq)
		p.OlderSeq = es[len(es)-1].Seq
	}
	if before > 0 {
		p.NewestHref = platformAuditHref(actor, action, 0)
	}
	p.Rows = auditRows(es)
	render(w, r, code, pages.PlatformAudit(p))
}
