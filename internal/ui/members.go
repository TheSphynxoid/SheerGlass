package ui

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/qr"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// The Members and Account pages: who belongs to the organisation, with
// what role. Every control shows only to a session whose perms allow it,
// and every action is checked again by the service.

// section ids of the notices.
const (
	secMembers = "members"
	secTokens  = "tokens"
	secAccount = "account"
)

// allRoles are the roles, least powerful first: a list or select that
// starts from it offers the smallest role first.
var allRoles = []api.Role{api.RoleViewer, api.RoleDeployer, api.RoleAdmin, api.RoleOwner}

// roleNames are roles as the page's selects carry them.
func roleNames(rs []api.Role) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out
}

// inviteRoles are the roles an actor may invite to: those whose
// permissions it holds itself. None for an actor that may not invite at
// all.
func inviteRoles(a api.Actor) []string {
	if !a.Holds(authz.MembersInvite) {
		return nil
	}
	var out []api.Role
	for _, r := range allRoles {
		if set, _ := authz.BuiltinRole(r); a.HoldsAll(set) {
			out = append(out, r)
		}
	}
	return roleNames(out)
}

// membersPage lists the members.
func (u *UI) membersPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.membersPageWith(w, r, q, http.StatusOK, nil, nil)
}

// membersPageWith renders the page with an answer: a note or refusal, or
// the invite just made (the only response that carries its link).
func (u *UI) membersPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, inv *pages.InviteLink) {
	ms, err := u.svc.Members(r.Context(), q.actor)
	var apps []api.AppSummary
	if err == nil {
		apps, err = u.svc.Apps(r.Context(), q.actor)
	}
	if err != nil {
		if inv == nil {
			internalError(w, err)
			return
		}
		render(w, r, code, pages.Members(pages.MembersProps{Layout: u.shell(r, q, "Members", "members"), CSRF: q.csrf(),
			Invite: inv, Notice: n, NotRead: notRead(r, err)}))
		return
	}
	p := pages.MembersProps{
		Layout: u.shell(r, q, "Members", "members"), CSRF: q.csrf(),
		Roles: roleNames(allRoles), Manage: q.actor.Holds(authz.MembersManage),
		InviteRoles: inviteRoles(q.actor), Invite: inv, Notice: n, Apps: appNames(apps), Proved: u.proved(q),
	}
	// One row per binding; the page groups them by person.
	for _, m := range ms {
		p.Rows = append(p.Rows, pages.MemberRow{Account: m.Account, Role: string(m.Role), App: m.App,
			Self: m.Account == q.actor.Name})
	}
	render(w, r, code, pages.Members(p))
}

// refused answers a failed members action with the page and the refusal.
func (u *UI) refused(w http.ResponseWriter, r *http.Request, q *request, sec string, err error, again func(code int, n *pages.Notice)) {
	code, _ := api.ErrorStatus(err)
	if code == http.StatusInternalServerError {
		log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
	}
	n := appNotice(sec, err)
	again(code, &n)
}

// changed is the note of a member change: what it ended.
func changed(what string, ch api.MemberChange) string {
	return fmt.Sprintf("%s Ended %s and %s.", what, plural(ch.TokensRevoked, "token"), plural(ch.SessionsRevoked, "session"))
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// afterOwnChange ends the browser's session when a change to this
// account's own membership ended its sessions (the service did): the next
// page would be a sign-in anyway.
func (u *UI) afterOwnChange(w http.ResponseWriter, r *http.Request, q *request, account string, ch api.MemberChange) bool {
	if account != q.actor.Name || ch.SessionsRevoked == 0 {
		return false
	}
	clearCookie(w, r)
	redirect(w, r, signInPath)
	return true
}

// scopeForm is where a role or an invite posted applies: the apps ticked
// (apps), none for the organisation. A form that says where (scope:
// "organisation" or "apps") must agree with its ticks, so a forgotten
// tick never gives a role on the whole organisation.
func scopeForm(r *http.Request) ([]string, error) {
	_ = r.ParseForm()
	var apps []string
	for _, a := range r.PostForm["apps"] {
		if a = strings.TrimSpace(a); a != "" {
			apps = append(apps, a)
		}
	}
	switch formValue(r, "scope") {
	case "":
	case "organisation":
		if len(apps) > 0 {
			return nil, &api.ServiceError{Kind: api.KindInvalid, Message: "The organisation was chosen and apps were ticked: choose one. Nothing was changed."}
		}
	case "apps":
		if len(apps) == 0 {
			return nil, &api.ServiceError{Kind: api.KindInvalid, Message: "Tick at least one app. Nothing was changed."}
		}
	default:
		return nil, &api.ServiceError{Kind: api.KindInvalid, Message: "Choose the organisation or apps. Nothing was changed."}
	}
	return apps, nil
}

// where names the scope of apps for a note.
func where(apps []string) string {
	if len(apps) == 0 {
		return "the organisation"
	}
	return strings.Join(apps, ", ")
}

// setMemberAccess gives a member a role, or changes one: on the
// organisation (no apps) or on each app ticked (the change dialog names
// the one app whose role it changes).
func (u *UI) setMemberAccess(w http.ResponseWriter, r *http.Request, q *request) {
	account, role := r.PathValue("account"), api.Role(formValue(r, "role"))
	apps, err := scopeForm(r)
	var ch api.MemberChange
	if err == nil {
		err = u.proveTyped(r, q)
	}
	if err == nil {
		ch, err = u.svc.SetMemberAccess(r.Context(), u.actor(q), account, api.AccessRequest{Role: role, Apps: apps})
	}
	if err != nil {
		u.refused(w, r, q, secMembers, err, func(code int, n *pages.Notice) { u.membersPageWith(w, r, q, code, n, nil) })
		return
	}
	if u.afterOwnChange(w, r, q, account, ch) {
		return
	}
	what := fmt.Sprintf("%s is now %s.", account, role)
	if len(apps) > 0 {
		what = fmt.Sprintf("%s is now %s on %s.", account, role, where(apps))
	}
	n := pages.Notice{Section: secMembers, Message: changed(what, ch)}
	u.membersPageWith(w, r, q, http.StatusOK, &n, nil)
}

// removeMemberAccess removes one of a member's roles (the app's, or the
// organisation's when the form names no app), after the box was ticked:
// a post without it changes nothing. A member's last role is not removed
// here (the service answers 409): removing the member does that.
func (u *UI) removeMemberAccess(w http.ResponseWriter, r *http.Request, q *request) {
	account, app := r.PathValue("account"), formValue(r, "app")
	var err error
	var ch api.MemberChange
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to remove the role. Nothing was changed."}
	} else {
		ch, err = u.svc.RemoveMemberAccess(r.Context(), u.actor(q), account, app)
	}
	if err != nil {
		u.refused(w, r, q, secMembers, err, func(code int, n *pages.Notice) { u.membersPageWith(w, r, q, code, n, nil) })
		return
	}
	if u.afterOwnChange(w, r, q, account, ch) {
		return
	}
	what := account + " no longer has a role on the organisation."
	if app != "" {
		what = account + " no longer has a role on " + app + "."
	}
	n := pages.Notice{Section: secMembers, Message: changed(what, ch)}
	u.membersPageWith(w, r, q, http.StatusOK, &n, nil)
}

// removeMember removes a member (every role it has, on the organisation
// and on apps), after the box was ticked: a post without it changes
// nothing.
func (u *UI) removeMember(w http.ResponseWriter, r *http.Request, q *request) {
	account := r.PathValue("account")
	var err error
	var ch api.MemberChange
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to remove the member. Nothing was changed."}
	} else {
		ch, err = u.svc.RemoveMember(r.Context(), u.actor(q), account)
	}
	if err != nil {
		u.refused(w, r, q, secMembers, err, func(code int, n *pages.Notice) { u.membersPageWith(w, r, q, code, n, nil) })
		return
	}
	if u.afterOwnChange(w, r, q, account, ch) {
		return
	}
	n := pages.Notice{Section: secMembers, Message: changed(account+" is no longer a member.", ch)}
	u.membersPageWith(w, r, q, http.StatusOK, &n, nil)
}

// makeInvite makes an invite for a role, on the organisation or on the
// apps ticked, and answers with its link, once: this response is the only
// one that carries it.
func (u *UI) makeInvite(w http.ResponseWriter, r *http.Request, q *request) {
	role := api.Role(formValue(r, "role"))
	apps, err := scopeForm(r)
	var code string
	if err == nil {
		err = u.proveTyped(r, q)
	}
	if err == nil {
		code, err = u.svc.CreateInvite(r.Context(), u.actor(q), api.InviteRequest{Role: role, Apps: apps})
	}
	if err != nil {
		u.refused(w, r, q, secMembers, err, func(code int, n *pages.Notice) { u.membersPageWith(w, r, q, code, n, nil) })
		return
	}
	// Behind the ingress r.TLS is nil and r.Host is the proxy's view: on the
	// public listener the link is https and the configured hostname.
	scheme, host := "http", r.Host
	switch {
	case api.IsPublic(r.Context()) && u.publicHost != nil:
		scheme, host = "https", u.publicHost()
	case r.TLS != nil:
		scheme = "https"
	}
	inv := pages.InviteLink{
		URL: scheme + "://" + host + "/invite/" + code, Code: code, Role: string(role), Apps: apps,
		Expires: time.Now().Add(api.InviteTTL).UTC().Format("2006-01-02 15:04 UTC"),
	}
	u.membersPageWith(w, r, q, http.StatusOK, nil, &inv)
}

// accountPage shows the signed-in account and its organisations.
func (u *UI) accountPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.accountPageWith(w, r, q, http.StatusOK, nil, nil)
}

func (u *UI) accountPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, seed *pages.NewSeed) {
	ms, err := u.svc.Members(r.Context(), q.actor)
	if err != nil && seed == nil {
		internalError(w, err)
		return
	}
	l := u.shell(r, q, "Account", "account")
	p := pages.AccountProps{Layout: l, CSRF: q.csrf(), Account: q.actor.Name, Orgs: l.Orgs, Notice: n, Seed: seed,
		Operator: q.actor.Operator, Email: u.emailPanel(r, q)}
	if err != nil {
		p.NotRead = notRead(r, err)
	}
	p.CanRenameOrg, p.CanDeleteOrg = u.orgActions(q)
	for _, o := range l.Orgs {
		if o.Current {
			p.OrgSlug, p.OrgName = o.Slug, o.Name
		}
	}
	var roles []string
	for _, m := range ms {
		if m.Account == q.actor.Name {
			roles = append(roles, m.RoleAt())
		}
	}
	p.Role = strings.Join(roles, ", ")
	render(w, r, code, pages.Account(p))
}

// leaveOrg takes the account out of the session's organisation, after the
// box was ticked. The service ends the account's tokens and sessions there,
// this one included; the browser moves on to the account's next
// organisation (by name) in a new session, or, with none left, signs out.
func (u *UI) leaveOrg(w http.ResponseWriter, r *http.Request, q *request) {
	var err error
	var next *api.OrgView
	// The next organisation's session is made only if nothing ended every
	// session of the account meanwhile (a password change, an authenticator
	// replaced or reset, "sign out everywhere").
	stamp, serr := u.sessions.Stamp(r.Context(), q.cookie)
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to leave. Nothing was changed."}
	} else {
		if orgs, oerr := u.svc.AccountOrgs(r.Context(), q.sess.AccountID); oerr == nil {
			for i := range orgs {
				if orgs[i].ID != q.sess.Org {
					next = &orgs[i]
					break
				}
			}
		}
		_, err = u.svc.LeaveOrg(r.Context(), u.actor(q))
	}
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.accountPageWith(w, r, q, code, n, nil) })
		return
	}
	if u.afterOrgLeft != nil {
		u.afterOrgLeft()
	}
	if next != nil && serr == nil {
		cookie, cerr := u.sessions.Continue(r.Context(), q.sess, next.ID, q.actor.Name, api.SessionCredential, session.Unended(q.sess.AccountID, stamp))
		if cerr == nil {
			setCookie(w, r, cookie, int(session.MaxAge.Seconds()))
			redirect(w, r, "/")
			return
		}
		log.Printf("sheerglassd: ui: starting the next organisation's session after leaving: %v", cerr)
	}
	clearCookie(w, r)
	redirect(w, r, signInPath)
}

// createOrg makes a new organisation (api.Service.CreateOrg, with the
// slug and name posted) of which the session's account becomes owner, and
// moves the session to it. A refusal shows the Account page with the
// answer.
func (u *UI) createOrg(w http.ResponseWriter, r *http.Request, q *request) {
	o, err := u.svc.CreateOrg(r.Context(), q.actor, formValue(r, "slug"), formValue(r, "name"))
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.accountPageWith(w, r, q, code, n, nil) })
		return
	}
	if err := u.sessions.SetOrg(r.Context(), q.cookie, o.ID, q.actor.Name); err != nil {
		internalError(w, err)
		return
	}
	redirect(w, r, "/")
}

// rotateTOTP starts replacing the account's authenticator: its password and
// a current code, then the answer shows the new seed (QR code, setup key and
// URI), once, beside the form that confirms it. A refusal is the one
// answer, whichever of the two was wrong.
func (u *UI) rotateTOTP(w http.ResponseWriter, r *http.Request, q *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	uri, err := u.svc.RotateTOTP(r.Context(), q.actor, r.PostFormValue("password"), formValue(r, "code"))
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.accountPageWith(w, r, q, code, n, nil) })
		return
	}
	seed := &pages.NewSeed{URI: uri}
	if seed.Key, err = identity.SetupKey(uri); err != nil {
		internalError(w, err)
		return
	}
	if svg, err := qr.SVG(uri); err != nil {
		log.Printf("sheerglassd: ui: the authenticator QR code: %v", err)
	} else {
		seed.QR = svg
	}
	u.accountPageWith(w, r, q, http.StatusOK, nil, seed)
}

// changePassword changes the account's password: the current one, a
// current code and the new one twice, which must agree before anything is
// checked. A refusal is the service's one answer; a change answers with the
// Account page, saying what ended and what stays.
func (u *UI) changePassword(w http.ResponseWriter, r *http.Request, q *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	next := r.PostFormValue("new_password")
	var res api.PasswordChanged
	var err error
	if next != r.PostFormValue("new_password_again") {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "The two new passwords differ. Nothing was changed."}
	} else {
		res, err = u.svc.ChangePassword(r.Context(), q.actor, api.ChangePasswordBody{Password: r.PostFormValue("password"),
			TOTP: formValue(r, "code"), NewPassword: next, KeepGrants: formValue(r, "keep_grants") == "yes"})
	}
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) { u.accountPageWith(w, r, q, code, n, nil) })
		return
	}
	n := pages.Notice{Section: secAccount, Word: "Done",
		Message: fmt.Sprintf("Your password was changed. Ended %s and %s of yours; this session stays. %s%s",
			plural(res.SessionsEnded, "other session"), plural(res.SignInTokensEnded, "sign-in token"), grantsEndedText(res.GrantsEnded), res.Note)}
	u.accountPageWith(w, r, q, http.StatusOK, &n, nil)
}

// grantsEndedText names the agents whose access a password change ended
// ("" for none), as a sentence followed by a space.
func grantsEndedText(gs []api.EndedGrant) string {
	if len(gs) == 0 {
		return ""
	}
	names := make([]string, len(gs))
	for i, g := range gs {
		names[i] = g.Agent + " in " + g.Org
	}
	return "Ended the access of " + strings.Join(names, ", ") + ". "
}

// confirmRotateTOTP finishes the replacement with a code from the new
// seed. The seed is not shown again, so a refusal says to start again.
func (u *UI) confirmRotateTOTP(w http.ResponseWriter, r *http.Request, q *request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	kept, err := u.svc.ConfirmRotateTOTP(r.Context(), q.actor, formValue(r, "code"))
	if err != nil {
		u.refused(w, r, q, secAccount, err, func(code int, n *pages.Notice) {
			if code == http.StatusForbidden {
				// The seed is not shown again; the form to confirm it is.
				n.Message += " Use the entry you just added, or start again: your old authenticator still works."
				u.accountPageWith(w, r, q, code, n, &pages.NewSeed{Pending: true})
				return
			}
			u.accountPageWith(w, r, q, code, n, nil)
		})
		return
	}
	n := pages.Notice{Section: secAccount, Word: "Done",
		Message: strings.TrimSpace("Your authenticator was replaced. Your other sessions and sign-in tokens were ended. " +
			api.IntegrationKeptNote(kept, "the Tokens page"))}
	u.accountPageWith(w, r, q, http.StatusOK, &n, nil)
}
