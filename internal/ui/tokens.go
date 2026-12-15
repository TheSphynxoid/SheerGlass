package ui

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Tokens page: the API tokens of the organisation (a member sees its
// own; owners and admins see every one), a form that makes one, and
// revoking. A new token is shown once, in the answer to the post that
// makes it, and on no other page.

// scopeHints say what each scope allows, in the order the form lists them.
var scopeHints = []struct {
	scope api.Scope
	hint  string
}{
	{api.ScopeRead, "see apps, status, logs and metrics"},
	{api.ScopeDeploy, "deploy, redeploy and run"},
	{api.ScopeWrite, "change settings, DNS and imports"},
	{api.ScopeSecrets, "set and reveal secrets"},
	{api.ScopeAdmin, "everything an admin can do"},
}

// expiries are the lifetimes the form offers.
var expiries = []pages.ExpiryChoice{
	{Seconds: strconv.Itoa(30 * 24 * 3600), Label: "30 days"},
	{Seconds: strconv.Itoa(90 * 24 * 3600), Label: "90 days"},
	{Seconds: strconv.Itoa(365 * 24 * 3600), Label: "1 year"},
	{Seconds: "0", Label: "never"},
}

// lifetimes are the lifetimes the agent token form offers: the consent
// screen's own, the organisation's maximum still applying.
var lifetimes = []pages.ExpiryChoice{
	{Seconds: "8h", Label: "8 hours"},
	{Seconds: "24h", Label: "1 day"},
	{Seconds: "168h", Label: "7 days"},
	{Seconds: "720h", Label: "30 days"},
}

// maxExpiry bounds the lifetime a post may ask for.
const maxExpiry = 10 * 365 * 24 * 3600

// stamp is t as the table shows it, "never" or "" for the zero time.
func stamp(t time.Time, zero string) string {
	if t.IsZero() {
		return zero
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// tokensPage lists the tokens.
func (u *UI) tokensPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.tokensPageWith(w, r, q, http.StatusOK, nil, nil)
}

// tokensPageWith renders the page with an answer: a note or refusal, or the
// token just made (the only response that carries it).
func (u *UI) tokensPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice, nt *pages.NewToken) {
	ts, err := u.svc.Tokens(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	manager := q.actor.Holds(authz.TokensManage) // others' tokens and grants, integration tokens
	p := pages.TokensProps{Layout: u.shell(r, q, "Tokens", "tokens"), CSRF: q.csrf(), Expiries: expiries, Lifetimes: lifetimes,
		Integration: manager, New: nt, Notice: n}
	for _, t := range ts {
		p.Rows = append(p.Rows, pages.TokenRow{ID: t.ID, Name: t.Name, Kind: t.Kind, Account: t.Account, CreatedBy: t.CreatedBy,
			Scopes: joinScopes(t.Scopes), Apps: appsLabel(t.Apps), Created: stamp(t.CreatedAt, ""), Expires: stamp(t.ExpiresAt, "never"), LastUsed: stamp(t.LastUsed, "never"),
			CanRevoke: manager || (t.Account != "" && t.Account == q.actor.Name)})
	}
	gs, err := u.svc.Grants(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	for _, g := range gs {
		mine := manager || g.Account == q.actor.Name
		p.Grants = append(p.Grants, pages.GrantRow{ID: g.ID, Client: g.Client, Label: g.Label, Mode: g.Mode, Auto: joinScopes(g.AutoActions),
			ByUpgrade: g.SetByUpgrade, Account: g.Account, Scopes: joinScopes(g.Scopes), Apps: appsLabel(g.Apps),
			Created: stamp(g.Created, ""), Expires: stamp(g.Expires, "never"), LastUsed: stamp(g.LastUsed, "never"),
			CanRevoke: mine, CanLower: mine && g.Mode == "auto"})
	}
	choices, err := u.svc.TokenChoices(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	for _, s := range scopeHints {
		if slices.Contains(choices.Scopes, s.scope) {
			p.Scopes = append(p.Scopes, pages.ScopeChoice{Name: string(s.scope), Hint: s.hint})
		}
	}
	p.Apps = choices.Apps
	if p.Apps == nil {
		// A role on the organisation reaches every app: listed through the
		// organisation reader, as only such a role holds one. An app-scoped
		// member's apps are the choices' own.
		if o, ok := u.orgReads(q.actor); ok {
			if p.Apps, err = o.appNames(r.Context()); err != nil {
				internalError(w, err)
				return
			}
		}
	}
	render(w, r, code, pages.Tokens(p))
}

// appsLabel says which apps a token or grant is limited to: every app
// (nil), or the ones named (none named: none the session reaches).
func appsLabel(apps []string) string {
	switch {
	case apps == nil:
		return "every app"
	case len(apps) == 0:
		return "none you reach"
	}
	return joinScopes(apps)
}

func joinScopes(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

// revokeGrant ends an agent grant, after the box was ticked.
func (u *UI) revokeGrant(w http.ResponseWriter, r *http.Request, q *request) {
	var err error
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to revoke the agent's access. Nothing was changed."}
	} else {
		err = u.svc.RevokeGrant(r.Context(), u.actor(q), r.PathValue("id"))
	}
	if err != nil {
		u.refused(w, r, q, secTokens, err, func(code int, n *pages.Notice) { u.tokensPageWith(w, r, q, code, n, nil) })
		return
	}
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

// setGrantMode lowers an agent's access from the Tokens page: careful,
// from auto. Lowering only; the service refuses more.
func (u *UI) setGrantMode(w http.ResponseWriter, r *http.Request, q *request) {
	_, err := u.svc.SetGrantMode(r.Context(), u.actor(q), r.PathValue("id"), api.GrantModeRequest{Mode: formValue(r, "mode")})
	if err != nil {
		u.refused(w, r, q, secTokens, err, func(code int, n *pages.Notice) { u.tokensPageWith(w, r, q, code, n, nil) })
		return
	}
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

// createToken makes a token and answers with it, once: this response is the
// only one that carries it. The scopes, apps, name and lifetime come from
// the form; the service bounds them by the actor's access.
func (u *UI) createToken(w http.ResponseWriter, r *http.Request, q *request) {
	// The apps, when any are named: the token is limited to them (none
	// named is nil, every app the session reaches).
	var limit []string
	if names := tokenApps(r); len(names) > 0 {
		limit = names
	} else {
		// A member whose roles are on apps makes tokens limited to the
		// apps it reaches, as `tokens create --app` names them.
		choices, err := u.svc.TokenChoices(r.Context(), q.actor)
		if err != nil {
			internalError(w, err)
			return
		}
		if choices.Apps != nil {
			limit = choices.Apps
		}
	}
	req := api.TokenRequest{Name: formValue(r, "name"), Integration: formValue(r, "integration") == "yes", Apps: limit}
	for _, s := range r.PostForm["scope"] {
		req.Scopes = append(req.Scopes, api.Scope(s))
	}
	secs, err := strconv.ParseInt(formValue(r, "expires"), 10, 64)
	if err != nil || secs < 0 || secs > maxExpiry {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Choose how long the token lives."}
	} else {
		req.Expires = time.Duration(secs) * time.Second
		var tok string
		if tok, err = u.svc.CreateToken(r.Context(), u.actor(q), req); err == nil {
			u.tokensPageWith(w, r, q, http.StatusOK, nil, &pages.NewToken{Name: req.Name, Token: tok})
			return
		}
	}
	u.refused(w, r, q, secTokens, err, func(code int, n *pages.Notice) { u.tokensPageWith(w, r, q, code, n, nil) })
}

// consentToken makes a pasted agent token, through the same consent an
// agent's sign-in asks for. The token is shown once, on this answer.
func (u *UI) consentToken(w http.ResponseWriter, r *http.Request, q *request) {
	var limit []string
	if names := tokenApps(r); len(names) > 0 {
		limit = names
	} else {
		choices, err := u.svc.TokenChoices(r.Context(), q.actor)
		if err != nil {
			internalError(w, err)
			return
		}
		if choices.Apps != nil {
			limit = choices.Apps
		}
	}
	req := api.AgentTokenRequest{Label: formValue(r, "label"), Apps: limit, Lifetime: formValue(r, "lifetime")}
	for _, s := range r.PostForm["scope"] {
		req.Scopes = append(req.Scopes, api.Scope(s))
	}
	if !slices.ContainsFunc(lifetimes, func(e pages.ExpiryChoice) bool { return e.Seconds == req.Lifetime }) {
		u.refused(w, r, q, secTokens, &api.ServiceError{Kind: api.KindInvalid, Message: "Choose how long the agent token lives."},
			func(code int, n *pages.Notice) { u.tokensPageWith(w, r, q, code, n, nil) })
		return
	}
	created, err := u.svc.ConsentToken(r.Context(), u.actor(q), req)
	if err == nil {
		u.tokensPageWith(w, r, q, http.StatusOK, nil, &pages.NewToken{Name: req.Label, Token: created.Token})
		return
	}
	u.refused(w, r, q, secTokens, err, func(code int, n *pages.Notice) { u.tokensPageWith(w, r, q, code, n, nil) })
}

// tokenApps are the apps a token form names: one per ticked box (apps,
// repeated), each value also split at commas and spaces, as an older form
// named them in one field.
func tokenApps(r *http.Request) []string {
	_ = r.ParseForm()
	var out []string
	for _, v := range r.PostForm["apps"] {
		for _, a := range strings.FieldsFunc(v, func(c rune) bool { return c == ',' || unicode.IsSpace(c) }) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// revokeToken deletes a token, after the box was ticked.
func (u *UI) revokeToken(w http.ResponseWriter, r *http.Request, q *request) {
	var err error
	if formValue(r, "confirm") != "yes" {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to revoke the token. Nothing was changed."}
	} else {
		err = u.svc.RevokeToken(r.Context(), u.actor(q), r.PathValue("id"))
	}
	if err != nil {
		u.refused(w, r, q, secTokens, err, func(code int, n *pages.Notice) { u.tokensPageWith(w, r, q, code, n, nil) })
		return
	}
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}
