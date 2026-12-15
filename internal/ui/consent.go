package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The consent pages, on the public entry only: /device, where a person
// types the code an agent's terminal shows (RFC 8628), and
// /oauth/authorize, where a browser or MCP client sends them (RFC 6749
// with PKCE). Both need a session; a signed-out visitor signs in and comes
// back. The service checks everything (api/consent.go); these pages show
// what it found and post what the person chose.

// publicOnly are the route patterns registered on the public surface only:
// on the private listener they are 404 (the OAuth issuer is the public
// hostname).
var publicOnly = map[string]bool{"/device": true, "/oauth/authorize": true}

// returnAfterSignIn are the paths sign-in may send a browser back to (its
// next parameter): the consent pages, nothing else.
var returnAfterSignIn = map[string]bool{"/device": true, "/oauth/authorize": true}

// maxNext caps a return path's length.
const maxNext = 4096

// authorizeParams are the authorization request's parameters, carried from
// the page to its form.
var authorizeParams = []string{"response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource",
	"sg_label", "sg_mode"}

// safeNext is next if it is a path sign-in may return to (a consent page,
// with its query), else "".
func safeNext(next string) string {
	if next == "" || len(next) > maxNext || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, `\`) {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	if !returnAfterSignIn[u.Path] {
		return ""
	}
	return next
}

// issuer is the OAuth issuer: https://<public hostname>, "" without one.
func (u *UI) issuer() string {
	if u.publicHost == nil {
		return ""
	}
	if h := u.publicHost(); h != "" {
		return "https://" + h
	}
	return ""
}

// lifetimeLabel says d in words.
func lifetimeLabel(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0 && d > 24*time.Hour:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return d.String()
}

// scopeHint says what a scope lets an agent do.
var scopeHint = map[api.Scope]string{
	api.ScopeRead:    "read apps, logs and the audit log",
	api.ScopeDeploy:  "deploy and redeploy apps, set their environment",
	api.ScopeWrite:   "change the organisation's apps and settings",
	api.ScopeSecrets: "set and reveal secrets",
	api.ScopeAdmin:   "everything your role allows",
}

// modeLabel says what each mode does.
var modeLabel = map[string]string{
	"careful": "Careful: it reads and plans on its own; every change waits for you",
	"auto":    "Auto: a few safe, reversible fixes run at once and are announced",
}

// consentProps is the page's view of v; org is the session's, preselected.
func consentProps(v api.ConsentView, org string) *pages.ConsentProps {
	p := &pages.ConsentProps{ClientName: v.ClientName, Label: v.Label, ClientID: v.ClientID, Destination: v.Destination,
		AgentLabel: v.SuggestedLabel, Never: v.NeverForAgents}
	for i, m := range v.Modes {
		p.Modes = append(p.Modes, pages.ConsentChoice{Value: m, Label: modeLabel[m], Selected: i == 0 && !v.PreselectAuto ||
			v.PreselectAuto && m == "auto"})
	}
	p.Registered = v.RegisteredAt.UTC().Format("2006-01-02 15:04 UTC")
	if v.RegisteredFrom != "" {
		p.Registered += " from " + v.RegisteredFrom
	} else {
		p.Registered += " with SheerGlass itself"
	}
	for _, s := range v.Scopes {
		p.Scopes = append(p.Scopes, pages.ConsentChoice{Value: string(s), Label: string(s) + ": " + scopeHint[s], Selected: true})
	}
	if len(v.Scopes) > 0 && !slices.Contains(v.Scopes, api.ScopeRead) {
		// Every scope reads: read alone is always the narrowest choice.
		p.Scopes = append(p.Scopes, pages.ConsentChoice{Value: string(api.ScopeRead), Label: string(api.ScopeRead) + ": " + scopeHint[api.ScopeRead]})
	}
	// The apps asked for that the person reaches, ticked: they may untick,
	// never add one.
	for _, a := range v.AskedApps {
		p.AppChoices = append(p.AppChoices, pages.ConsentChoice{Value: a, Label: a, Selected: true})
	}
	// The lifetimes of every organisation, each organisation's maximum
	// named; the service refuses one its organisation does not offer.
	labels := map[time.Duration]string{}
	for _, o := range v.Orgs {
		p.Orgs = append(p.Orgs, pages.ConsentChoice{Value: o.ID, Label: o.Name, Selected: o.ID == org})
		for i, d := range o.Lifetimes {
			if _, ok := labels[d]; ok {
				continue
			}
			labels[d] = lifetimeLabel(d)
			if i == len(o.Lifetimes)-1 {
				labels[d] += " (the most " + o.Name + " allows)"
			}
		}
	}
	ds := make([]time.Duration, 0, len(labels))
	for d := range labels {
		ds = append(ds, d)
	}
	slices.Sort(ds)
	for i, d := range ds {
		p.Lifetimes = append(p.Lifetimes, pages.ConsentChoice{Value: d.String(), Label: labels[d], Selected: i == 0})
	}
	return p
}

// consentAnswer is the consent form's answer: the decision and, to
// approve, the organisation, the scopes and apps ticked and the lifetime.
func consentAnswer(r *http.Request) (api.Consent, error) {
	var c api.Consent
	switch r.PostFormValue("decision") {
	case "approve":
		c.Approve = true
	case "deny":
		return c, nil
	default:
		return c, errors.New("Choose Approve or Deny.")
	}
	c.Org = r.PostFormValue("org")
	scopes, err := api.ParseScopes(r.PostForm["grant_scope"])
	if err != nil {
		return c, errors.New("Unknown scope.")
	}
	c.Scopes = scopes
	c.OnApps = r.PostForm["grant_app"]
	c.Label, c.Mode = r.PostFormValue("agent_label"), r.PostFormValue("agent_mode")
	if c.Lifetime, err = time.ParseDuration(r.PostFormValue("lifetime")); err != nil {
		return c, errors.New("Choose how long the access lasts.")
	}
	return c, nil
}

// consentRefused is err's status and message for a consent page, or false
// when it is an internal error (already answered).
func consentRefused(w http.ResponseWriter, err error) (int, string, bool) {
	code, msg := api.ErrorStatus(err)
	if code == http.StatusInternalServerError {
		internalError(w, err)
		return 0, "", false
	}
	return code, msg, true
}

// devicePage is the code form. It never takes the code from the URL: a
// person types only a code they started themselves.
func (u *UI) devicePage(w http.ResponseWriter, r *http.Request, q *request) {
	render(w, r, http.StatusOK, pages.DevicePage(u.deviceProps(q)))
}

func (u *UI) deviceProps(q *request) pages.DeviceProps {
	return pages.DeviceProps{Assets: u.assets, Version: u.version, CSRF: q.csrf(), Account: q.actor.Name}
}

// deviceConsent looks up the code typed (each wrong one counts against
// the session and the address), then, on the second step, approves or
// denies it.
func (u *UI) deviceConsent(w http.ResponseWriter, r *http.Request, q *request) {
	p := u.deviceProps(q)
	code := strings.TrimSpace(r.PostFormValue("user_code"))
	if r.PostFormValue("step") != "decide" {
		v, err := u.svc.PendingCode(r.Context(), q.actor, code)
		if err != nil {
			status, msg, ok := consentRefused(w, err)
			if ok {
				p.Message = msg
				render(w, r, status, pages.DevicePage(p))
			}
			return
		}
		p.View, p.Code = consentProps(v, q.sess.Org), code
		render(w, r, http.StatusOK, pages.DevicePage(p))
		return
	}
	c, err := consentAnswer(r)
	if err == nil {
		err = u.svc.ConsentDevice(r.Context(), q.actor, code, c)
	} else {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: err.Error()}
	}
	if err != nil {
		status, msg, ok := consentRefused(w, err)
		if ok {
			// Back to the code form, with the code the person typed:
			// nothing was decided.
			p.Message, p.Code = msg, code
			render(w, r, status, pages.DevicePage(p))
		}
		return
	}
	if c.Approve {
		p.DoneTitle, p.Done = "Approved.", "Go back to your terminal: it finishes signing in by itself."
	} else {
		p.DoneTitle, p.Done = "Denied.", "Nothing was granted. Go back to your terminal."
	}
	render(w, r, http.StatusOK, pages.DevicePage(p))
}

// authorizeRequest is the authorization request in r's query (a GET) or
// form (the consent form's POST). A parameter given twice is refused
// (RFC 6749 §3.1), except resource (RFC 8707).
func (u *UI) authorizeRequest(vals url.Values) (api.AuthorizeRequest, [][2]string, error) {
	var kept [][2]string
	for _, k := range authorizeParams {
		if k == "resource" {
			// RFC 8707: a request may name several resources (this box and
			// its apps); the service checks each.
			for _, v := range vals[k] {
				if v != "" {
					kept = append(kept, [2]string{k, v})
				}
			}
			continue
		}
		if len(vals[k]) > 1 {
			return api.AuthorizeRequest{}, nil, &api.ServiceError{Kind: api.KindInvalid, Message: "The request gives " + k + " more than once."}
		}
		if v := vals.Get(k); v != "" {
			kept = append(kept, [2]string{k, v})
		}
	}
	return api.AuthorizeRequest{Issuer: u.issuer(), ResponseType: vals.Get("response_type"), ClientID: vals.Get("client_id"),
		RedirectURI: vals.Get("redirect_uri"), Scope: vals.Get("scope"), State: vals.Get("state"),
		CodeChallenge: vals.Get("code_challenge"), CodeChallengeMethod: vals.Get("code_challenge_method"),
		Resources: vals["resource"], Label: vals.Get("sg_label"), Mode: vals.Get("sg_mode")}, kept, nil
}

func (u *UI) authorizeProps(q *request) pages.AuthorizeProps {
	return pages.AuthorizeProps{Assets: u.assets, Version: u.version, CSRF: q.csrf(), Account: q.actor.Name}
}

// authorizeCheck checks the authorization request in vals. Refused, it
// shows the error, with no form and no redirect, and reports false.
// Otherwise it sets the response's CSP, adding the validated redirect's
// origin to form-action, and returns the request, its view and the
// parameters the form carries.
func (u *UI) authorizeCheck(w http.ResponseWriter, r *http.Request, q *request, vals url.Values) (api.AuthorizeRequest, api.ConsentView, [][2]string, bool) {
	req, kept, err := u.authorizeRequest(vals)
	var v api.ConsentView
	if err == nil {
		v, err = u.svc.PendingAuthorize(r.Context(), q.actor, req)
	}
	if err != nil {
		if code, msg, ok := consentRefused(w, err); ok {
			p := u.authorizeProps(q)
			p.Message = msg
			render(w, r, code, pages.AuthorizePage(p))
		}
		return req, v, nil, false
	}
	policy, err := cspWithFormAction(v.RedirectOrigin)
	if err != nil {
		internalError(w, err)
		return req, v, nil, false
	}
	w.Header().Set("Content-Security-Policy", policy)
	return req, v, kept, true
}

// authorizePage shows the consent form of the authorization request in the
// URL.
func (u *UI) authorizePage(w http.ResponseWriter, r *http.Request, q *request) {
	_, v, kept, ok := u.authorizeCheck(w, r, q, r.URL.Query())
	if !ok {
		return
	}
	p := u.authorizeProps(q)
	p.View, p.Request = consentProps(v, q.sess.Org), kept
	render(w, r, http.StatusOK, pages.AuthorizePage(p))
}

// authorizeConsent answers the consent form: back to the client with a
// code (approved) or access_denied (denied). A refused request is shown on
// the page and redirects nowhere; a refused consent shows the form again.
func (u *UI) authorizeConsent(w http.ResponseWriter, r *http.Request, q *request) {
	vals := url.Values{}
	for _, k := range authorizeParams {
		if v, ok := r.PostForm[k]; ok {
			vals[k] = v
		}
	}
	req, v, kept, ok := u.authorizeCheck(w, r, q, vals)
	if !ok {
		return
	}
	c, err := consentAnswer(r)
	var to string
	if err == nil {
		to, err = u.svc.ConsentCode(r.Context(), q.actor, req, c)
	} else {
		err = &api.ServiceError{Kind: api.KindInvalid, Message: err.Error()}
	}
	if err != nil {
		if code, msg, ok := consentRefused(w, err); ok {
			p := u.authorizeProps(q)
			p.View, p.Request, p.Message = consentProps(v, q.sess.Org), kept, msg
			render(w, r, code, pages.AuthorizePage(p))
		}
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}
