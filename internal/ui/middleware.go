package ui

import (
	"context"
	"crypto/hmac"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// csp allows only this origin: no inline script or style, no third-party
// origins, no framing.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// cspWithFormAction is csp with origin (a redirect origin the service
// validated) added to form-action, nothing else changed: the authorize
// page's policy. A browser applies form-action to the redirect that
// follows a form, so the consent form's answer could not reach the client
// otherwise. frame-ancestors 'none' stays.
func cspWithFormAction(origin string) (string, error) {
	if origin == "" || strings.ContainsAny(origin, " \t\r\n;,'\"") {
		return "", errors.New("ui: redirect origin unfit for a CSP")
	}
	return strings.Replace(csp, "form-action 'self'", "form-action 'self' "+origin, 1), nil
}

// maxForm bounds a form body.
const maxForm = 64 << 10

const signInPath = "/sign-in"

// sessionOnly are the routes that need a session and nothing of its actor
// (needSession), so an operator of no organisation may use them. A route
// declared with need 0 that is not listed here is a mistake and panics when
// the UI is built.
var sessionOnly = map[string]bool{
	"POST /sign-out": true, "POST /sign-out-everywhere": true, "POST /org/switch": true, "POST /invite/join": true,
	// The inbox: an operator's of no organisation holds the box's
	// notifications.
	"GET /notifications": true, "GET /notifications/unread": true, "POST /notifications/read": true,
	// The account's own email address: the account's, whatever the
	// session's organisation.
	"POST /account/email": true, "POST /account/email/verify": true, "GET /account/email/verify": true,
	"POST /account/email/prompt/dismiss": true,
	// The theme: this browser's, whoever is signed in.
	"POST /theme": true,
}

// platformPath is the operator's overview, where an operator of no
// organisation lands.
const platformPath = "/platform"

// securityHeaders sets the headers every UI and asset response carries.
func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	// same-origin, not no-referrer: under no-referrer the Fetch spec has
	// browsers send "Origin: null" on non-CORS POSTs (every plain form
	// submission), which the Origin check must refuse. same-origin still
	// sends nothing to other origins.
	h.Set("Referrer-Policy", "same-origin")
}

// request is what the guards established about a request.
type request struct {
	sess   session.Session
	cookie string    // the session cookie value; never rendered except as its CSRF token
	actor  api.Actor // who the session acts as; zero without a session
	// admitted are the checks the route admitted the request by, on app:
	// a stream makes them again while it lasts (stillAllowed).
	admitted []api.Check
	app      string
}

// stillAllowed reports whether q, a stream's request, would still be
// admitted: its session is valid, in the organisation it was opened in, its
// actor read again passes every check the route made. A session switched to
// another organisation ends the stream: it was opened with this one's access,
// which nothing revokes there any more. A stream checks this, and nothing
// less, on each tick (TestStreamsRecheckTheirAccess), and reads as the actor
// it leaves in q.
func (u *UI) stillAllowed(ctx context.Context, q *request) bool {
	sess, err := u.sessions.Valid(ctx, q.cookie)
	if err != nil || sess.Org != q.sess.Org || sess.AccountID != q.sess.AccountID {
		return false
	}
	a, err := u.actorOf(ctx, sess)
	if err != nil {
		return false
	}
	for _, c := range q.admitted {
		if u.svc.Admit(ctx, a, c, q.app) != nil {
			return false
		}
	}
	q.actor = a
	return true
}

// sessionActor is who sess acts as: its account, with its role's perms in
// the session's organisation, read now (api.Service.SessionActor), so a
// changed role or a removed member takes effect on the next request.
func (u *UI) sessionActor(ctx context.Context, sess session.Session) (api.Actor, error) {
	a, err := u.svc.SessionActor(ctx, sess.AccountID, sess.Org)
	if err == nil {
		a.SessionHash = sess.IDHash
	}
	return a, err
}

// csrf is the request's CSRF token, for forms and htmx headers: of its
// session in the organisation the session is in now.
func (q *request) csrf() string { return session.CSRFToken(q.cookie, q.sess.Org) }

// isHTMX reports whether htmx sent r.
func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

// redirect sends the browser to path: a 303, or for htmx a 200 with
// HX-Redirect (htmx does not follow a redirect into a full page).
func redirect(w http.ResponseWriter, r *http.Request, path string) {
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", path)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// toSignIn answers a request without a valid session: pages redirect to
// the sign-in page; htmx gets 401 with HX-Redirect. A GET of a page
// sign-in may return to (returnAfterSignIn: the consent pages) carries its
// path and query as next.
func toSignIn(w http.ResponseWriter, r *http.Request) {
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", signInPath)
		http.Error(w, "sign in again", http.StatusUnauthorized)
		return
	}
	to := signInPath
	if next := r.URL.RequestURI(); r.Method == http.MethodGet && safeNext(next) != "" {
		to += "?next=" + url.QueryEscape(next)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// sameOriginRequest reports whether r's Origin is this server, as the
// browser reached it. A missing or "null" Origin fails.
//
// On the private listener that is plain HTTP on the tailnet, and when the
// listen address is configured the Host must be it too: a DNS-rebound name
// sends a Host and Origin that agree with each other but not with the
// address sheerglassd listens on.
//
// On the public listener the Host must be the public hostname and the
// Origin its https origin, nothing else (the browser reached it over TLS
// at the ingress). Without a hostname nothing matches.
func (u *UI) sameOriginRequest(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if api.IsPublic(r.Context()) {
		host := ""
		if u.publicHost != nil {
			host = u.publicHost()
		}
		return host != "" && strings.EqualFold(r.Host, host) && o == "https://"+r.Host
	}
	if u.listen != "" && r.Host != u.listen {
		return false
	}
	if r.TLS != nil {
		return o != "" && o == "https://"+r.Host
	}
	return o != "" && o == "http://"+r.Host
}

// setCookie sets the session cookie: HttpOnly, SameSite=Strict, Path=/.
// It is Secure on the public listener (TLS at the ingress) and not on the
// private one (plain HTTP on the tailnet; WireGuard encrypts it).
func setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: session.NameFor(api.IsPublic(r.Context())), Value: value, Path: "/",
		MaxAge: maxAge, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: api.IsPublic(r.Context()),
	})
}

// clearCookie removes the session cookie from the browser.
func clearCookie(w http.ResponseWriter, r *http.Request) { setCookie(w, r, "", -1) }

// cookieValue is r's session cookie value, "" if none.
func cookieValue(r *http.Request) string {
	c, err := r.Cookie(session.NameFor(api.IsPublic(r.Context())))
	if err != nil {
		return ""
	}
	return c.Value
}

// SignedIn reports whether r carries the cookie of a session that still
// admits its account: who may know the server's version on the public surface.
// It doesn't keep an idle session alive, and whatever goes wrong is a no.
func (u *UI) SignedIn(r *http.Request) bool {
	if u.surface.IsPublic() {
		r = r.WithContext(api.WithPublic(r.Context()))
	}
	sess, err := u.sessions.Valid(r.Context(), cookieValue(r))
	if err != nil {
		return false
	}
	_, err = u.actorOf(r.Context(), sess)
	return err == nil
}

// internalError logs err (which never carries a cookie or token) and
// answers 500, naming the log line's error id.
func internalError(w http.ResponseWriter, err error) {
	id := api.LogInternal("ui", err)
	http.Error(w, "internal error (error "+id+" in the server's log)", http.StatusInternalServerError)
}

// notRead logs err, met while reading the page around something shown only
// once: a new token, an invite, an authenticator, a webhook's secret. The
// page then shows that alone, as the caller cannot get it again, and says
// what it lacks.
func notRead(r *http.Request, err error) bool {
	log.Printf("sheerglassd: ui: %s %s: reading the page after the action: %v", r.Method, routeOf(r), err)
	return true
}

// wrap applies g's checks, then the access check, before h, the handler of
// rt. A session's actor without need is refused with 403 (or, for an app it
// does not reach, the 404 of an unknown app); a refused write (need beyond
// reading) is audited as auth.refuse naming the route, the actor, the
// permission and the app, a refused read is not. Every refusal happens
// before h runs, so a refused request changes nothing else.
func (u *UI) wrap(rt Route, g guard, need need, h func(*UI, http.ResponseWriter, *http.Request, *request)) http.Handler {
	switch {
	case (g == public || g == sameOrigin) && need != needNone,
		(g == page || g == stream || g == action) && (!need.kind.Valid() || need.kind == api.CheckRecord ||
			need.kind == api.CheckNone && !sessionOnly[rt.Method+" "+rt.Pattern] ||
			(need.kind == api.CheckOrg || need.kind == api.CheckApp || need.kind == api.CheckFilter) && need.perms == 0),
		g == platform && need != needPlatform:
		panic("ui: route " + rt.Method + " " + rt.Pattern + ": need does not fit its guard")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(components.WithView(api.ContextWithSource(r.Context(), api.SourceUI), u.viewOf(rt, r)))
		q := &request{}
		switch g {
		case public:
		case sameOrigin:
			if !u.sameOriginRequest(r) {
				http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
				return
			}
		case page, stream, action, platform:
			if (g == action || g == platform) && r.Method != http.MethodGet && r.Body != nil && r.Body != http.NoBody {
				// The form is read whole before the session is looked up:
				// what the session may do is judged once the request is in,
				// never at its headers alone (a session ended, or a member
				// removed, while the form was coming is refused).
				r.Body = http.MaxBytesReader(w, r.Body, maxForm)
				_ = r.ParseForm()
			}
			cookie := cookieValue(r)
			lookup := u.sessions.Lookup
			if g == stream || g == platform && rt.Method == http.MethodGet && isHTMX(r) {
				// What a page asks by itself doesn't keep the session alive:
				// a stream, and the refresh of an operator's page, which
				// alone asks for one with HX-Request.
				lookup = u.sessions.Valid
			}
			sess, err := lookup(r.Context(), cookie)
			switch {
			case errors.Is(err, session.ErrNoSession), errors.Is(err, session.ErrExpired):
				if cookie != "" {
					clearCookie(w, r)
				}
				toSignIn(w, r)
				return
			case err != nil:
				internalError(w, err)
				return
			}
			actor, err := u.actorOf(r.Context(), sess)
			if api.IsUnauthenticated(err) {
				// The account is gone or no longer a member of the
				// session's organisation (or the session predates
				// accounts): the session ends.
				if err := u.sessions.End(r.Context(), cookie); err != nil {
					internalError(w, err)
					return
				}
				clearCookie(w, r)
				toSignIn(w, r)
				return
			}
			if err != nil {
				internalError(w, err)
				return
			}
			q.sess, q.cookie, q.actor = sess, cookie, actor
			if g == platform && !actor.Operator {
				// Before any other check, so nothing tells a non-operator
				// that the section exists.
				http.NotFound(w, r)
				return
			}
			if (g == action || g == platform && r.Method != http.MethodGet) && !u.csrfOK(w, r, q) {
				http.Error(w, "forbidden: missing or invalid CSRF token or Origin (a page shown before the session moved to another organisation: reload it)", http.StatusForbidden)
				return
			}
			if sess.Org == api.PlatformSessionOrg && g != platform && !sessionOnly[rt.Method+" "+rt.Pattern] {
				// An operator of no organisation has only the platform
				// views: its other pages are the platform's overview.
				if g == page && r.Method == http.MethodGet {
					http.Redirect(w, r, platformPath, http.StatusSeeOther)
					return
				}
				http.Error(w, "forbidden: this session belongs to no organisation", http.StatusForbidden)
				return
			}
			if g != platform {
				app := ""
				if need.kind == api.CheckApp {
					app = r.PathValue("app")
				}
				checks := need.checks()
				if name := r.PathValue("app"); name != "" && app == "" && !checksOldName[rt.Pattern] {
					// A route on the organisation that names an app (rename,
					// move): its former name is refused too.
					app, checks = name, append(checks, api.Check{Kind: api.CheckApp, Perm: authz.AppRead})
				}
				q.admitted, q.app = checks, app
				for _, c := range checks {
					err := u.svc.Admit(r.Context(), q.actor, c, app)
					if err == nil {
						continue
					}
					code, msg := api.ErrorStatus(err)
					if code == http.StatusInternalServerError {
						internalError(w, err)
						return
					}
					if need.isWrite() && !api.IsOldName(err) {
						permission := string(c.Perm)
						if c.Kind == api.CheckOperator {
							permission = "operator"
						}
						if err := u.svc.AuditRefusal(r.Context(), q.actor, rt.Method+" "+rt.Pattern, permission, app); err != nil {
							internalError(w, err)
							return
						}
					}
					http.Error(w, msg, code)
					return
				}
			}
		default:
			panic("ui: unknown route guard")
		}
		h(u, w, r, q)
	})
}

// checksOldName are the routes whose handler answers for an app's former
// name itself (oldNameAnswer): what a refused first deploy left under one is
// no app, but can be removed.
var checksOldName = map[string]bool{"/apps/{app}/remove": true}

// oldNameAnswer answers err, if it refuses an app's former name, as every
// other route of an app does, and reports whether it did.
func oldNameAnswer(w http.ResponseWriter, err error) bool {
	if !api.IsOldName(err) {
		return false
	}
	code, msg := api.ErrorStatus(err)
	http.Error(w, msg, code)
	return true
}

// csrfOK checks a state-changing request: its Origin is this server and it
// carries the session's CSRF token of the organisation the session is in, in
// X-CSRF-Token (htmx) or the csrf form field: a page shown for another
// organisation is refused.
func (u *UI) csrfOK(w http.ResponseWriter, r *http.Request, q *request) bool {
	if !u.sameOriginRequest(r) {
		return false
	}
	// Every action's body is bounded here, whichever way the token comes.
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" {
		tok = r.PostFormValue("csrf")
	}
	return tok != "" && hmac.Equal([]byte(tok), []byte(q.csrf()))
}
