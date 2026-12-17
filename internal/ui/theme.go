package ui

import (
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
)

// themeCookie is the name of the cookie that holds the browser's theme, on
// the public listener or the private one. It is a preference of this browser
// and nothing is stored on the server, so the sign-in page follows it too.
// The public one has the __Host- prefix of the session's cookie, so that a
// sibling host cannot plant or shadow it.
func themeCookie(public bool) string {
	if public {
		return "__Host-sg_theme"
	}
	return "sg_theme"
}

// themeAge is how long a browser keeps its choice.
const themeAge = 365 * 24 * time.Hour

// viewOf is what the templates need to know of r, a request of rt. A theme
// cookie that names no theme, or comes more than once, counts as no choice;
// its value goes nowhere. Neither does the path of an action that answers
// with a page: it is no page to return to, and may hold what was typed.
func (u *UI) viewOf(rt Route, r *http.Request) components.View {
	v := components.View{Theme: components.DefaultTheme, Path: "/"}
	if u.pages[http.MethodGet+" "+rt.Pattern] {
		v.Path = r.URL.EscapedPath()
	}
	if cs := r.CookiesNamed(themeCookie(api.IsPublic(r.Context()))); len(cs) == 1 && components.ValidTheme(cs[0].Value) {
		v.Theme = cs[0].Value
	}
	return v
}

// setTheme keeps the chosen theme in this browser and goes back to the page
// the form was on. app.js posts the form as htmx would and stays on the page:
// it reads the status alone.
func (u *UI) setTheme(w http.ResponseWriter, r *http.Request, _ *request) {
	theme := r.PostFormValue("theme")
	if !components.ValidTheme(theme) {
		http.Error(w, "choose the theme system, dark or light", http.StatusBadRequest)
		return
	}
	public := api.IsPublic(r.Context())
	http.SetCookie(w, &http.Cookie{
		Name: themeCookie(public), Value: theme, Path: "/",
		MaxAge: int(themeAge.Seconds()), HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: public,
	})
	redirect(w, r, u.localPage(r.PostFormValue("back")))
}

// localPage is the path of back when it is one of this UI's signed-in pages
// that this listener serves, else "/": a form may name the page to return
// to, never another site, an action or an event stream. The query is
// dropped.
func (u *UI) localPage(back string) string {
	b, err := url.Parse(back)
	if err != nil || b.Scheme != "" || b.Host != "" || b.User != nil || b.Opaque != "" {
		return "/"
	}
	// A path a browser could read as "//host" is never clean, or has a
	// backslash; RawPath is set when the path hides a separator (%2F).
	p := b.Path
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.Contains(p, `\`) || b.RawPath != "" {
		return "/"
	}
	get := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: p}}
	if u.hidden(get) {
		return "/"
	}
	if _, pattern := u.mux.Handler(get); !u.pages[pattern] {
		return "/"
	}
	return get.URL.EscapedPath()
}
