package ui

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

const fixtureOrg = api.DefaultOrg

// uiFixture is a UI over a real store, vault, service and session store,
// served with the API on one httptest server the way sheerglassd mounts
// them.
type uiFixture struct {
	st       *store.Store
	log      *audit.Log
	svc      *api.Service
	sessions *session.Store
	assets   *Assets
	ui       *UI
	hs       *httptest.Server
	owner    string // the owner token

	client *http.Client // signed in by signIn
	cookie string       // its session cookie value
	now    time.Time    // the session store's clock
}

func newUIFixture(t *testing.T) *uiFixture { return newUIFixtureWith(t, nil) }

// newUIFixtureWith is newUIFixture with opt (if any) adjusting the
// service options before the service is built.
func newUIFixtureWith(t *testing.T, opt func(o *api.Options)) *uiFixture {
	return newUIFixtureUI(t, opt, nil)
}

// newUIFixtureUI is newUIFixtureWith with uiOpt (if any) adjusting the UI's
// options before it is built, so nothing changes under a running server.
func newUIFixtureUI(t *testing.T, opt func(o *api.Options), uiOpt func(o *Options)) *uiFixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	master := make([]byte, secrets.KeySize)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	vault := secrets.New(st, log, master)
	o := api.Options{Store: st, Audit: log, Vault: vault, Version: "test"}
	if opt != nil {
		opt(&o)
	}
	svc := api.NewService(o)
	assets, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	f := &uiFixture{st: st, log: log, svc: svc, assets: assets, now: time.Now()}
	f.sessions = session.New(st, log)
	f.sessions.Now = func() time.Time { return f.now }
	uo := Options{Service: svc, Sessions: f.sessions, Assets: assets, Version: "test"}
	if uiOpt != nil {
		uiOpt(&uo)
	}
	f.ui = New(uo)
	mux := http.NewServeMux()
	mux.Handle("/v1/", api.NewServer(svc).Handler())
	mux.Handle("/assets/", f.ui.AssetHandler())
	mux.Handle("/", f.ui.Handler())
	f.hs = httptest.NewServer(mux)
	t.Cleanup(f.hs.Close)
	f.owner, err = api.CreateLegacyOwnerToken(ctx, st, log, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// newClient is a client with a cookie jar that does not follow redirects.
func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// origin is the Origin a browser on the fixture's pages sends.
func (f *uiFixture) origin() string { return f.hs.URL }

// postForm posts form to path with c, with the given Origin ("" for none)
// and extra headers.
func (f *uiFixture) postForm(t *testing.T, c *http.Client, path, origin string, form url.Values, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.hs.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

// get fetches path with c, with extra headers.
func (f *uiFixture) get(t *testing.T, c *http.Client, path string, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.hs.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

// signIn signs in with the owner token and returns the signed-in client,
// which f.post then uses.
func (f *uiFixture) signIn(t *testing.T) *http.Client {
	t.Helper()
	c := newClient(t)
	res := f.postForm(t, c, "/sign-in", f.origin(), url.Values{"token": {f.owner}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: status %d", res.StatusCode)
	}
	f.client, f.cookie = c, ""
	u, _ := url.Parse(f.hs.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == session.CookieName {
			f.cookie = ck.Value
		}
	}
	if f.cookie == "" {
		t.Fatal("sign-in set no session cookie")
	}
	return c
}

// post posts form to path with the signed-in client, adding the CSRF
// token and the page's Origin.
func (f *uiFixture) post(t *testing.T, path string, form url.Values) *http.Response {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", session.CSRFToken(f.cookie))
	return f.postForm(t, f.client, path, f.origin(), form, nil)
}

// csrf is the signed-in session's CSRF token.
func (f *uiFixture) csrf() string { return session.CSRFToken(f.cookie) }
