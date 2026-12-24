package ui

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

const fixtureOrg = api.DefaultOrg

// uiPassword is every test account's password.
const uiPassword = "correct horse battery staple"

// fixClock is the service's clock: sign-in and the authenticator count
// codes by 30-second step and take each step once, so a test that signs in
// again moves it on.
type fixClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fixClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// next moves the clock on one step and returns the new time.
func (c *fixClock) next() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(31 * time.Second)
	return c.t
}

// testAccount is an account the fixture made: its name and TOTP secret.
type testAccount struct {
	ID, Name string
	Secret   []byte
}

// totpAt is the RFC 6238 code of secret at now.
func totpAt(secret []byte, now time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000)
}

// uriSecret is the secret of an otpauth URI.
func uriSecret(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	s, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil || len(s) == 0 {
		t.Fatalf("uri has no secret (%v)", err)
	}
	return s
}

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
	owner    string // the legacy owner token (the API's; the UI does not take it)
	clock    *fixClock
	dana     *testAccount // the default account, made by the first signIn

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
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log)
	clock := &fixClock{t: time.Now().UTC().Truncate(time.Second)}
	o := api.Options{Store: st, Audit: log, Vault: vault, Version: "test", Now: clock.Now, NotifyResolver: uiNotifyResolver{},
		AttemptClock: noWait{}}
	if opt != nil {
		opt(&o)
	}
	svc := api.NewService(o)
	assets, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	f := &uiFixture{st: st, log: log, svc: svc, assets: assets, now: time.Now(), clock: clock}
	f.sessions = session.New(st, log)
	f.sessions.Now = func() time.Time { return f.now }
	uo := Options{Service: svc, Sessions: f.sessions, Assets: assets, Version: "test", Surface: api.PrivateSurface()}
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

// confirmed makes account name from invite code (a member with the invite's
// role, or what the init invite makes) and confirms its authenticator.
func (f *uiFixture) confirmed(t *testing.T, code, name string) *testAccount {
	t.Helper()
	ctx := context.Background()
	id, uri, err := f.svc.AcceptInvite(ctx, code, name, uiPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	secret := uriSecret(t, uri)
	if _, err := f.svc.ConfirmSignIn(ctx, api.SignInRequest{Account: name, Password: uiPassword, TOTP: totpAt(secret, f.clock.Now()), Addr: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	return &testAccount{ID: id, Name: name, Secret: secret}
}

// pendingAccount makes account name, a member of the fixture's
// organisation, whose authenticator is not confirmed.
func (f *uiFixture) pendingAccount(t *testing.T, name string) *testAccount {
	t.Helper()
	code, err := f.svc.CreateInvite(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), api.InviteRequest{Role: api.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	id, uri, err := f.svc.AcceptInvite(context.Background(), code, name, uiPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return &testAccount{ID: id, Name: name, Secret: uriSecret(t, uri)}
}

// account makes a confirmed account name, a member of the fixture's
// organisation with role.
func (f *uiFixture) account(t *testing.T, name string, role api.Role) *testAccount {
	t.Helper()
	code, err := f.svc.CreateInvite(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), api.InviteRequest{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	return f.confirmed(t, code, name)
}

// defaultAccount is "dana": an operator and the owner of the fixture's
// organisation, made like a new box's first account, on first use.
func (f *uiFixture) defaultAccount(t *testing.T) *testAccount {
	t.Helper()
	if f.dana == nil {
		code, err := api.CreateInitInvite(context.Background(), f.st, f.log, fixtureOrg)
		if err != nil {
			t.Fatal(err)
		}
		f.dana = f.confirmed(t, code, "dana")
	}
	return f.dana
}

// formFor is a valid sign-in form of a: its password and a fresh code.
func (f *uiFixture) formFor(a *testAccount) url.Values {
	return url.Values{"account": {a.Name}, "password": {uiPassword}, "code": {totpAt(a.Secret, f.clock.next())}}
}

// signInForm is a valid sign-in form of the default account.
func (f *uiFixture) signInForm(t *testing.T) url.Values {
	t.Helper()
	return f.formFor(f.defaultAccount(t))
}

// signIn signs in as the default account (an owner and operator) and
// returns the signed-in client, which f.post then uses.
func (f *uiFixture) signIn(t *testing.T) *http.Client {
	t.Helper()
	return f.signInAs(t, f.defaultAccount(t))
}

// signInAs signs in as a through the sign-in form.
func (f *uiFixture) signInAs(t *testing.T, a *testAccount) *http.Client {
	t.Helper()
	c := newClient(t)
	res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(a), nil)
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
	form.Set("csrf", f.csrf())
	return f.postForm(t, f.client, path, f.origin(), form, nil)
}

// csrf is the signed-in session's CSRF token, as a page shown now has it.
func (f *uiFixture) csrf() string { return f.tokenOf(f.cookie) }

// tokenOf is the CSRF token of the session cookie names, as a page shown
// now has it: of the organisation the session is in now.
func (f *uiFixture) tokenOf(cookie string) string {
	sess, err := f.sessions.Lookup(context.Background(), cookie)
	if err != nil {
		return session.CSRFToken(cookie, "")
	}
	return session.CSRFToken(cookie, sess.Org)
}

// uiNotifyResolver answers the notification hosts of the UI's tests:
// hooks.example.net is public, every other name fails. No test does real
// DNS.
type uiNotifyResolver struct{}

func (uiNotifyResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "hooks.example.net" {
		return []netip.Addr{netip.MustParseAddr("3ffe::10")}, nil
	}
	return nil, fmt.Errorf("lookup %s: no such host", host)
}

// noWait is a sign-in attempt's clock that never waits (api.Options.AttemptClock).
type noWait struct{ clock.Clock }

func (noWait) Sleep(ctx context.Context, _ time.Duration) error { return ctx.Err() }
