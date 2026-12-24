package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func TestMatchRedirectURI(t *testing.T) {
	reg := []string{"https://app.example.net/cb", "http://127.0.0.1/callback", "com.example.app:/oauth"}
	cases := map[string]bool{
		"https://app.example.net/cb":        true,
		"https://app.example.net:8443/cb":   false, // https matches exactly
		"https://app.example.net/cb?x=1":    false,
		"https://app.example.net/cb/":       false,
		"http://127.0.0.1/callback":         true,
		"http://127.0.0.1:53111/callback":   true, // loopback: any port
		"http://127.0.0.1:53111/other":      false,
		"http://localhost:53111/callback":   false, // another loopback name is another URI
		"http://[::1]:53111/callback":       false,
		"https://127.0.0.1:53111/callback":  false,
		"com.example.app:/oauth":            true,
		"com.example.app:/oauth2":           false,
		"http://127.0.0.1:53111/callback?x": false,
	}
	for got, want := range cases {
		if m := matchRedirectURI(reg, got); m != want {
			t.Errorf("matchRedirectURI(%q) = %v, want %v", got, m, want)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	cases := []struct{ uri, origin, dest string }{
		{"https://App.Example.net/cb", "https://app.example.net", "app.example.net"},
		{"https://app.example.net:8443/cb", "https://app.example.net:8443", "app.example.net:8443"},
		{"http://127.0.0.1:53111/cb", "http://127.0.0.1:53111", "this machine"},
		{"http://[::1]:53111/cb", "http://[::1]:53111", "this machine"},
		{"com.example.app:/cb", "com.example.app:", "the app on this device that opens com.example.app: links"},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.uri)
		o, d, err := redirectTarget(u)
		if err != nil || o != c.origin || d != c.dest {
			t.Errorf("redirectTarget(%q) = %q, %q, %v", c.uri, o, d, err)
		}
	}
	// A host a CSP source cannot carry is refused, not pasted into the policy.
	u := &url.URL{Scheme: "https", Host: "a.example;script-src", Path: "/cb"}
	if _, _, err := redirectTarget(u); err == nil {
		t.Error("a host with ';' became a CSP source")
	}
}

func TestLifetimesUnder(t *testing.T) {
	for days, want := range map[int][]time.Duration{
		1:  {8 * time.Hour, 24 * time.Hour},
		3:  {8 * time.Hour, 24 * time.Hour, 72 * time.Hour},
		7:  {8 * time.Hour, 24 * time.Hour, 168 * time.Hour},
		30: {8 * time.Hour, 24 * time.Hour, 168 * time.Hour, 720 * time.Hour},
	} {
		got := lifetimesUnder(time.Duration(days) * 24 * time.Hour)
		if len(got) != len(want) {
			t.Errorf("%d days: %v, want %v", days, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%d days: %v, want %v", days, got, want)
			}
		}
	}
}

// consentClient registers an MCP-style client in r's store and returns an
// authorization request of it asking deploy, naming resources.
func consentClient(t *testing.T, r *scopedReads, resources ...string) AuthorizeRequest {
	t.Helper()
	err := r.f.st.PutOAuthClient(context.Background(), store.OAuthClient{ID: "mcp-client", Name: "An MCP client",
		RedirectURIs: []string{"http://127.0.0.1/cb"}})
	if err != nil && !errors.Is(err, store.ErrExists) {
		t.Fatal(err)
	}
	return AuthorizeRequest{Issuer: testIssuer, ResponseType: "code", ClientID: "mcp-client", RedirectURI: "http://127.0.0.1/cb",
		Scope: "deploy", State: "st", CodeChallenge: s256(testVerifier), CodeChallengeMethod: "S256", Resources: resources}
}

// consentActor is account's web session in org, as the consent pages
// call the service; the session is stored.
func consentActor(t *testing.T, r *scopedReads, name, account string) Actor {
	t.Helper()
	access, err := r.svc.loadAccess(context.Background(), org, account)
	if err != nil {
		t.Fatal(err)
	}
	// The session lives: a consent is saved only while it does.
	if _, err := store.Unscoped(r.f.st, "test").ExecContext(context.Background(), `INSERT OR IGNORE INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh-"+name, 1, 1, account); err != nil {
		t.Fatal(err)
	}
	return Actor{Org: org, Name: name, Account: account, SessionHash: "sh-" + name, Source: "ui", Access: access}
}

// Review Focus 5: a consent naming an app the person cannot reach is
// refused exactly as one naming an app that does not exist, on the page
// (both flows) and on approval, so consent never tells which apps exist.
// y is the organisation's, outside dee's binding on x; z is only the
// other organisation's; nosuch is nobody's.
func TestConsentAppOutsideScopeSameAsUnknown(t *testing.T) {
	r := newScopedReads(t)
	f, svc := r.f, r.svc
	ctx := context.Background()
	if err := allApps(f.st, org).SetBindings(ctx, r.dee.Account, []store.RoleBinding{{RoleID: string(RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, org, "x")}}); err != nil {
		t.Fatal(err)
	}
	shopID := ""
	if o, err := f.st.OrgBySlug(ctx, "shop"); err != nil {
		t.Fatal(err)
	} else {
		shopID = o.ID
	}
	if _, err := allApps(f.st, shopID).PutSpec(ctx, "z", []byte(scopedSpec("z", "z.example.net"))); err != nil {
		t.Fatal(err)
	}
	dee := consentActor(t, r, "dee", r.dee.Account)
	pub := WithClientAddr(WithPublic(ctx), netip.MustParseAddr("203.0.113.9"))

	type answer struct {
		kind Kind
		msg  string
	}
	answers := map[string][]answer{}
	for i, app := range []string{"y", "z", "nosuch"} {
		got := func(err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("%s: consent was not refused", app)
			}
			answers[app] = append(answers[app], answer{kindOf(err), err.Error()})
			if m := " " + err.Error() + " "; strings.Contains(m, `"`+app+`"`) || strings.Contains(m, " "+app+" ") || strings.Contains(m, ":"+app) {
				t.Errorf("%s: the refusal names the app: %q", app, err)
			}
		}
		req := consentClient(t, r, testIssuer, "app:"+app)
		// The authorize page, then an approval that ticks the app.
		_, err := svc.PendingAuthorize(ctx, dee, req)
		got(err)
		_, err = svc.ConsentCode(ctx, dee, req, Consent{Org: org, Scopes: []Scope{ScopeDeploy}, OnApps: []string{app},
			Lifetime: 8 * time.Hour, Approve: true})
		got(err)
		// The device page, then its approval.
		user := fmt.Sprintf("BCDFGHJ%c", "KLM"[i])
		if err := f.st.PutCode(ctx, store.OAuthCode{Hash: "dev-" + app, Kind: "device", UserCodeHash: userCodeHash(user),
			ClientID: "mcp-client", Scopes: []string{"deploy"}, Resource: boundResource("", []string{app}), State: "pending",
			ExpiresAt: time.Now().Add(deviceTTL)}); err != nil {
			t.Fatal(err)
		}
		_, err = svc.PendingCode(pub, dee, user)
		got(err)
		err = svc.ConsentDevice(pub, dee, user, Consent{Org: org, Scopes: []Scope{ScopeDeploy}, OnApps: []string{app},
			Lifetime: 8 * time.Hour, Approve: true})
		got(err)
		if c, err := f.st.CodeByHash(ctx, "dev-"+app); err != nil || c.State != "pending" {
			t.Errorf("%s: the device code is %q after a refused consent (%v)", app, c.State, err)
		}
	}
	for _, app := range []string{"z", "nosuch"} {
		if fmt.Sprint(answers[app]) != fmt.Sprint(answers["y"]) {
			t.Errorf("%s answered %v, y answered %v: they must not differ", app, answers[app], answers["y"])
		}
	}
	if a := answers["y"]; len(a) != 4 || a[0].msg != errConsentApp.Error() {
		t.Errorf("y answered %v, want errConsentApp each time", a)
	}

	// x, which dee reaches, is shown; with y beside it, y is not.
	v, err := svc.PendingAuthorize(ctx, dee, consentClient(t, r, testIssuer, "app:y", "app:x"))
	if err != nil || len(v.AskedApps) != 1 || v.AskedApps[0] != "x" {
		t.Errorf("view of x and y = %v %v, want x alone", v.AskedApps, err)
	}
	// A consent may not add an app the agent did not ask for.
	_, err = svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer, "app:x"), Consent{Org: org, Scopes: []Scope{ScopeDeploy},
		OnApps: []string{"x", "y"}, Lifetime: 8 * time.Hour, Approve: true})
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "never widen") {
		t.Errorf("consent adding y = %v, want refused", err)
	}
	// Apps asked, none ticked: refused, never every app.
	_, err = svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer, "app:x"), Consent{Org: org, Scopes: []Scope{ScopeDeploy},
		Lifetime: 8 * time.Hour, Approve: true})
	if kindOf(err) != KindInvalid {
		t.Errorf("consent with no app ticked = %v, want refused", err)
	}
	// None asked: none may be ticked.
	_, err = svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer), Consent{Org: org, Scopes: []Scope{ScopeDeploy},
		OnApps: []string{"x"}, Lifetime: 8 * time.Hour, Approve: true})
	if kindOf(err) != KindInvalid {
		t.Errorf("consent adding an app to a request for none = %v, want refused", err)
	}
	// dee's consent for x: deploy holds on x alone.
	to, err := svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer, "app:x"), Consent{Org: org, Scopes: []Scope{ScopeDeploy},
		OnApps: []string{"x"}, Lifetime: 8 * time.Hour, Approve: true})
	if err != nil || !strings.Contains(to, "code=") {
		t.Errorf("dee's consent for x = %q %v", to, err)
	}
}
