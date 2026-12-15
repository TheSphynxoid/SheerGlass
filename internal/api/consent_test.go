package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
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
// call the service.
func consentActor(t *testing.T, r *scopedReads, name, account string) Actor {
	t.Helper()
	access, err := r.svc.loadAccess(context.Background(), org, account)
	if err != nil {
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
	if _, err := allApps(f.st, shopID).PutSpec(ctx, "z", []byte(scopedSpec("z", "z.example.net")), "d"); err != nil {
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
		_, err = svc.ConsentCode(ctx, dee, req, Consent{Label: "test agent", Org: org, Scopes: []Scope{ScopeDeploy}, OnApps: []string{app},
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
		err = svc.ConsentDevice(pub, dee, user, Consent{Label: "test agent", Org: org, Scopes: []Scope{ScopeDeploy}, OnApps: []string{app},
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
	_, err = svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer, "app:x"), Consent{Label: "test agent", Org: org, Scopes: []Scope{ScopeDeploy},
		OnApps: []string{"x", "y"}, Lifetime: 8 * time.Hour, Approve: true})
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "never widen") {
		t.Errorf("consent adding y = %v, want refused", err)
	}
	// Apps asked, none ticked: refused, never every app.
	_, err = svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer, "app:x"), Consent{Label: "test agent", Org: org, Scopes: []Scope{ScopeDeploy},
		Lifetime: 8 * time.Hour, Approve: true})
	if kindOf(err) != KindInvalid {
		t.Errorf("consent with no app ticked = %v, want refused", err)
	}
	// None asked: none may be ticked.
	_, err = svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer), Consent{Label: "test agent", Org: org, Scopes: []Scope{ScopeDeploy},
		OnApps: []string{"x"}, Lifetime: 8 * time.Hour, Approve: true})
	if kindOf(err) != KindInvalid {
		t.Errorf("consent adding an app to a request for none = %v, want refused", err)
	}
	// dee's consent for x: deploy holds on x alone.
	to, err := svc.ConsentCode(ctx, dee, consentClient(t, r, testIssuer, "app:x"), Consent{Label: "test agent", Org: org, Scopes: []Scope{ScopeDeploy},
		OnApps: []string{"x"}, Lifetime: 8 * time.Hour, Approve: true})
	if err != nil || !strings.Contains(to, "code=") {
		t.Errorf("dee's consent for x = %q %v", to, err)
	}
}

// labelEnv is an OAuth fixture with dana, an owner, and her web session
// as the consent pages call the service.
func labelEnv(t *testing.T) (*oauthEnv, Actor, context.Context) {
	t.Helper()
	e := newOAuthEnv(t)
	dana := putMember(t, e.f.st, org, "dana", RoleOwner, false)
	person := Actor{Org: org, Name: "dana", Account: dana.ID, Source: "ui", SessionHash: "sh-dana", Access: testAccess(org, dana.ID, RoleOwner)}
	return e, person, WithClientAddr(WithPublic(context.Background()), netip.MustParseAddr("203.0.113.9"))
}

// labelledDevice runs the CLI's device flow asking label, approved by
// person under label as the consent page answers it, and returns the token
// answer.
func labelledDevice(t *testing.T, e *oauthEnv, person Actor, pub context.Context, ask, label string) oauthResp {
	t.Helper()
	v := url.Values{"client_id": {cliClientID}, "scope": {"read"}}
	if ask != "" {
		v.Set("sg_label", ask)
	}
	dr := e.form(t, "/oauth/device_authorization", v)
	if dr.status != 200 {
		t.Fatalf("device authorization: %d %s", dr.status, dr.raw)
	}
	view, err := e.svc.PendingCode(pub, person, dr.str("user_code"))
	if err != nil {
		t.Fatal(err)
	}
	if want := ask; want != "" && view.SuggestedLabel != want {
		t.Errorf("suggested label = %q, want %q", view.SuggestedLabel, want)
	}
	if err := e.svc.ConsentDevice(pub, person, dr.str("user_code"), Consent{Org: org, Scopes: []Scope{ScopeRead},
		Lifetime: 8 * time.Hour, Approve: true, Label: label}); err != nil {
		t.Fatal(err)
	}
	e.clk.Add(pollInterval)
	tr := e.pollDevice(t, cliClientID, dr.str("device_code"))
	if tr.status != 200 {
		t.Fatalf("device poll: %d %s", tr.status, tr.raw)
	}
	return tr
}

// Call 16: one person's two CLI agents, labelled apart, both keep their
// access; a new consent under a label already used replaces that one.
func TestSecondCLIAgentKeepsFirst(t *testing.T) {
	e, person, pub := labelEnv(t)
	ctx := context.Background()
	works := func(who, tok string, want int) {
		t.Helper()
		if code, _, body := e.f.call(t, tok, "GET", "/v1/apps", "", nil); code != want {
			t.Errorf("%s: GET /v1/apps = %d %s, want %d", who, code, body, want)
		}
	}
	laptop := labelledDevice(t, e, person, pub, "laptop", "laptop")
	server := labelledDevice(t, e, person, pub, "server", "server")
	works("laptop", laptop.str("access_token"), 200)
	works("server", server.str("access_token"), 200)
	gs, err := allApps(e.f.st, org).Grants(ctx, person.Account)
	if err != nil || len(gs) != 2 {
		t.Fatalf("accesses = %+v %v, want two", gs, err)
	}
	labels := map[string]string{}
	for _, g := range gs {
		labels[g.Label] = g.ID
	}
	if labels["laptop"] == "" || labels["server"] == "" {
		t.Fatalf("labels = %v, want laptop and server", labels)
	}
	if _, ok := findEntry(e.f.auditActions(t), "oauth.grant_replaced"); ok {
		t.Error("a second label replaced the first")
	}
	again := labelledDevice(t, e, person, pub, "", "laptop")
	works("the old laptop", laptop.str("access_token"), 401)
	works("server", server.str("access_token"), 200)
	works("the new laptop", again.str("access_token"), 200)
	ent, ok := findEntry(e.f.auditActions(t), "oauth.grant_replaced")
	if !ok || ent.Data["old_grant"] != labels["laptop"] || ent.Data["new_grant"] == "" || ent.Data["new_grant"] == labels["laptop"] {
		t.Errorf("oauth.grant_replaced = %+v (%v), want the old laptop's id and the new one's", ent.Data, ok)
	}
}

func TestConsentLabelRules(t *testing.T) {
	e, person, pub := labelEnv(t)
	const want = `A label is 1 to 64 characters, such as "Claude Code on my laptop".`
	for _, bad := range []string{"", "   ", strings.Repeat("é", 65), "a\nb", "tab\there"} {
		_, uc := e.startDevice(t, cliClientID, "read")
		err := e.svc.ConsentDevice(pub, person, uc, Consent{Org: org, Scopes: []Scope{ScopeRead}, Lifetime: 8 * time.Hour,
			Approve: true, Label: bad})
		if kindOf(err) != KindInvalid || err.Error() != want {
			t.Errorf("label %q: %v, want %q", bad, err, want)
		}
	}
	_, uc := e.startDevice(t, cliClientID, "read")
	if err := e.svc.ConsentDevice(pub, person, uc, Consent{Org: org, Scopes: []Scope{ScopeRead}, Lifetime: 8 * time.Hour,
		Approve: true, Label: "  " + strings.Repeat("é", 64) + " "}); err != nil {
		t.Errorf("64 runes, padded: %v", err)
	}
	// The agent's ask is checked as well.
	r := e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "scope": {"read"}, "sg_label": {"a\nb"}})
	wantOAuthError(t, "a bad sg_label", r, 400, "invalid_request")
	r = e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "scope": {"read"}, "sg_mode": {"wild"}})
	wantOAuthError(t, "an unknown sg_mode", r, 400, "invalid_request")
}

func TestConsentRefusesAutoThisRelease(t *testing.T) {
	e, person, pub := labelEnv(t)
	// The agent may ask for auto: the ask is kept on the code.
	dr := e.form(t, "/oauth/device_authorization", url.Values{"client_id": {cliClientID}, "scope": {"read"}, "sg_mode": {"auto"}})
	if dr.status != 200 {
		t.Fatalf("sg_mode=auto: %d %s", dr.status, dr.raw)
	}
	if c, err := e.f.st.CodeByHash(context.Background(), hashToken(dr.str("device_code"))); err != nil || c.Mode != store.ModeAuto {
		t.Errorf("the code's ask = %q %v, want auto", c.Mode, err)
	}
	const want = "Choose Careful or Auto; Auto is offered only when your organisation allows it and you may deploy every app you chose."
	for _, mode := range []string{"auto", "wild"} {
		err := e.svc.ConsentDevice(pub, person, dr.str("user_code"), Consent{Org: org, Scopes: []Scope{ScopeRead},
			Lifetime: 8 * time.Hour, Approve: true, Label: "laptop", Mode: mode})
		if kindOf(err) != KindInvalid || err.Error() != want {
			t.Errorf("mode %q: %v, want %q", mode, err, want)
		}
	}
	for _, mode := range []string{"", store.ModeCareful} {
		_, uc := e.startDevice(t, cliClientID, "read")
		if err := e.svc.ConsentDevice(pub, person, uc, Consent{Org: org, Scopes: []Scope{ScopeRead}, Lifetime: 8 * time.Hour,
			Approve: true, Label: "laptop", Mode: mode}); err != nil {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
}

func TestConsentViewListsNeverForAgents(t *testing.T) {
	e, person, pub := labelEnv(t)
	_, uc := e.startDevice(t, cliClientID, "read")
	v, err := e.svc.PendingCode(pub, person, uc)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(v.NeverForAgents, "\n")
	for _, want := range []string{"cannot read secret values or copy files out", "cannot create tokens"} {
		if !strings.Contains(joined, want) {
			t.Errorf("never-list %q lacks %q", v.NeverForAgents, want)
		}
	}
	if !slices.IsSorted(v.NeverForAgents) || len(v.NeverForAgents) != len(slices.Compact(slices.Clone(v.NeverForAgents))) {
		t.Errorf("never-list %q is not sorted and unique", v.NeverForAgents)
	}
	if strings.Join(v.Modes, ",") != "careful" || v.PreselectAuto {
		t.Errorf("modes = %v, auto preselected %v; want careful alone", v.Modes, v.PreselectAuto)
	}
	if v.SuggestedLabel != "SheerGlass CLI" {
		t.Errorf("suggested label with no ask = %q, want the client's name", v.SuggestedLabel)
	}
	// The authorize page's view too, with the agent's ask.
	req := AuthorizeRequest{Issuer: testIssuer, ResponseType: "code", ClientID: e.register(t, "Claude Code", "http://127.0.0.1/cb"),
		RedirectURI: "http://127.0.0.1/cb", Scope: "read", State: "st", CodeChallenge: s256(testVerifier), CodeChallengeMethod: "S256",
		Label: "desk", Mode: "auto"}
	av, err := e.svc.PendingAuthorize(context.Background(), person, req)
	if err != nil || av.SuggestedLabel != "desk" || len(av.NeverForAgents) != len(v.NeverForAgents) {
		t.Errorf("authorize view = %q %d %v", av.SuggestedLabel, len(av.NeverForAgents), err)
	}
	req.Label = strings.Repeat("x", 65)
	if _, err := e.svc.PendingAuthorize(context.Background(), person, req); kindOf(err) != KindInvalid {
		t.Errorf("authorize with a 65-rune sg_label = %v, want refused", err)
	}
}

func TestTokenResponseCarriesMode(t *testing.T) {
	e, person, pub := labelEnv(t)
	tr := labelledDevice(t, e, person, pub, "laptop", "laptop")
	if !strings.Contains(tr.raw, `"sg_mode":"careful"`) {
		t.Errorf("token answer %s lacks sg_mode careful", redactTokens(tr.raw))
	}
	r := e.form(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.str("refresh_token")}, "client_id": {cliClientID}})
	if r.status != 200 || !strings.Contains(r.raw, `"sg_mode":"careful"`) {
		t.Errorf("refresh answer %d %s lacks sg_mode careful", r.status, redactTokens(r.raw))
	}
	gs, err := allApps(e.f.st, org).Grants(context.Background(), person.Account)
	if err != nil || len(gs) != 1 || gs[0].Label != "laptop" || gs[0].Mode != store.ModeCareful {
		t.Errorf("access = %+v %v, want laptop, careful", gs, err)
	}
}

// redactTokens is s with token values cut, for a failure message.
func redactTokens(s string) string {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil {
		return "(not JSON)"
	}
	for _, k := range []string{"access_token", "refresh_token"} {
		if _, ok := m[k]; ok {
			m[k] = "…"
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}
