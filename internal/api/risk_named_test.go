package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

type namedCase struct {
	path map[string]string
	q    url.Values
	body any
	want string
}

// namedCases is, for each method whose request an agent can have held, a
// request and what the approval says. "ID" in a path is the id of the token
// or the mute that the test made.
var namedCases = map[string][]namedCase{
	"Deploy": {{path: pathOf("app", "galerie"), body: DeployRequest{Spec: "name: galerie\nservices:\n  web:\n    image: acme/web:2\n    expose: {port: 80}\n  caddy:\n    image: caddy:2\n    expose: {port: 80}\n"},
		want: "deploy `galerie`, which takes away"}, {path: pathOf("app", "galerie"), body: DeployRequest{Spec: "version: 2\nname: galerie\nservices:\n  web:\n    image: acme/web:2\n    expose: {port: 80}\n  caddy:\n    image: caddy:2\n    expose: {port: 80, domain: galerie.example.net, allow: [{ips: [203.0.113.0/24]}]}\n"},
		// A line of its own, which a first list on a served service is.
		want: "\n`caddy`: everybody not in this list is cut off"}},
	"Redeploy":           nil, // judged as a deploy is (deployRisk)
	"StartRun":           {{path: pathOf("app", "galerie"), body: RunRequest{Service: "api", Command: []string{"x"}}, want: "run a command in `galerie/api` that has not run before"}},
	"SetEnv":             {{path: pathOf("app", "galerie", "name", "web.API_URL"), body: ValueRequest{Value: "x"}, want: "set the env variable `web.API_URL` of `galerie`"}},
	"ResetEnv":           {{path: pathOf("app", "galerie", "name", "web.API_URL"), want: "reset the env variable `web.API_URL` of `galerie`"}},
	"SetSecret":          {{path: pathOf("app", "galerie", "name", "SESSION_SECRET"), body: SecretValueRequest{Value: "x"}, want: "replace the secret `SESSION_SECRET` of `galerie`"}},
	"DeleteSecret":       {{path: pathOf("app", "galerie", "name", "SESSION_SECRET"), q: url.Values{"plan": {"x"}}, want: "delete the secret `SESSION_SECRET` of `galerie`"}},
	"DeleteBackupSecret": {{path: pathOf("name", "NAS_PW"), q: url.Values{"plan": {"x"}}, want: "delete the organisation's own secret `NAS_PW`"}},
	"MakeApp":            {{path: pathOf("app", "_platform", "name", "NAS_PW"), body: SecretValueRequest{Value: "x"}, want: "set the secret `NAS_PW` of the platform itself"}},
	"RequestSecretFill":  {{path: pathOf("app", "galerie", "name", "CARD_KEY"), want: "ask you to fill in the secret `CARD_KEY` of `galerie`"}},
	"SetBackupSecret":    {{path: pathOf("name", "NAS_PW"), body: SecretValueRequest{Value: "x"}, want: "set the password `NAS_PW` of a backup target"}},
	"Import": {{path: pathOf("app", "galerie", "resource", "photos"), body: ImportRequest{Replace: true, FromBackup: "nas"},
		want: "restore `galerie/photos` from backup target `nas`, replacing what it holds"}},
	"RemoveApp":    {{path: pathOf("app", "galerie"), body: RemoveAppRequest{Plan: "x"}, want: "remove the app `galerie`"}},
	"SaveSettings": {{body: map[string]any{"values": map[string]any{"backup.schedule": "x"}}, want: "change the settings `backup.schedule`"}},
	"RevokeToken":  {{path: pathOf("id", "ID"), want: "revoke the access token `ci-deploy` of `dana`, which is not the person's own"}},
	"SetDomain": {
		{path: pathOf("app", "galerie", "service", "caddy"), body: ValueRequest{Value: "New.example.net"}, want: "change the domain of `galerie/caddy` from `galerie.example.net` to `new.example.net`"},
		{path: pathOf("app", "galerie", "service", "caddy"), q: url.Values{"delete_old": {"true"}}, body: ValueRequest{Value: "new.example.net"},
			want: "change the domain of `galerie/caddy` and delete the DNS record of the old one: from `galerie.example.net` to `new.example.net`"},
	},
	"ResetDomain": {{path: pathOf("app", "galerie", "service", "caddy"), want: "change the domain of `galerie/caddy` from `now.example.net` to `galerie.example.net`"}},
	"SetAccess": {{path: pathOf("app", "galerie", "service", "caddy"), body: ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{"203.0.113.0/24"}}}},
		want: "change who may reach `galerie/caddy`"}},
	"ClearAccess":   {{path: pathOf("app", "galerie", "service", "caddy"), want: "change who may reach `galerie/caddy`"}},
	"RevealSecret":  {{path: pathOf("app", "galerie", "name", "SESSION_SECRET"), want: "reveal the value of the secret `SESSION_SECRET` of `galerie`"}},
	"ExportSecrets": {{path: pathOf("app", "galerie"), want: "reveal the value of every secret of `galerie`, as a .env file"}},
	"DBQuery": {
		{path: pathOf("app", "galerie"), body: DBQueryRequest{SQL: "select count(*) from photos"}, want: "run SQL read-only by default (SQL can lift this) in the database of `galerie/db`: `select count(*) from photos`"},
		{path: pathOf("app", "galerie"), body: DBQueryRequest{Resource: "db", SQL: "delete from photos", Write: true}, want: "run SQL that may write in the database of `galerie/db`: `delete from photos`"},
	},
	"CopyOut": {
		{path: pathOf("app", "galerie", "volume", "photos"), q: url.Values{"path": {"2026/a.jpg"}}, want: "copy `2026/a.jpg` out of the volume `galerie/photos`"},
		{path: pathOf("app", "galerie", "volume", "photos"), want: "copy everything out of the volume `galerie/photos`"},
	},
	"DeleteDNS": {{path: pathOf("zone", zoneIDGalerie, "id", "r-old"), want: "delete the `CNAME` DNS record of `old.example.net`"}},
	"CreateOrg": {{body: map[string]string{"slug": "acme", "name": "Acme Ltd"}, want: "create the organisation `acme`, called `Acme Ltd`"}},
	"RenameApp": {{path: pathOf("app", "galerie"), body: RenameRequest{Name: "perline"}, want: "rename the app `galerie` to `perline`"}},
	"CreateChannel": {{body: ChannelRequest{Name: "ops", Service: "ntfy", URL: "ntfy://ntfy.example.net/x"},
		want: "add a notification channel `ops`, sending to `ntfy · ntfy.example.net`"}},
	"UpdateChannel": {{path: pathOf("name", "ops"), body: map[string]any{"enabled": false, "name": "new", "url": "ntfy://ntfy.example.net/x"},
		want: "change a notification channel `ops`, turn it off, rename it to `new`, sending to `ntfy · ntfy.example.net`"}},
	"DeleteChannel": {{path: pathOf("name", "ops"), want: "remove the notification channel `ops`"}},
	"SaveRule":      {{path: pathOf("name", "nights"), body: map[string]any{"enabled": false}, want: "save the notification rule `nights`, turned off"}},
	"DeleteRule":    {{path: pathOf("name", "nights"), want: "remove the notification rule `nights`"}},
	"SetMute": {
		{body: MuteRequest{Kind: "node.down", App: "galerie", For: "2h"}, want: "mute notifications of `node.down` about `galerie` for `2h`"},
		{body: MuteRequest{App: "galerie"}, want: "mute all notifications about `galerie` until they are unmuted"},
	},
	"DeleteMute": {{path: pathOf("id", "ID"), want: "unmute notifications of `node.down`"}},
	"SetMemberAccess": {
		{path: pathOf("account", "dana"), body: AccessRequest{Role: RoleAdmin, Apps: []string{"galerie"}}, want: "give `dana` the role `admin` on `galerie`"},
		{path: pathOf("account", "dana"), body: AccessRequest{Role: RoleOwner}, want: "give `dana` the role `owner` in the whole organisation"},
	},
	"RemoveMemberAccess": {
		{path: pathOf("account", "dana"), q: url.Values{"app": {"galerie"}}, want: "take away the access of `dana` to `galerie`"},
		{path: pathOf("account", "dana"), want: "take away the role of `dana` in the whole organisation"},
	},
	"RemoveMember": {{path: pathOf("account", "dana"), want: "remove `dana` from the organisation `default`"}},
	"LeaveOrg":     {{want: "leave the organisation `default`"}},
	"DeleteOrg":    {{want: "delete the organisation `acme` and everything in it"}},
}

func pathOf(kv ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// Whatever an agent asks that a person must approve, the summary names what
// it changes: the domain, the record, the channel, the key. A method added
// with a rule of its own needs a case.
func TestEverySummaryNamesWhatItChanges(t *testing.T) {
	ctx := context.Background()
	f, _ := dnsFixture(t)
	markDone(t, f, "galerie")
	me := putMember(t, f.st, org, "vera", RoleOwner, false)
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	token, err := allApps(f.st, org).PutAPIToken(ctx, store.APIToken{Hash: "h", OrgID: org, AccountID: dana.ID, Kind: kindPersonal, Name: "ci-deploy", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	a := agentOf(me.ID)
	mute, err := f.srv.Service().SetMute(ctx, a, MuteRequest{Kind: "node.down"})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"RevokeToken": token.ID, "DeleteMute": mute.ID}
	verbs := map[string]string{"ResetDomain": http.MethodDelete, "ClearAccess": http.MethodDelete, "CreateChannel": http.MethodPost}
	for method, decl := range methodTable {
		if ruleIsNotRisky(decl.risk) || decl.notForAgents != "" || decl.check.Kind == CheckOperator {
			continue
		}
		cases, ok := namedCases[method]
		if !ok {
			t.Errorf("%s can be held for an agent and has no case here", method)
		}
		for _, c := range cases {
			path := map[string]string{}
			for k, v := range c.path {
				if v == "ID" {
					v = ids[method]
				}
				path[k] = v
			}
			who := a
			switch method {
			case "DeleteOrg":
				acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
				if err != nil {
					t.Fatal(err)
				}
				who.Org, who.Access = acme.ID, testAccess(acme.ID, me.ID, RoleOwner)
			case "ResetDomain":
				if err := allApps(f.st, org).PutOverride(ctx, "galerie", domainPath("caddy"), "now.example.net", "x"); err != nil {
					t.Fatal(err)
				}
			case "ClearAccess":
				if err := allApps(f.st, org).PutOverride(ctx, "galerie", accessPath("caddy"), `{"everybody":true}`, "x"); err != nil {
					t.Fatal(err)
				}
			}
			r, err := f.srv.Service().assessRisk(ctx, who, method, held(t, verbs[method], "", path, c.q, c.body))
			if method == "ResetDomain" {
				if err := allApps(f.st, org).DeleteOverride(ctx, "galerie", domainPath("caddy")); err != nil {
					t.Fatal(err)
				}
			}
			if method == "ClearAccess" {
				if err := allApps(f.st, org).DeleteOverride(ctx, "galerie", accessPath("caddy")); err != nil {
					t.Fatal(err)
				}
			}
			if err != nil {
				t.Errorf("%s: %v", method, err)
				continue
			}
			got, _, _ := strings.Cut(holdSummary(r), "\n")
			if strings.HasPrefix(c.want, "\n") {
				got = holdSummary(r)
			}
			if !r.Risky || !strings.HasPrefix(got, c.want) && !(strings.HasPrefix(c.want, "\n") && strings.Contains(got, c.want)) {
				t.Errorf("%s: risky %v, %q\nwant %q", method, r.Risky, got, c.want)
			}
		}
	}
	// What an organisation asks to hold besides names it too.
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(org, "test"), SettingsRequest{Values: map[string]json.RawMessage{"agents.extra_risky": json.RawMessage(`["RunJob"]`)}}, false); err != nil {
		t.Fatal(err)
	}
	r := assess(t, f, a, "RunJob", held(t, "POST", "POST /v1/apps/{app}/jobs/{job}/run", pathOf("app", "galerie", "job", "tidy"), nil, nil))
	if !r.Risky || !strings.HasPrefix(r.Summary, "RunJob of `galerie`, `tidy`") {
		t.Errorf("RunJob: %+v", r)
	}
}

// An approval of a domain change is for the domain the app was served on.
func TestDomainApprovalVoidOnceTheDomainMoved(t *testing.T) {
	f, _ := cfFixture(t)
	req := held(t, "PUT", "PUT /v1/apps/{app}/domains/{service}", pathOf("app", "galerie", "service", "caddy"), nil, ValueRequest{Value: "new.example.net"})
	a := agentOf("acct")
	before := assess(t, f, a, "SetDomain", req)
	if err := allApps(f.st, org).PutOverride(t.Context(), "galerie", domainPath("caddy"), "now.example.net", "x"); err != nil {
		t.Fatal(err)
	}
	if after := assess(t, f, a, "SetDomain", req); before.TargetGen == "" || after.TargetGen == before.TargetGen {
		t.Errorf("generations %q and %q, want two", before.TargetGen, after.TargetGen)
	}
}

// A DNS record whose name can't be looked up is still asked about, by its id
// and its zone.
func TestDNSApprovalWithoutTheRecordsName(t *testing.T) {
	f, cf := dnsFixture(t)
	cf.listErr = errors.New("cloudflare: HTTP 502")
	r := assess(t, f, agentOf("acct"), "DeleteDNS", held(t, "DELETE", "", pathOf("zone", zoneIDGalerie, "id", "r-old"), nil, nil))
	if want := "delete the DNS record with the id `r-old` in the zone `example.net` (its name could not be looked up)"; !r.Risky || r.Summary != want {
		t.Errorf("%q, want %q", r.Summary, want)
	}
}

// A request that could never go through is refused at once, with the
// reason its method gives, and nobody is asked: no approval shows its text.
func TestImpossibleRequestIsNotHeld(t *testing.T) {
	h := newHoldFixture(t)
	usedShop(t, h.fixture)
	with := func(old, new string) string {
		if !strings.Contains(usesShop, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(usesShop, old, new, 1)
	}
	for _, c := range []struct {
		method, path string
		body         any
		want         string
	}{
		{"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: with("  worker:", "  \"web` and nothing else\":")}, "must match"},
		{"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: with("    env:\n", "    network: nowhere\n    env:\n")}, "unknown network"},
		{"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: with("    env:\n", "    size: huge\n    env:\n")}, "unknown size"},
		{"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: with("name: shop", "name: other")}, "does not match app"},
		{"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: usesShop, Commit: "abc"}, "commit must be"},
		{"POST", "/v1/apps/shop/runs", RunRequest{Service: "nope", Command: []string{"x"}}, "has no service"},
		{"POST", "/v1/apps/shop/runs", RunRequest{Service: "web", Command: []string{"x"}, Env: map[string]string{"A B": "v4lue"}}, "env name"},
		{"POST", "/v1/apps/shop/runs", RunRequest{Service: "web", Command: []string{"x"}, Timeout: "soon"}, "positive duration"},
		{"PUT", "/v1/apps/shop/env/web.A%20B", ValueRequest{Value: "v4lue"}, "must be"},
		{"POST", "/v1/notify/channels", ChannelRequest{Name: "ops\nfine", Service: "ntfy", URL: "ntfy://ntfy.example.net/x"}, "a channel's name is"},
		{"POST", "/v1/notify/channels", ChannelRequest{Name: "ops", Service: "pigeon", URL: "ntfy://ntfy.example.net/x"}, "a channel's service is one of"},
		{"POST", "/v1/notify/channels", ChannelRequest{Name: "ops", Service: "ntfy", URL: "http//v4lue"}, "the channel URL"},
		{"PUT", "/v1/settings", map[string]any{"values": map[string]any{"smtp.host": "mail.example.net"}}, "needs an operator"},
		{"PUT", "/v1/settings", map[string]any{"values": map[string]any{"agents.extra_risky": 5}}, "agents.extra_risky"},
		{"POST", "/v1/apps/shop/rename", RenameRequest{Name: "Not a name"}, "must match"},
		{"POST", "/v1/orgs", map[string]string{"slug": "Not a slug"}, "invalid organisation slug"},
		{"PUT", "/v1/apps/shop/domains/web", ValueRequest{Value: "new.example.net"}, "has no expose"},
		{"PUT", "/v1/apps/shop/access/web", ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{"203.0.113.0/24"}}}}, "has no expose"},
		{"PUT", "/v1/apps/shop/access/web", ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{"0.0.0.0/0"}}}}, "is every address"},
		{"PUT", "/v1/apps/shop/access/web", ServiceAccessRequest{Everybody: true, Allow: []AccessEntry{{IPs: []string{"203.0.113.0/24"}}}}, "not both"},
		{"POST", "/v1/notify/mutes", MuteRequest{Kind: "nothing"}, "unknown notification kind"},
		// An app with routes, whose deploy no approval of a person who is no
		// operator lets through.
		{"POST", "/v1/apps/office/deploy", DeployRequest{Spec: routedSpec("back.example.com", 9100)}, "its person is no operator"},
		// What no node takes, which would stop its node's whole assignment.
		{"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: with("    env:\n", "    env:\n      NUL: \"v4lue\\0\"\n")}, "holds a NUL byte"},
		{"PUT", "/v1/apps/shop/env/web.A", ValueRequest{Value: "v4lue\x00"}, "NUL byte"},
		{"PUT", "/v1/apps/shop/secrets/TOKEN", SecretValueRequest{Value: "v4lue\x00"}, "NUL byte"},
		{"PUT", "/v1/backups/secrets/NAS_PW", SecretValueRequest{Value: "v4lue\x00"}, "NUL byte"},
	} {
		code, _, out := h.call(t, h.agent.Token, c.method, c.path, jsonBody(c.body), nil)
		if strings.Contains(out, CodeApprovalRequired) || code < 400 || code >= 500 || !strings.Contains(out, c.want) {
			t.Errorf("%s %s %+v = %d %s, want a refusal with %q", c.method, c.path, c.body, code, out, c.want)
		}
	}
	if hs, err := allApps(h.st, org).Holds(t.Context(), h.person.ID, "pending"); err != nil || len(hs) != 0 {
		t.Errorf("held: %+v, %v", hs, err)
	}
	if strings.Contains(jsonBody(h.auditActions(t)), "v4lue") {
		t.Error("a value is in the audit log")
	}
}
