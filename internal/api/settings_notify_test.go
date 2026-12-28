package api

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// hostsResolver answers the names it knows and fails the rest: tests
// never do real DNS.
type hostsResolver map[string]string

func (h hostsResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := h[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

const privateRefusal = "resolves to a private address; an operator may allow it with the server setting notify.allowed_private_hosts"

func wantInvalid(t *testing.T, what string, err error, parts ...string) {
	t.Helper()
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindInvalid {
		t.Errorf("%s: err = %v, want KindInvalid", what, err)
		return
	}
	for _, p := range parts {
		if !strings.Contains(se.Message, p) {
			t.Errorf("%s: message %q lacks %q", what, se.Message, p)
		}
	}
}

func TestSaveSettingsRefusesPrivateSMTP(t *testing.T) {
	f := newFixture(t, time.Second)
	f.srv.Service().notify.resolver = hostsResolver{
		"relay.example.net": "10.0.0.7",
		"smtp.example.net":  "3ffe::25",
	}
	mail := func(host string) map[string]any {
		return map[string]any{"smtp.host": host, "smtp.from": "notify@example.net"}
	}
	// In any organisation, the box's included, and in a dry run too.
	for _, a := range []Actor{operatorOf(org), adminOf("acme")} {
		for _, dry := range []bool{true, false} {
			wantInvalid(t, a.Org+" 127.0.0.1", saveAs(t, f, a, mail("127.0.0.1"), dry), "host 127.0.0.1 "+privateRefusal)
			wantInvalid(t, a.Org+" relay", saveAs(t, f, a, mail("relay.example.net"), dry), "host relay.example.net "+privateRefusal)
		}
		wantInvalid(t, a.Org+" unknown", saveAs(t, f, a, mail("nowhere.example.net"), true), "could not be looked up")
		if err := saveAs(t, f, a, mail("smtp.example.net"), false); err != nil {
			t.Errorf("%s public host: %v", a.Org, err)
		}
	}

	// The allowed hosts are a server setting: an operator's, in the
	// default organisation.
	allow := map[string]any{"notify.allowed_private_hosts": []string{"127.0.0.1"}}
	wantForbidden(t, "admin allows", saveAs(t, f, adminOf(org), allow, false), "system setting", "operator")
	wantInvalid(t, "acme allows", saveAs(t, f, operatorOf("acme"), allow, false), "default org")
	if err := saveAs(t, f, operatorOf(org), allow, false); err != nil {
		t.Fatalf("operator allows: %v", err)
	}
	for _, a := range []Actor{operatorOf(org), adminOf("acme")} {
		if err := saveAs(t, f, a, mail("127.0.0.1"), false); err != nil {
			t.Errorf("%s allowed host: %v", a.Org, err)
		}
	}
	// One save may allow a host and use it, in the default organisation.
	both := mail("relay.example.net")
	both["notify.allowed_private_hosts"] = []string{"127.0.0.1", "relay.example.net"}
	if err := saveAs(t, f, operatorOf(org), both, false); err != nil {
		t.Errorf("allow and use: %v", err)
	}
	snap, err := f.holder.For(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if snap.SMTP.Host != "127.0.0.1" || len(snap.NotifyAllowedPrivateHosts) != 2 {
		t.Errorf("acme sees SMTP %+v, allowed %v", snap.SMTP, snap.NotifyAllowedPrivateHosts)
	}
}

func TestSMTPSystemInDefaultOrg(t *testing.T) {
	f := newFixture(t, time.Second)
	owner := Actor{Org: org, Name: "olga", Account: "olga", Source: SourceCLI, Access: testAccess(org, "olga", RoleOwner)}
	for _, k := range []string{"smtp.host", "smtp.port", "smtp.username", "smtp.password", "smtp.from", "smtp.tls"} {
		v := map[string]any{"smtp.host": "smtp.example.net", "smtp.port": 465, "smtp.username": "mailer",
			"smtp.password": "pw-s3cret", "smtp.from": "notify@example.net", "smtp.tls": "tls"}[k]
		err := saveAs(t, f, owner, map[string]any{k: v}, false)
		wantForbidden(t, k, err, "system setting", "operator")
		if err != nil && strings.Contains(err.Error(), "pw-s3cret") {
			t.Errorf("%s: the refusal carries the value", k)
		}
		// Another organisation's admin sets its own.
		if k != "smtp.host" {
			if err := saveAs(t, f, adminOf("acme"), map[string]any{k: v}, false); err != nil {
				t.Errorf("acme %s: %v", k, err)
			}
		}
	}
}

// A stored mail password is sent only where it was given for: changing the
// host, port, user or TLS mode needs the password in the same save, whoever
// saves, in a dry run too. A save after which nobody signs in passes, and
// coming back from it needs the password.
func TestMailPasswordStaysWithItsServer(t *testing.T) {
	f := newFixture(t, time.Second)
	f.srv.Service().notify.resolver = hostsResolver{"smtp.example.net": "3ffe::25", "other.example.net": "3ffe::26"}
	start := map[string]any{"smtp.host": "smtp.example.net", "smtp.port": 587, "smtp.username": "mailer",
		"smtp.password": "pw-s3cret", "smtp.from": "notify@example.net", "smtp.tls": "starttls"}
	moves := map[string]any{"smtp.host": "other.example.net", "smtp.port": 2525, "smtp.username": "someone", "smtp.tls": "none"}
	if len(moves) != len(mailDestination) {
		t.Fatalf("%d of %d destination settings tried", len(moves), len(mailDestination))
	}
	for _, a := range []Actor{operatorOf(org), adminOf("acme")} {
		if err := saveAs(t, f, a, start, false); err != nil {
			t.Fatal(err)
		}
		for _, k := range mailDestination {
			for _, dry := range []bool{true, false} {
				err := saveAs(t, f, a, map[string]any{k: moves[k]}, dry)
				wantInvalid(t, a.Org+" "+k, err, k, "smtp.password in the same save")
			}
			if err := saveAs(t, f, a, map[string]any{k: start[k], "smtp.from": "notify@example.net"}, false); err != nil {
				t.Errorf("%s: saving %s as it is: %v", a.Org, k, err)
			}
			if err := saveAs(t, f, a, map[string]any{k: moves[k], "smtp.password": "pw-new"}, false); err != nil {
				t.Errorf("%s: %s with the password: %v", a.Org, k, err)
			}
			if err := saveAs(t, f, a, start, false); err != nil {
				t.Fatal(err)
			}
		}
		if err := saveAs(t, f, a, map[string]any{"smtp.from": "other@example.net"}, false); err != nil {
			t.Errorf("%s: the sender alone: %v", a.Org, err)
		}
		// By way of no server, or no user, it is refused all the same.
		for _, k := range []string{"smtp.host", "smtp.username"} {
			if err := saveAs(t, f, a, map[string]any{k: nil}, false); err != nil {
				t.Errorf("%s: resetting %s: %v", a.Org, k, err)
			}
			if k == "smtp.username" {
				wantInvalid(t, a.Org+" back by "+k, saveAs(t, f, a, map[string]any{"smtp.host": "other.example.net", k: "mailer"}, false), "smtp.password")
			} else {
				wantInvalid(t, a.Org+" back by "+k, saveAs(t, f, a, map[string]any{k: "other.example.net"}, false), "smtp.password")
			}
			if err := saveAs(t, f, a, start, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A password saved between the check and the save is not carried off.
	svc := f.srv.Service()
	a := adminOf("late")
	if err := saveAs(t, f, a, map[string]any{"smtp.username": "mailer", "smtp.from": "notify@example.net"}, false); err != nil {
		t.Fatal(err)
	}
	hook := func() {
		svc.beforeSettingsSave.Store(nil)
		if err := saveAs(t, f, a, map[string]any{"smtp.password": "pw-s3cret"}, false); err != nil {
			t.Error(err)
		}
	}
	svc.beforeSettingsSave.Store(&hook)
	wantInvalid(t, "a password saved meanwhile", saveAs(t, f, a, map[string]any{"smtp.host": "other.example.net"}, false), "smtp.password")
}

// A stored registry pull token stays with the registry host and user it was
// given for: a save that changes where nodes send it gives the token again,
// whoever saves and in whichever order, and a node is never handed the old
// one for the new place.
func TestPullTokenStaysWithItsRegistry(t *testing.T) {
	const old, fresh = "pull-t0ken-old", "pull-t0ken-new"
	ctx := context.Background()
	f := newFixture(t, time.Second)
	a := operatorOf(org)
	// Images on both hosts run on the node, so each may be asked for.
	deployImage(t, f.owner, "here", "ghcr.io/example/x:1")
	deployImage(t, f.owner, "there", "registry.example/team/x:1")
	handed := func(image string) string {
		t.Helper()
		l, err := loginFor(ctx, f.node, f.nodeID, image, org)
		if err != nil {
			t.Fatal(err)
		}
		if l == nil {
			return ""
		}
		return l.Username + ":" + l.Password
	}
	reset := func() {
		t.Helper()
		if err := saveAs(t, f, a, map[string]any{"registry": "ghcr.io/example", "registry.username": "bot", "registry.pull_token": old}, false); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	const again = "registry.pull_token in the same save"
	for name, c := range map[string]struct {
		values map[string]any
		names  string
	}{
		"the host":          {map[string]any{"registry": "registry.example/team"}, "registry:"},
		"the user":          {map[string]any{"registry.username": "eve"}, "registry.username:"},
		"no user, ghcr.io":  {map[string]any{"registry.username": ""}, "registry.username:"},
		"the user reset":    {map[string]any{"registry.username": nil}, "registry.username:"},
		"both in one save":  {map[string]any{"registry": "registry.example/team", "registry.username": "eve"}, "registry, registry.username:"},
		"a port":            {map[string]any{"registry": "ghcr.io:5000/example"}, "registry:"},
		"with another save": {map[string]any{"registry": "registry.example/team", "domain": "example.com"}, "registry:"},
	} {
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, a, c.values, dry)
			wantInvalid(t, name, err, c.names, again)
			if err != nil && strings.Contains(err.Error(), old) {
				t.Errorf("%s: the refusal carries the token: %v", name, err)
			}
		}
		if got := handed("ghcr.io/example/x:1"); got != "bot:"+old {
			t.Errorf("%s: a refused save changed the login to %q", name, got)
		}
		with := maps.Clone(c.values)
		with["registry.pull_token"] = fresh
		if err := saveAs(t, f, a, with, false); err != nil {
			t.Errorf("%s with the token: %v", name, err)
		}
		for _, image := range []string{"ghcr.io/example/x:1", "registry.example/team/x:1"} {
			if got := handed(image); strings.Contains(got, old) {
				t.Errorf("%s: %s is handed the old token", name, image)
			}
		}
		reset()
	}
	// What changes neither needs no token: the namespace alone, the same
	// values again, another setting.
	for name, values := range map[string]map[string]any{
		"the namespace":   {"registry": "ghcr.io/other"},
		"the same values": {"registry": "ghcr.io/other", "registry.username": "bot"},
		"another setting": {"domain": "example.net"},
	} {
		if err := saveAs(t, f, a, values, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// On ghcr.io no user and its name are the same user.
	reset()
	if err := saveAs(t, f, a, map[string]any{"registry.username": DefaultRegistryUser, "registry.pull_token": old}, false); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, a, map[string]any{"registry.username": ""}, false); err != nil {
		t.Errorf("no user in place of %s on ghcr.io: %v", DefaultRegistryUser, err)
	}
	// By way of a registry nobody signs in to, it is refused all the same.
	if err := saveAs(t, f, a, map[string]any{"registry": "registry.example/team"}, false); err != nil {
		t.Errorf("a registry with no user: %v", err)
	}
	if got := handed("registry.example/team/x:1"); got != "" {
		t.Errorf("no user, but handed %q", got)
	}
	wantInvalid(t, "the user afterwards", saveAs(t, f, a, map[string]any{"registry.username": "eve"}, false), "registry.username:", again)
	// An organisation of its own, and its admin: the same.
	b := adminOf("acme")
	if err := saveAs(t, f, b, map[string]any{"registry": "ghcr.io/acme", "registry.pull_token": old}, false); err != nil {
		t.Fatal(err)
	}
	wantInvalid(t, "acme's host", saveAs(t, f, b, map[string]any{"registry": "registry.example/acme", "registry.username": "eve"}, false), again)

	// A token saved between the check and the save is not carried off.
	svc := f.srv.Service()
	late := adminOf("late")
	if err := saveAs(t, f, late, map[string]any{"registry": "ghcr.io/late"}, false); err != nil {
		t.Fatal(err)
	}
	hook := func() {
		svc.beforeSettingsSave.Store(nil)
		if err := saveAs(t, f, late, map[string]any{"registry.pull_token": old}, false); err != nil {
			t.Error(err)
		}
	}
	svc.beforeSettingsSave.Store(&hook)
	wantInvalid(t, "a token saved meanwhile", saveAs(t, f, late, map[string]any{"registry": "registry.example/late", "registry.username": "eve"}, false), again)
}

// Every secret setting says what keeps it from being sent somewhere it was
// not given for.
func TestEverySecretSettingHasItsDestinationChecked(t *testing.T) {
	how := map[string]string{
		"smtp.password":        "checkMailPassword: needed again when its server changes",
		"registry.pull_token":  "checkPullToken: needed again when its registry host or user changes",
		"cloudflare.api_token": "sent to Cloudflare's own address only, which is no setting",
		"public.dns01_token":   "sent to the DNS provider's own address only, which is no setting",
		"tailnet.auth_key":     "checkTailnetKey: needed again when its control server (tailnet.control_url) changes",
	}
	for _, e := range settings.All() {
		if e.Secret != (how[e.Key] != "") {
			t.Errorf("%s: secret %v, but listed here as %q", e.Key, e.Secret, how[e.Key])
		}
	}
}

// The allowed private hosts are shown to operators only: anyone else sees
// whether the list is set.
func TestAllowedPrivateHostsMasked(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := saveAs(t, f, operatorOf(org), map[string]any{"notify.allowed_private_hosts": []string{"relay.lan"}}, false); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	member := func(name string, operator bool) Actor {
		acc := putMember(t, f.st, org, name, RoleAdmin, operator)
		return Actor{Org: org, Name: name, Account: acc.ID, Source: SourceCLI, Access: testAccess(org, acc.ID, RoleAdmin), Operator: operator}
	}
	for _, c := range []struct {
		a      Actor
		masked bool
	}{{member("opal", true), false}, {member("dana", false), true}} {
		v, err := svc.Setting(ctx, c.a, "notify.allowed_private_hosts")
		if err != nil {
			t.Fatal(err)
		}
		all, err := svc.Settings(ctx, c.a)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range all.Settings {
			if w.Key == v.Key && string(w.Value) != string(v.Value) {
				t.Errorf("%s: Settings and Setting differ: %s, %s", c.a.Name, w.Value, v.Value)
			}
		}
		leaks := strings.Contains(string(v.Value), "relay.lan")
		if v.Masked != c.masked || leaks == c.masked || !v.Set {
			t.Errorf("%s operator=%v: masked %v, value %s, set %v", c.a.Name, c.a.Operator, v.Masked, v.Value, v.Set)
		}
	}
}
