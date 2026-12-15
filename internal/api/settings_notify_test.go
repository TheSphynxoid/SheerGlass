package api

import (
	"context"
	"errors"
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

// Every secret setting says what keeps it from being sent somewhere it was
// not given for.
func TestEverySecretSettingHasItsDestinationChecked(t *testing.T) {
	how := map[string]string{
		"smtp.password":        "checkMailPassword: needed again when its server changes",
		"registry.pull_token":  "registry and registry.username are held for agents; a person's change is not checked (docs/follow-ups.md)",
		"cloudflare.api_token": "sent to Cloudflare's own address only, which is no setting",
		"public.dns01_token":   "sent to the DNS provider's own address only, which is no setting",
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
