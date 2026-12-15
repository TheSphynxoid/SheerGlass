package api

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
)

// appActor is a member holding role on the app with id appID alone.
func appActor(o, name string, role Role, appID string) Actor {
	return Actor{Org: o, Name: name, Account: name, Source: SourceCLI, Access: authz.Principal{Org: o, Account: name,
		Bindings: []authz.Binding{{Role: role, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appID}}}}}
}

// An admin on one app manages rules limited to it: never a rule on every
// app, one naming another app (answered as an unknown app), or a channel.
// A rule naming an app outside their reach is left out of what they see.
func TestAppScopedAdminRules(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	all := allApps(f.st, org)
	a1, err := all.EnsureApp(ctx, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all.EnsureApp(ctx, "a2"); err != nil {
		t.Fatal(err)
	}
	ada := appActor(org, "ada", RoleAdmin, a1.ID)
	owner := adminOf(org)

	v, err := svc.SaveRule(ctx, ada, "mine", RuleRequest{Apps: []string{"a1"}, Roles: []string{"admin"}, Kinds: []string{"deploy.failed"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(v.Apps, ",") != "a1" || !v.Enabled {
		t.Errorf("saved = %+v", v)
	}
	_, err = svc.SaveRule(ctx, ada, "every", RuleRequest{Roles: []string{"admin"}})
	wantForbidden(t, "a rule on every app", err, "forbidden: a rule on every app needs notify.manage on the organisation")
	_, err = svc.SaveRule(ctx, ada, "other", RuleRequest{Apps: []string{"a2"}, Roles: []string{"admin"}})
	_, uerr := svc.SaveRule(ctx, ada, "other", RuleRequest{Apps: []string{"nosuch"}, Roles: []string{"admin"}})
	wantKind(t, "a2", err, KindNotFound)
	if err == nil || uerr == nil || err.Error() != strings.ReplaceAll(uerr.Error(), "nosuch", "a2") {
		t.Errorf("a2 = %v; unknown = %v: want the same answer", err, uerr)
	}
	_, err = svc.CreateChannel(ctx, ada, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL})
	wantKind(t, "an app admin's channel", err, KindForbidden)
	wantForbidden(t, "an app admin changes a rule on every app", func() error {
		_, err := svc.SaveRule(ctx, ada, "Critical alerts", RuleRequest{Apps: []string{"a1"}, Roles: []string{"admin"}})
		return err
	}(), "rule on every app")

	if _, err := svc.SaveRule(ctx, owner, "theirs", RuleRequest{Apps: []string{"a2"}, Roles: []string{"owner"}}); err != nil {
		t.Fatal(err)
	}
	rs, err := svc.NotifyRules(ctx, ada)
	if err != nil {
		t.Fatal(err)
	}
	got := toJSON(t, rs)
	if strings.Contains(got, "theirs") || strings.Contains(got, "a2") || !strings.Contains(got, `"mine"`) ||
		!strings.Contains(got, "Critical alerts") {
		t.Errorf("ada's rules = %s", got)
	}
	wantKind(t, "delete a hidden rule", svc.DeleteRule(ctx, ada, "theirs"), KindNotFound)
	_, err = svc.SaveRule(ctx, ada, "theirs", RuleRequest{Apps: []string{"a1"}, Roles: []string{"admin"}})
	wantKind(t, "save over a hidden rule", err, KindConflict)
	if err != nil && strings.Contains(err.Error(), "a2") {
		t.Errorf("the refusal names a2: %v", err)
	}
	if err := svc.DeleteRule(ctx, ada, "mine"); err != nil {
		t.Errorf("ada deletes her rule: %v", err)
	}
	// The owner sees every rule.
	if rs, err := svc.NotifyRules(ctx, owner); err != nil || !strings.Contains(toJSON(t, rs), `"theirs"`) {
		t.Errorf("owner's rules = %s, %v", toJSON(t, rs), err)
	}
	// A deployer holds notify.read but not notify.manage.
	dee := appActor(org, "dee", RoleDeployer, a1.ID)
	if _, err := svc.NotifyRules(ctx, dee); err != nil {
		t.Errorf("a deployer reads rules: %v", err)
	}
	_, err = svc.SaveRule(ctx, dee, "x", RuleRequest{Apps: []string{"a1"}, Roles: []string{"admin"}})
	wantKind(t, "a deployer's rule", err, KindForbidden)
}

// SaveRule refuses what is no kind, severity, role or channel, and a rule
// that sends nowhere.
func TestSaveRuleRefusals(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	a := adminOf(org)
	for what, req := range map[string]RuleRequest{
		"kind":     {Kinds: []string{"deploy.exploded"}, Roles: []string{"owner"}},
		"severity": {Severities: []string{"dire"}, Roles: []string{"owner"}},
		"role":     {Roles: []string{"emperor"}},
		"nowhere":  {Severities: []string{"critical"}},
		"email":    {Email: true, Channels: nil},
	} {
		_, err := svc.SaveRule(ctx, a, "r", req)
		wantKind(t, what, err, KindInvalid)
	}
	_, err := svc.SaveRule(ctx, a, "r", RuleRequest{Roles: []string{"owner"}, Channels: []string{"nosuch"}})
	wantInvalid(t, "channel", err, `no channel named "nosuch"`)
	_, err = svc.SaveRule(ctx, a, "bad/name", RuleRequest{Roles: []string{"owner"}})
	wantKind(t, "name", err, KindInvalid)
	// A rule is replaced whole; enabled is kept unless given.
	if _, err := svc.SaveRule(ctx, a, "r", RuleRequest{Roles: []string{"owner"}, Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	v, err := svc.SaveRule(ctx, a, "r", RuleRequest{Roles: []string{"admin"}, Kinds: []string{"job.failed", "job.failed"}})
	if err != nil || v.Enabled || strings.Join(v.Roles, ",") != "admin" || strings.Join(v.Kinds, ",") != "job.failed" {
		t.Errorf("replaced = %+v, %v", v, err)
	}
	if !strings.Contains(allAudit(t, f, org), "notify.rule_set") {
		t.Error("no notify.rule_set audit entry")
	}
}
