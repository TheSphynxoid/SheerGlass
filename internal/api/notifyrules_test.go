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

// A rule written by an admin on two apps is audited under each app with
// that app alone: a reader of a1 never sees a3 in its log. The rule keeps
// who made it when another member saves it.
func TestAppScopedRuleAuditStaysInItsApp(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	all := allApps(f.st, org)
	ids := map[string]string{}
	for _, name := range []string{"a1", "a2", "a3"} {
		a, err := all.EnsureApp(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = a.ID
	}
	ada := appActor(org, "ada", RoleAdmin, ids["a1"])
	ada.Access.Bindings = append(ada.Access.Bindings, authz.Binding{Role: RoleAdmin, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: ids["a3"]}})
	if _, err := svc.SaveRule(ctx, ada, "pair", RuleRequest{Apps: []string{"a1", "a3"}, Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	// Narrowed to a1 by its other admin: the entries still name one app each.
	if _, err := svc.SaveRule(ctx, ada, "pair", RuleRequest{Apps: []string{"a1"}, Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteRule(ctx, ada, "pair"); err != nil {
		t.Fatal(err)
	}
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	vic.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: ids["a1"]}}}
	es, err := svc.Audit(ctx, vic, AuditQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	got := toJSON(t, es)
	if !strings.Contains(got, "notify.rule_set") || !strings.Contains(got, "notify.rule_remove") {
		t.Fatalf("a1's reader misses the rule's entries: %s", got)
	}
	if strings.Contains(got, `"a3"`) || strings.Contains(got, ids["a3"]) || strings.Contains(got, "app_removed") {
		t.Errorf("a1's reader sees a3, or a1 as left: %s", got)
	}
	// a3's reader sees its own entries, naming a3 alone.
	tom := memberActor(t, f.st, org, "tom", RoleViewer)
	tom.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: ids["a3"]}}}
	es, err = svc.Audit(ctx, tom, AuditQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	// a3's: the rule set on it, then the narrowing as a removal from a3,
	// never a rule_set that reads as set on it again.
	var acts []string
	for _, e := range es {
		if strings.HasPrefix(e.Action, "notify.") {
			acts = append(acts, e.Action)
		}
	}
	if got := toJSON(t, es); strings.Join(acts, ",") != "notify.rule_set,notify.rule_remove" ||
		!strings.Contains(got, `"app_removed":true`) || strings.Contains(got, `"a1"`) {
		t.Errorf("a3's reader: %v %s", acts, got)
	}

	// The creator stays when another saves the rule.
	owner := adminOf(org)
	if _, err := svc.SaveRule(ctx, ada, "kept", RuleRequest{Apps: []string{"a1"}, Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveRule(ctx, owner, "kept", RuleRequest{Apps: []string{"a1"}, Roles: []string{"owner"}}); err != nil {
		t.Fatal(err)
	}
	rs, err := all.NotifyRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := ruleByName(rs, "kept"); !ok || r.CreatedBy != "ada" {
		t.Errorf("kept's creator = %q", r.CreatedBy)
	}
}

// Who made a channel is shown only to a principal who reaches every app:
// an app-scoped member sees the channel, never the member's name.
func TestChannelCreatorHiddenFromAppScope(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	a1, err := allApps(f.st, org).EnsureApp(ctx, "a1")
	if err != nil {
		t.Fatal(err)
	}
	owner := adminOf(org)
	owner.Name = "olive"
	if _, err := svc.CreateChannel(ctx, owner, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	cs, err := svc.NotifyChannels(ctx, owner)
	if err != nil || len(cs) != 1 || cs[0].CreatedBy != "olive" {
		t.Errorf("the owner's channels = %+v, %v", cs, err)
	}
	for _, role := range []Role{RoleViewer, RoleAdmin} {
		cs, err := svc.NotifyChannels(ctx, appActor(org, "dee", role, a1.ID))
		if err != nil || len(cs) != 1 || cs[0].CreatedBy != "" || strings.Contains(toJSON(t, cs), "olive") {
			t.Errorf("%s on a1: channels = %+v, %v", role, cs, err)
		}
	}
}
