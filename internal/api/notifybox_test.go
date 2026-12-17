package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// boxChannelRoutes are the box channel routes, as called, with a body.
var boxChannelRoutes = []struct{ method, path, body string }{
	{"GET", "/v1/platform/notify/channels", ""},
	{"POST", "/v1/platform/notify/channels", `{"name":"pager","service":"slack","url":"` + slackURL + `"}`},
	{"PATCH", "/v1/platform/notify/channels/ops", `{"enabled":false}`},
	{"DELETE", "/v1/platform/notify/channels/ops", ""},
	{"POST", "/v1/platform/notify/channels/ops/test", ""},
	{"POST", "/v1/platform/notify/channels/hook/secret", ""},
}

// The box's channels are the operators': a default-organisation owner
// without the operator flag is refused every route, 403 on the private
// listener and 404 on the public one (which serves no platform route to
// anyone), and the service refuses them too. Nothing changes.
func TestBoxChannelsNeedOperator(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	op := operatorOf(org)
	if _, err := svc.CreateBoxChannel(ctx, op, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateBoxChannel(ctx, op, ChannelRequest{Name: "hook", Service: "webhook", URL: "https://hooks.example.net/p4th"}); err != nil {
		t.Fatal(err)
	}
	owner := putMember(t, f.st, org, "olga", RoleOwner, false)
	tok := putToken(t, f.st, org, owner.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	pub := publicAPI(t, f)
	for _, rt := range boxChannelRoutes {
		if code := nodeCall(t, f, rt.method, rt.path, tok, rt.body, nil); code != http.StatusForbidden {
			t.Errorf("owner %s %s = %d, want 403", rt.method, rt.path, code)
		}
		var body any
		if rt.body != "" {
			body = json.RawMessage(rt.body)
		}
		if code, b := publicCall(t, pub, tok, rt.method, rt.path, body); code != http.StatusNotFound {
			t.Errorf("owner %s %s on the public listener = %d %s, want 404", rt.method, rt.path, code, b)
		}
		// An operator is not served them on the public listener either.
		if code, b := publicCall(t, pub, f.owner.Token, rt.method, rt.path, body); code != http.StatusNotFound {
			t.Errorf("operator %s %s on the public listener = %d %s, want 404", rt.method, rt.path, code, b)
		}
	}
	a := nonOperatorOwner(org)
	_, err := svc.BoxChannels(ctx, a)
	wantKind(t, "BoxChannels", err, KindForbidden)
	_, err = svc.CreateBoxChannel(ctx, a, ChannelRequest{Name: "pager", Service: "slack", URL: slackURL})
	wantKind(t, "CreateBoxChannel", err, KindForbidden)
	wantKind(t, "UpdateBoxChannel", svc.UpdateBoxChannel(ctx, a, "ops", ChannelUpdate{Enabled: ptr(false)}), KindForbidden)
	wantKind(t, "DeleteBoxChannel", svc.DeleteBoxChannel(ctx, a, "ops"), KindForbidden)
	_, err = svc.TestBoxChannel(ctx, a, "ops")
	wantKind(t, "TestBoxChannel", err, KindForbidden)
	_, err = svc.RotateBoxWebhookSecret(ctx, a, "hook")
	wantKind(t, "RotateBoxWebhookSecret", err, KindForbidden)
	cs, err := svc.BoxChannels(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].Name != "hook" || cs[1].Name != "ops" || !cs[1].Enabled {
		t.Errorf("box channels after the refusals = %+v", cs)
	}
}

// nonOperatorOwner is an owner of o without the operator flag.
func nonOperatorOwner(o string) Actor {
	return Actor{Org: o, Name: "olga", Account: "olga", Source: SourceCLI, Access: testAccess(o, "olga", RoleOwner)}
}

// The default organisation's own channels and the box's are apart: its
// list never shows a box channel, its channel routes never find one by
// name (it may have its own of the same name), and a box channel's change
// is written to the platform log, not the organisation's.
func TestBoxChannelsHiddenFromDefaultOrg(t *testing.T) {
	f := notifyFixture(t, nil)
	logs := captureLog(t)
	ctx := context.Background()
	svc := f.srv.Service()
	op := operatorOf(org)
	if _, err := svc.CreateBoxChannel(ctx, op, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	hook, err := svc.CreateBoxChannel(ctx, op, ChannelRequest{Name: "hook", Service: "webhook", URL: "https://hooks.example.net/p4th-t0ken"})
	if err != nil || len(hook.WebhookSecret) != 43 {
		t.Fatalf("box webhook = %+v, %v", hook, err)
	}
	for _, a := range []Actor{adminOf(org), op} {
		cs, err := svc.NotifyChannels(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		if len(cs) != 0 {
			t.Errorf("%s: the organisation's channels list the box's: %+v", a.Name, cs)
		}
		wantKind(t, "UpdateChannel of a box channel", svc.UpdateChannel(ctx, a, "ops", ChannelUpdate{Enabled: ptr(false)}), KindNotFound)
		wantKind(t, "DeleteChannel of a box channel", svc.DeleteChannel(ctx, a, "ops"), KindNotFound)
		_, err = svc.TestChannel(ctx, a, "ops")
		wantKind(t, "TestChannel of a box channel", err, KindNotFound)
		_, err = svc.RotateWebhookSecret(ctx, a, "hook")
		wantKind(t, "RotateWebhookSecret of a box channel", err, KindNotFound)
		_, err = svc.SaveRule(ctx, a, "r", RuleRequest{Severities: []string{"critical"}, Channels: []string{"ops"}})
		if err == nil {
			t.Errorf("%s: a rule sends to a box channel", a.Name)
		}
	}
	// The organisation's own channel of the same name is its own.
	if _, err := svc.CreateChannel(ctx, adminOf(org), ChannelRequest{Name: "ops", Service: "ntfy", URL: "ntfy://ntfy.example.net/alerts"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateChannel(ctx, adminOf(org), "ops", ChannelUpdate{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	box, err := allApps(f.st, org).NotifyChannelByName(ctx, true, "ops")
	if err != nil || !box.Enabled || box.Service != "slack" {
		t.Errorf("the box's ops after the organisation's change = %+v, %v", box, err)
	}
	cs, err := svc.BoxChannels(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[1].Name != "ops" || cs[1].Service != "slack" {
		t.Errorf("box channels = %+v", cs)
	}
	// Box channel changes are in the platform log, not the organisation's.
	if err := svc.UpdateBoxChannel(ctx, op, "ops", ChannelUpdate{URL: ptr(slackURL + "x")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateBoxWebhookSecret(ctx, op, "hook"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TestBoxChannel(ctx, op, "ops"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteBoxChannel(ctx, op, "hook"); err != nil {
		t.Fatal(err)
	}
	platform := allAudit(t, f, platformOrg)
	for _, action := range []string{"platform.notify_channel_add", "platform.notify_channel_change", "platform.notify_channel_secret",
		"platform.notify_channel_test", "platform.notify_channel_remove"} {
		if !strings.Contains(platform, action) {
			t.Errorf("no %s in the platform log", action)
		}
	}
	own := allAudit(t, f, org)
	if strings.Contains(own, "platform.notify_channel") || strings.Count(own, `"notify.channel_add"`) != 1 {
		t.Errorf("the organisation's log holds the box's channel changes: %s", own)
	}
	_, _, body := f.call(t, f.owner.Token, "GET", "/v1/platform/notify/channels", "", nil)
	for what, s := range map[string]string{"GET /v1/platform/notify/channels": body, "BoxChannels": toJSON(t, cs),
		"platform audit": platform, "audit": own, "log": logs.String()} {
		for _, secret := range []string{slackToken, "T00000000", "p4th-t0ken", hook.WebhookSecret} {
			if strings.Contains(s, secret) {
				t.Errorf("%s carries %q: %s", what, secret, s)
			}
		}
	}
	if !strings.Contains(body, `"name":"ops"`) || strings.Contains(body, `"name":"hook"`) {
		t.Errorf("GET /v1/platform/notify/channels = %s", body)
	}
}

// An operator's box channel over the API: a webhook's secret is answered
// once and uncached, a test is signed and answers the provider's answer,
// the box's (no organisation's name), and a removed channel's secrets go
// with it.
func TestBoxChannelLifecycle(t *testing.T) {
	var got http.Header
	var sent []byte
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		sent, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"bad token"}`)
	}))
	t.Cleanup(hs.Close)
	f := notifyFixture(t, func(c *fixtureConf) {
		c.Settings["notify.allowed_private_hosts"] = []string{"127.0.0.1"}
	})
	ctx := context.Background()
	code, hdr, body := f.call(t, f.owner.Token, "POST", "/v1/platform/notify/channels",
		`{"name":"hook","service":"webhook","url":"`+hs.URL+`/hook/p4th-t0ken"}`, nil)
	var created ChannelCreated
	if code != http.StatusCreated || hdr.Get("Cache-Control") != "no-store" || json.Unmarshal([]byte(body), &created) != nil ||
		len(created.WebhookSecret) != 43 || strings.Contains(body, "p4th") {
		t.Fatalf("POST /v1/platform/notify/channels = %d %v %s", code, hdr, body)
	}
	res, err := f.owner.TestBoxChannel(ctx, "hook")
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Status != http.StatusForbidden || !strings.Contains(res.Answer, "bad token") || strings.Contains(res.Answer, "p4th") {
		t.Errorf("test = %+v", res)
	}
	if !strings.HasPrefix(got.Get(notify.SignatureHeader), "t=") || !strings.Contains(string(sent), "box's notifications") {
		t.Errorf("the test message = %v %s", got, sent)
	}
	rotated, err := f.owner.RotateBoxWebhookSecret(ctx, "hook")
	if err != nil || len(rotated) != 43 || rotated == created.WebhookSecret {
		t.Fatalf("rotated = %q, %v", rotated, err)
	}
	if err := f.owner.UpdateBoxChannel(ctx, "hook", ChannelUpdate{Name: ptr("pager"), Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	cs, err := f.owner.BoxChannels(ctx)
	if err != nil || len(cs) != 1 || cs[0].Name != "pager" || cs[0].Enabled {
		t.Fatalf("box channels = %+v, %v", cs, err)
	}
	c, err := allApps(f.st, org).NotifyChannelByName(ctx, true, "pager")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.owner.DeleteBoxChannel(ctx, "pager"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{channelURLName(c.ID), channelSigningName(c.ID)} {
		if _, err := f.vault.Resolve(ctx, allApps(f.st, org), notifyVaultApp, n); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s outlived its channel: %v", n, err)
		}
	}
	wantStatus(t, f.owner.DeleteBoxChannel(ctx, "pager"), http.StatusNotFound)
	// A private host is refused for the box too, with the egress's text.
	_, err = f.owner.CreateBoxChannel(ctx, ChannelRequest{Name: "lan", Service: "ntfy", URL: "ntfy://10.0.0.5/t"})
	wantStatus(t, err, http.StatusBadRequest)
	if err == nil || !strings.Contains(err.Error(), "host 10.0.0.5 "+privateRefusal) {
		t.Errorf("a private host = %v", err)
	}
}

// A box channel's add, change, rotation, test and removal leave no trace
// in the default organisation's log, not even the vault's entries of its
// URL and secret: they are in the platform log. A member who reads the
// organisation's audit log sees exactly what they saw before. The
// organisation's own channel still writes its vault entries to its log.
func TestBoxChannelLeavesNoTraceInDefaultOrg(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	op, member := operatorOf(org), memberActor(t, f.st, org, "mia", RoleAdmin)
	seen := func() string {
		t.Helper()
		es, err := svc.Audit(ctx, member, AuditQuery{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return toJSON(t, es)
	}
	before, rawBefore := seen(), allAudit(t, f, org)
	if _, err := svc.CreateBoxChannel(ctx, op, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateBoxChannel(ctx, op, ChannelRequest{Name: "hook", Service: "webhook", URL: "https://hooks.example.net/p4th"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateBoxChannel(ctx, op, "ops", ChannelUpdate{URL: ptr(slackURL + "x"), Name: ptr("pager")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateBoxWebhookSecret(ctx, op, "hook"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TestBoxChannel(ctx, op, "pager"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"pager", "hook"} {
		if err := svc.DeleteBoxChannel(ctx, op, n); err != nil {
			t.Fatal(err)
		}
	}
	if after := seen(); after != before {
		t.Errorf("a member's audit view changed:\nbefore %s\nafter  %s", before, after)
	}
	if raw := allAudit(t, f, org); raw != rawBefore {
		t.Errorf("the default organisation's log changed: %s", raw)
	}
	platform := allAudit(t, f, platformOrg)
	for _, want := range []string{`"secret.set"`, `"secret.delete"`, notifyVaultApp, "platform.notify_channel_remove"} {
		if !strings.Contains(platform, want) {
			t.Errorf("the platform log has no %s: %s", want, platform)
		}
	}
	if v, err := f.log.Verify(ctx, allApps(f.st, platformOrg)); err != nil || v.FirstBad != 0 {
		t.Errorf("platform chain verify = %+v, %v", v, err)
	}
	// The organisation's own channel is audited in its own log, as before.
	if _, err := svc.CreateChannel(ctx, member, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	if raw := allAudit(t, f, org); !strings.Contains(raw, `"secret.set"`) || !strings.Contains(raw, `"notify.channel_add"`) {
		t.Errorf("the organisation's channel left no entries in its log: %s", raw)
	}
}
