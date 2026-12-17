package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// slackSecret is a valid Slack URL whose token part the tests look for.
const (
	slackToken = "xyzSECRETxyzSECRETxyzSECR"
	slackURL   = "slack://T00000000/B00000000/" + slackToken
)

// notifyResolver answers the tests' channel hosts: never real DNS.
var notifyResolver = hostsResolver{
	"hooks.example.net": "3ffe::10",
	"ntfy.example.net":  "3ffe::11",
}

func notifyFixture(t *testing.T, opt func(*fixtureConf)) *fixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.NotifyResolver = notifyResolver
		if opt != nil {
			opt(c)
		}
	})
	return f
}

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	// logOnce keeps a message quiet for an hour, in the whole process: a
	// test run again (-count) or after another that logged the same text
	// would see nothing. A test that reads the log starts with none known.
	loggedMu.Lock()
	clear(logged)
	loggedMu.Unlock()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// allAudit is every audit entry of org, as JSON.
func allAudit(t *testing.T, f *fixture, o string) string {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, o), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return toJSON(t, es)
}

// A channel's URL is kept in the vault and reaches no answer, audit entry
// or log line: not the service's, not the API's.
func TestChannelSecretNeverShown(t *testing.T) {
	f := notifyFixture(t, nil)
	logs := captureLog(t)
	ctx := context.Background()
	svc := f.srv.Service()
	a := adminOf(org)
	out, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL})
	if err != nil {
		t.Fatal(err)
	}
	if out.Channel.Display != "slack" || out.WebhookSecret != "" || !out.Channel.Enabled {
		t.Errorf("created = %+v", out)
	}
	stored, err := f.vault.Resolve(ctx, allApps(f.st, org), notifyVaultApp, channelURLName(func() string {
		c, err := allApps(f.st, org).NotifyChannelByName(ctx, false, "ops")
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}()))
	if err != nil || stored != slackURL {
		t.Errorf("vault holds %q, %v", stored, err)
	}
	// A refused save quotes none of it either.
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err == nil ||
		strings.Contains(err.Error(), slackToken) {
		t.Errorf("a taken name = %v", err)
	}
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "bad", Service: "discord", URL: slackURL}); err == nil ||
		strings.Contains(err.Error(), slackToken) {
		t.Errorf("another service's URL = %v", err)
	}
	if err := svc.UpdateChannel(ctx, a, "ops", ChannelUpdate{URL: ptr(slackURL + "x")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TestChannel(ctx, a, "ops"); err != nil {
		t.Fatal(err)
	}
	cs, err := svc.NotifyChannels(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	_, _, body := f.call(t, f.owner.Token, "GET", "/v1/notify/channels", "", nil)
	for what, s := range map[string]string{"NotifyChannels": toJSON(t, cs), "GET /v1/notify/channels": body,
		"created": toJSON(t, out), "audit": allAudit(t, f, org), "log": logs.String()} {
		if strings.Contains(s, slackToken) || strings.Contains(s, "T00000000") {
			t.Errorf("%s carries the channel's URL: %s", what, s)
		}
	}
	if !strings.Contains(body, `"display":"slack"`) {
		t.Errorf("GET /v1/notify/channels = %s", body)
	}
	for _, action := range []string{"notify.channel_add", "notify.channel_change", "notify.channel_test"} {
		if !strings.Contains(allAudit(t, f, org), action) {
			t.Errorf("no %s audit entry", action)
		}
	}
}

// A channel's address is in the vault under a name that is no app's: the
// lists of apps leave it out, or the Apps page shows one that nobody can
// open.
func TestAppListsLeaveChannelsOut(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	a := adminOf(org)
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	got, err := svc.UndeployedApps(ctx, a)
	if err != nil || len(got) != 0 {
		t.Errorf("undeployed apps = %q, %v; want none", got, err)
	}
	if apps, err := svc.Apps(ctx, a); err != nil || slices.ContainsFunc(apps, func(x AppSummary) bool { return x.Name == notifyVaultApp }) {
		t.Errorf("apps = %+v, %v; want no %s", apps, err, notifyVaultApp)
	}
}

func ptr[T any](v T) *T { return &v }

// A webhook's secret is answered once, at creation (and at a rotation),
// and never listed.
func TestWebhookSecretShownOnce(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	a := adminOf(org)
	out, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "hook", Service: "webhook", URL: "https://hooks.example.net/in/p4th-t0ken"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.WebhookSecret) != 43 || out.Channel.Display != "webhook · hooks.example.net" {
		t.Fatalf("created = %+v", out)
	}
	rotated, err := svc.RotateWebhookSecret(ctx, a, "hook")
	if err != nil || len(rotated) != 43 || rotated == out.WebhookSecret {
		t.Fatalf("rotated = %q, %v", rotated, err)
	}
	cs, err := svc.NotifyChannels(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	for what, s := range map[string]string{"NotifyChannels": toJSON(t, cs), "audit": allAudit(t, f, org)} {
		for _, secret := range []string{out.WebhookSecret, rotated, "p4th-t0ken"} {
			if strings.Contains(s, secret) {
				t.Errorf("%s carries %q: %s", what, secret, s)
			}
		}
	}
	// Over HTTP: 201, uncached.
	code, hdr, body := f.call(t, f.owner.Token, "POST", "/v1/notify/channels",
		`{"name":"hook2","service":"webhook","url":"https://hooks.example.net/two"}`, nil)
	var created ChannelCreated
	if code != http.StatusCreated || hdr.Get("Cache-Control") != "no-store" || json.Unmarshal([]byte(body), &created) != nil ||
		len(created.WebhookSecret) != 43 {
		t.Errorf("POST /v1/notify/channels = %d %v %s", code, hdr, body)
	}
	// A rotation of a channel that is no webhook is refused.
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateWebhookSecret(ctx, a, "ops"); err == nil {
		t.Error("rotating a slack channel's secret succeeded")
	}
}

// An agent never mints a webhook secret, approved or not; its other
// channel writes wait for the person, with the URL masked.
func TestAgentNeverMintsWebhookSecret(t *testing.T) {
	h := newHoldFixture(t)
	h.srv.Service().notify.resolver = notifyResolver
	ctx := context.Background()
	held := func(method, path, body string) string {
		t.Helper()
		code, _, b := h.call(t, h.agent.Token, method, path, body, nil)
		var hb heldBody
		if code != http.StatusForbidden || json.Unmarshal([]byte(b), &hb) != nil || hb.Error != "approval_required" {
			t.Fatalf("%s %s = %d %s, want held", method, path, code, b)
		}
		stored, err := h.st.Hold(ctx, hb.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(stored.MaskedRequest), slackToken) || strings.Contains(string(stored.MaskedRequest), "p4th") {
			t.Errorf("the held request stores the URL: %s", stored.MaskedRequest)
		}
		h.approve(t, hb.ApprovalID)
		return hb.ApprovalID
	}
	refused := func(method, path, body string) {
		t.Helper()
		id := held(method, path, body)
		code, _, b := h.call(t, h.agent.Token, method, path, body, map[string]string{"Approval": id})
		if code != http.StatusForbidden || !strings.Contains(b, "agents cannot mint a webhook secret; ask the person to do it") {
			t.Errorf("%s %s approved = %d %s, want refused", method, path, code, b)
		}
	}
	// An agent's new webhook is refused at once, never held: no approval
	// could make it succeed.
	if code, _, b := h.call(t, h.agent.Token, "POST", "/v1/notify/channels", `{"name":"hook","service":"webhook","url":"https://hooks.example.net/p4th"}`, nil); code != http.StatusForbidden ||
		!strings.Contains(b, "agents cannot mint a webhook secret; ask the person to do it") || strings.Contains(b, "approval_required") {
		t.Errorf("an agent's webhook = %d %s, want refused at once", code, b)
	}
	if _, err := h.srv.Service().CreateChannel(ctx, adminOf(org), ChannelRequest{Name: "hook", Service: "webhook",
		URL: "https://hooks.example.net/p4th"}); err != nil {
		t.Fatal(err)
	}
	refused("POST", "/v1/notify/channels/hook/secret", "")
	// A Slack channel is held, then made once approved.
	body := `{"name":"ops","service":"slack","url":"` + slackURL + `"}`
	id := held("POST", "/v1/notify/channels", body)
	if code, _, b := h.call(t, h.agent.Token, "POST", "/v1/notify/channels", body, map[string]string{"Approval": id}); code != http.StatusCreated ||
		strings.Contains(b, slackToken) {
		t.Errorf("approved slack channel = %d %s", code, b)
	}
	// The rule and the other channel writes are held too.
	held("PUT", "/v1/notify/rules/crit", `{"severities":["critical"],"channels":["ops"]}`)
	held("PATCH", "/v1/notify/channels/ops", `{"url":"`+slackURL+`"}`)
	held("DELETE", "/v1/notify/channels/ops", "")
	held("DELETE", "/v1/notify/rules/crit", "")
}

// A host that is or resolves to a private address is refused in every
// organisation, the default one included, unless an operator allowed it.
func TestChannelRefusesPrivateHost(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	if _, err := f.st.CreateOrg(ctx, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	for _, a := range []Actor{operatorOf(org), adminOf("acme")} {
		_, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "lan", Service: "ntfy", URL: "ntfy://10.0.0.5/t"})
		wantInvalid(t, a.Org+" ntfy", err, "host 10.0.0.5 "+privateRefusal)
		_, err = svc.CreateChannel(ctx, a, ChannelRequest{Name: "lan", Service: "webhook", URL: "https://10.0.0.5/hook"})
		wantInvalid(t, a.Org+" webhook", err, "host 10.0.0.5 "+privateRefusal)
		if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "pub", Service: "ntfy", URL: "ntfy://ntfy.example.net/alerts"}); err != nil {
			t.Errorf("%s public host: %v", a.Org, err)
		}
		// A URL changed to a private host is refused too.
		err = svc.UpdateChannel(ctx, a, "pub", ChannelUpdate{URL: ptr("ntfy://10.0.0.5/t")})
		wantInvalid(t, a.Org+" update", err, "host 10.0.0.5 "+privateRefusal)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"notify.allowed_private_hosts": []string{"10.0.0.5"}}, false); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Actor{operatorOf(org), adminOf("acme")} {
		if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "lan", Service: "ntfy", URL: "ntfy://10.0.0.5/t"}); err != nil {
			t.Errorf("%s allowed host: %v", a.Org, err)
		}
	}
}

// A test message answers the provider's answer: its status and body,
// with the URL and secret redacted.
func TestTestChannelShowsAnswer(t *testing.T) {
	var got http.Header
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"bad token"}`)
	}))
	t.Cleanup(hs.Close)
	f := notifyFixture(t, func(c *fixtureConf) {
		c.Settings["notify.allowed_private_hosts"] = []string{"127.0.0.1"}
	})
	ctx := context.Background()
	svc := f.srv.Service()
	a := adminOf(org)
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "hook", Service: "webhook", URL: hs.URL + "/hook/p4th-t0ken"}); err != nil {
		t.Fatal(err)
	}
	res, err := svc.TestChannel(ctx, a, "hook")
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Status != http.StatusForbidden || !strings.Contains(res.Answer, "bad token") || strings.Contains(res.Answer, "p4th") {
		t.Errorf("test = %+v", res)
	}
	if !strings.HasPrefix(got.Get(notify.SignatureHeader), "t=") {
		t.Errorf("the test message is not signed: %v", got)
	}
	if _, err := svc.TestChannel(ctx, a, "nosuch"); err == nil {
		t.Error("a test of an unknown channel succeeded")
	}
}

// A channel's rename keeps the rules that send to it (they hold its id);
// a channel a rule sends to is not removed; its secrets go with it.
func TestChannelLifecycle(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	a := adminOf(org)
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveRule(ctx, a, "crit", RuleRequest{Severities: []string{"critical"}, Channels: []string{"ops"}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateChannel(ctx, a, "ops", ChannelUpdate{Name: ptr("pager")}); err != nil {
		t.Fatal(err)
	}
	rs, err := svc.NotifyRules(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(toJSON(t, rs), `"channels":["pager"]`) {
		t.Errorf("rules after the rename = %s", toJSON(t, rs))
	}
	err = svc.DeleteChannel(ctx, a, "pager")
	wantKind(t, "delete while used", err, KindConflict)
	if err != nil && !strings.Contains(err.Error(), "crit") {
		t.Errorf("refusal %q names no rule", err)
	}
	if err := svc.DeleteRule(ctx, a, "crit"); err != nil {
		t.Fatal(err)
	}
	c, err := allApps(f.st, org).NotifyChannelByName(ctx, false, "pager")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteChannel(ctx, a, "pager"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), notifyVaultApp, channelURLName(c.ID)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the URL outlived its channel: %v", err)
	}
	// Turned off, then on: its failures are cleared.
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	sc := allApps(f.st, org)
	c, _ = sc.NotifyChannelByName(ctx, false, "ops")
	c.Enabled, c.ConfigFailures, c.DisabledReason = false, 3, "HTTP 404"
	if err := sc.PutNotifyChannel(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateChannel(ctx, a, "ops", ChannelUpdate{Enabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if c, _ = sc.NotifyChannelByName(ctx, false, "ops"); !c.Enabled || c.ConfigFailures != 0 || c.DisabledReason != "" {
		t.Errorf("enabled channel = %+v", c)
	}
	wantKind(t, "nothing to change", svc.UpdateChannel(ctx, a, "ops", ChannelUpdate{}), KindInvalid)
	wantKind(t, "unknown channel", svc.UpdateChannel(ctx, a, "nosuch", ChannelUpdate{Enabled: ptr(false)}), KindNotFound)
}

// An organisation that holds CreateChannel for approval (agents.extra_risky)
// holds an agent's webhook too, and the held request never stores its URL;
// once approved, the method still refuses it.
func TestExtraRiskyChannelHoldMasksURL(t *testing.T) {
	h := newHoldFixture(t)
	svc := h.srv.Service()
	svc.notify.resolver = notifyResolver
	ctx := context.Background()
	if _, err := svc.SaveSettings(ctx, OwnerActor(org, "test"), SettingsRequest{Values: map[string]json.RawMessage{
		"agents.extra_risky": json.RawMessage(`["CreateChannel"]`)}}, false); err != nil {
		t.Fatal(err)
	}
	body := `{"name":"hook","service":"webhook","url":"https://hooks.example.net/p4th-t0ken"}`
	code, _, b := h.call(t, h.agent.Token, "POST", "/v1/notify/channels", body, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(b), &hb) != nil || hb.Error != "approval_required" {
		t.Fatalf("an agent's webhook with CreateChannel extra risky = %d %s, want held", code, b)
	}
	stored, err := h.st.Hold(ctx, hb.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored.MaskedRequest), "p4th") || strings.Contains(string(stored.MaskedRequest), "hooks.example.net") {
		t.Errorf("the held request stores the URL: %s", stored.MaskedRequest)
	}
	h.approve(t, hb.ApprovalID)
	if code, _, b := h.call(t, h.agent.Token, "POST", "/v1/notify/channels", body, map[string]string{"Approval": hb.ApprovalID}); code != http.StatusForbidden ||
		!strings.Contains(b, "agents cannot mint a webhook secret") {
		t.Errorf("approved = %d %s, want refused", code, b)
	}
}
