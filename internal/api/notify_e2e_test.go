package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// e2eSpec is an app with a service and a volume, so it has a deployment to
// fail and a backup job to fail.
const e2eSpec = `name: a1
services:
  web:
    image: nginx:1.27
    mounts:
      /data: data
resources:
  data:
    volume:
      owner: "1000:1000"
`

// gotHook is one request a webhook receiver got.
type gotHook struct{ sig, body string }

// e2eReceiver is an organisation's webhook receiver: it answers 200 and
// keeps every request.
type e2eReceiver struct {
	url string
	mu  sync.Mutex
	got []gotHook
}

func newE2EReceiver(t *testing.T) *e2eReceiver {
	t.Helper()
	h := &e2eReceiver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.got = append(h.got, gotHook{sig: r.Header.Get("SheerGlass-Signature"), body: string(b)})
	}))
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

// hookEvent is the part of a webhook's body the test reads.
type hookEvent struct {
	ID, Kind, Severity, Org, App, Node, Body string
}

// events checks each request the receiver got against secret, as
// docs/agents.md tells a receiver to (it does not use notify.SignWebhook),
// and returns the events, sorted by kind.
func (h *e2eReceiver) events(t *testing.T, secret string) []hookEvent {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []hookEvent
	for _, g := range h.got {
		ts, sig, ok := strings.Cut(strings.TrimPrefix(g.sig, "t="), ",v1=")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "." + g.body))
		if !ok || sig != hex.EncodeToString(mac.Sum(nil)) {
			t.Errorf("the signature %q does not verify for %s", g.sig, g.body)
		}
		var e hookEvent
		if err := json.Unmarshal([]byte(g.body), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b hookEvent) int { return strings.Compare(a.Kind, b.Kind) })
	return out
}

// forget drops what the receiver got so far.
func (h *e2eReceiver) forget() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.got = nil
}

// bodies is every body the receiver got.
func (h *e2eReceiver) bodies() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var b strings.Builder
	for _, g := range h.got {
		b.WriteString(g.body + "\n")
	}
	return b.String()
}

// Two organisations share a node, each with a webhook and a rule of its
// own, made over the API. One's deployment fails, the other's backup
// fails, the node's disk fills, and then the node stops polling, all
// through the node's routes. Each organisation hears of its own failure
// and of the node, and nothing of the other's; the operator hears of the
// disk alone; no body, answer, log line or audit entry carries a
// channel's URL or signing secret, and no message the failed app's own
// secret, which its container's error quotes.
func TestNotifyEndToEndTwoOrgs(t *testing.T) {
	const appSecret = "a1-depl0y-s3cret-value"
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	r := newRouteFixture(t, func(c *fixtureConf) { c.Now = clk.Now })
	r.svc.clk = clk
	logs := captureLog(t)
	ctx := context.Background()

	// The box: an operator of no organisation.
	op, err := r.st.CreateAccount(ctx, "op", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.SetAccountTOTP(ctx, op.ID, totpConfirmed); err != nil {
		t.Fatal(err)
	}
	var secrets []string        // the channels' URLs and signing secrets
	var answers strings.Builder // every API answer, but the one that shows a secret

	// Each organisation: the node granted, a1 deployed, a channel and a
	// rule made by its admin over the API.
	type side struct {
		id             string
		admin, owner   *Client
		hook           *e2eReceiver
		secret, ownAcc string
	}
	client := func(o, account string) *Client {
		return testClient(t, r.http.URL, putToken(t, r.st, o, account, kindPersonal, "e2e",
			[]string{"read", "deploy", "write", "secrets", "admin"}, time.Time{}))
	}
	sides := map[string]*side{}
	for _, slug := range []string{"o1", "o2"} {
		id := r.orgID(slug)
		if err := r.st.GrantNode(ctx, r.nodeID, id, "test", t0); err != nil {
			t.Fatal(err)
		}
		s := &side{id: id, hook: newE2EReceiver(t), ownAcc: r.people[slug+"-owner"].ID}
		s.admin, s.owner = client(id, r.people[slug+"-admin"].ID), client(id, s.ownAcc)
		sides[slug] = s
		path := "/in/p4th-t0ken-" + slug
		made, err := s.admin.CreateChannel(ctx, ChannelRequest{Name: "hook", Service: "webhook", URL: s.hook.url + path})
		if err != nil {
			t.Fatal(err)
		}
		if s.secret = made.WebhookSecret; s.secret == "" {
			t.Fatal("the new webhook's answer has no signing secret")
		}
		secrets = append(secrets, s.hook.url, path, s.secret)
		rule, err := s.admin.SaveRule(ctx, "pager", RuleRequest{Severities: []string{"critical"},
			Roles: []string{"owner"}, Channels: []string{"hook"}})
		if err != nil {
			t.Fatal(err)
		}
		// The channel's test message names the organisation as an event does.
		tested, err := s.admin.TestChannel(ctx, "hook")
		if err != nil || !tested.OK {
			t.Fatalf("test %s's channel = %+v, %v", slug, tested, err)
		}
		if es := s.hook.events(t, s.secret); len(es) != 1 || es[0].Kind != "notify.test" || es[0].Org != slug {
			t.Errorf("%s's test message = %+v", slug, es)
		}
		answers.WriteString(toJSON(t, tested) + s.hook.bodies())
		s.hook.forget()
		chans, err := s.admin.NotifyChannels(ctx)
		if err != nil || len(chans) != 1 {
			t.Fatalf("%s's channels = %+v, %v", slug, chans, err)
		}
		answers.WriteString(toJSON(t, rule) + toJSON(t, chans))
	}
	o1, o2 := sides["o1"], sides["o2"]
	if err := r.vault.Set(ctx, allApps(r.st, o1.id), "a1", "TOKEN", appSecret, "o1-owner"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*side{o1, o2} {
		if _, err := r.svc.SaveSettings(ctx, OwnerActor(s.id, SourceCLI), settingsRequest(t, map[string]any{
			"domain": "example.net", "registry": "ghcr.io/example"}), false); err != nil {
			t.Fatal(err)
		}
		if _, err := s.admin.Deploy(ctx, "a1", e2eSpec, nil); err != nil {
			t.Fatal(err)
		}
	}

	// The node: o1's container failed, o2's runs, its Docker disk is at
	// 90%; then o2's backup fails.
	a, err := r.node.Assignment(ctx, r.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.node.Report(ctx, r.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{
			{Name: objName(t, r.st, o1.id, "a1", "web"), State: "exited", Error: "start failed: bad token " + appSecret},
			{Name: objName(t, r.st, o2.id, "a1", "web"), State: StateRunning}},
		Disks: []DiskUsage{{Name: "docker", UsedBytes: 90, TotalBytes: 100}}}); err != nil {
		t.Fatal(err)
	}
	if err := r.node.BackupResult(ctx, r.nodeID, BackupResult{Org: o2.id, App: "a1", Resource: "data", Target: "local",
		Kind: backup.KindBackup, OK: false, Error: "restic: exit status 1", At: t0}); err != nil {
		t.Fatal(err)
	}
	// The node routes stamp the report and the poll on the real clock: put
	// both on the test's.
	body, _, err := r.st.NodeReportOf(ctx, r.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.PutNodeReport(ctx, r.nodeID, body, t0); err != nil {
		t.Fatal(err)
	}
	if err := r.st.TouchNode(ctx, r.nodeID, t0); err != nil {
		t.Fatal(err)
	}

	// sheerglassd's loop: the watcher, then the worker, every 30 seconds
	// for 10 minutes. The node never polls again.
	for end := t0.Add(10 * time.Minute); !clk.Now().After(end); clk.Advance(30 * time.Second) {
		if err := r.svc.NotifyWatch(ctx, clk.Now()); err != nil {
			t.Fatal(err)
		}
		if err := r.svc.NotifyDeliver(ctx, clk.Now()); err != nil {
			t.Fatal(err)
		}
	}

	// The webhooks: each organisation's own failure and the node, signed
	// with its own secret, once each.
	for slug, want := range map[string][]string{"o1": {"deploy.failed", "node.down"}, "o2": {"backup.failed", "node.down"}} {
		s := sides[slug]
		var kinds []string
		ids := map[string]bool{}
		for _, e := range s.hook.events(t, s.secret) {
			kinds = append(kinds, e.Kind)
			ids[e.ID] = true
			if e.Org != slug || e.Severity != "critical" {
				t.Errorf("%s's webhook got %+v", slug, e)
			}
			switch e.Kind {
			case "deploy.failed":
				if e.App != "a1" || !strings.Contains(e.Body, "start failed: bad token") {
					t.Errorf("deploy.failed = %+v, want the container's error, redacted", e)
				}
			case "node.down":
				if e.App != "" || e.Node != "box" {
					t.Errorf("node.down = %+v", e)
				}
			}
		}
		if !slices.Equal(kinds, want) || len(ids) != len(want) {
			t.Errorf("%s's webhook got %v (%d ids), want %v", slug, kinds, len(ids), want)
		}
	}

	// The owners' inboxes, over the API: the same, and never the other's.
	for slug, want := range map[string][]string{"o1": {"deploy.failed", "node.down"}, "o2": {"backup.failed", "node.down"}} {
		ns, err := sides[slug].owner.Notifications(ctx, InboxQuery{})
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, n := range ns {
			kinds = append(kinds, n.Kind)
			if n.Org != slug || n.Box {
				t.Errorf("%s's owner reads %+v", slug, n)
			}
		}
		slices.Sort(kinds)
		if !slices.Equal(kinds, want) {
			t.Errorf("%s's owner's inbox = %v, want %v", slug, kinds, want)
		}
		answers.WriteString(toJSON(t, ns))
	}

	// The operator: the box's event, and no row of any organisation.
	ns, err := r.svc.Inbox(ctx, Actor{Name: "op", Account: op.ID, Operator: true, Source: SourceUI}, InboxQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 1 || ns[0].Kind != "disk.low" || !ns[0].Box || ns[0].Org != "" {
		t.Errorf("the operator's inbox = %+v, want disk.low alone", ns)
	}
	for _, o := range []string{o1.id, o2.id, org} {
		if got := r.inbox(t, o, op.ID, false); len(got) != 0 {
			t.Errorf("the operator has rows of %s: %v", o, got)
		}
	}
	answers.WriteString(toJSON(t, ns))

	// Nothing that leaves carries a secret.
	var entries strings.Builder
	sent := 0
	for _, o := range []string{o1.id, o2.id, org, platformOrg} {
		es, err := r.log.List(ctx, allApps(r.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if e.Action == "notify.sent" {
				sent++
			}
			entries.WriteString(toJSON(t, e) + "\n")
		}
	}
	if sent != 4 {
		t.Errorf("%d notify.sent entries, want the 4 webhook deliveries", sent)
	}
	if strings.Contains(o1.hook.bodies()+answers.String()+logs.String(), appSecret) {
		t.Error("a webhook body, an inbox or the log carries the app's secret")
	}
	for what, text := range map[string]string{"o1's webhook bodies": o1.hook.bodies(), "o2's webhook bodies": o2.hook.bodies(),
		"an API answer": answers.String(), "the log": logs.String(), "an audit entry": entries.String()} {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s carries %q:\n%s", what, s, text)
			}
		}
	}
}
