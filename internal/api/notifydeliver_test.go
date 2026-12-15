package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// channelNamed is org's channel name (box: the box's).
func (r *routeFixture) channelNamed(t *testing.T, org, name string, box bool) store.NotifyChannel {
	t.Helper()
	c, err := allApps(r.st, org).NotifyChannelByName(context.Background(), box, name)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// actions is the actions of org's log (the platform's for platformOrg),
// with their data, as JSON.
func (r *routeFixture) entries(t *testing.T, org string) []audit.Entry {
	t.Helper()
	es, err := r.log.List(context.Background(), allApps(r.st, org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// A channel that answers 503 is tried at +30 s, +1 min 30 s, +3 min 30 s
// and so on (30 s, 1, 2, 5, 10, 30 min, then hourly), and its delivery is
// dead once the next try would fall a day after the first. A 503 never
// turns the channel off.
func TestBackoffAndDead(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	h := r.hook(t, r.o1, "flaky", false, http.StatusServiceUnavailable)
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"flaky"}})
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))

	r.deliver(t, r.t0)
	if n := h.hits.Load(); n != 1 {
		t.Fatalf("first attempt: %d requests", n)
	}
	at, want := r.t0, int32(1)
	for i := 1; ; i++ {
		next := at.Add(retryDelay(i))
		if next.Sub(r.t0) > 24*time.Hour {
			break
		}
		r.deliver(t, next.Add(-time.Second))
		if n := h.hits.Load(); n != want {
			t.Fatalf("attempt %d came early, at %v: %d requests", i+1, next.Add(-time.Second).Sub(r.t0), n)
		}
		r.deliver(t, next)
		want++
		if n := h.hits.Load(); n != want {
			t.Fatalf("attempt %d at %v: %d requests, want %d", i+1, next.Sub(r.t0), n, want)
		}
		at = next
		if i <= 3 {
			wantAt := []time.Duration{30 * time.Second, 90 * time.Second, 210 * time.Second}[i-1]
			if got := at.Sub(r.t0); got != wantAt {
				t.Errorf("attempt %d at +%v, want +%v", i+1, got, wantAt)
			}
		}
	}
	if got := r.pending(t, r.o1); len(got) != 0 {
		t.Errorf("pending after a day = %v, want the delivery dead", got)
	}
	r.deliver(t, r.t0.Add(30*time.Hour))
	if n := h.hits.Load(); n != want {
		t.Errorf("a dead delivery was tried again: %d requests", n)
	}
	if c := r.channelNamed(t, r.o1, "flaky", false); !c.Enabled || c.ConfigFailures != 0 {
		t.Errorf("after the 503s the channel = %+v", c)
	}
}

// Three 401s in a row turn the channel off, with the reason, and raise
// notify.channel_disabled, which goes to the organisation's other channels
// (outside the rules) and not to the channel itself; five 503s turn
// nothing off.
func TestAutoDisableOnlyConfig(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	bad := r.hook(t, r.o1, "bad", false, http.StatusUnauthorized)
	good := r.hook(t, r.o1, "good", false, http.StatusOK)
	flaky := r.hook(t, r.o1, "flaky", false, http.StatusServiceUnavailable)
	r.rule(t, r.o1, "deploys", RuleRequest{Kinds: []string{"deploy.failed"}, Channels: []string{"bad", "flaky"}})
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	for _, d := range []time.Duration{0, 30 * time.Second, 90 * time.Second} {
		r.deliver(t, r.t0.Add(d))
	}
	c := r.channelNamed(t, r.o1, "bad", false)
	if c.Enabled || c.DisabledReason != "turned off after 3 failures caused by its settings: 401" || bad.hits.Load() != 3 {
		t.Fatalf("after three 401s: %+v, %d requests", c, bad.hits.Load())
	}
	if good.hits.Load() != 0 {
		t.Fatalf("the good channel got the deploy event")
	}
	// The next pass routes notify.channel_disabled.
	for _, d := range []time.Duration{91 * time.Second, 210 * time.Second, 510 * time.Second} {
		r.deliver(t, r.t0.Add(d))
	}
	if n := good.hits.Load(); n != 1 {
		t.Errorf("the other channel got %d requests, want notify.channel_disabled once", n)
	}
	if body, _ := good.last.Load().(string); !strings.Contains(body, "notify.channel_disabled") || !strings.Contains(body, `"subject":"bad"`) {
		t.Errorf("the other channel got %s", body)
	}
	if n := bad.hits.Load(); n != 3 {
		t.Errorf("the turned-off channel got %d requests after it was turned off", n-3)
	}
	if n := flaky.hits.Load(); n < 5 {
		t.Errorf("the 503 channel was tried %d times, want at least 5", n)
	}
	if c := r.channelNamed(t, r.o1, "flaky", false); !c.Enabled || c.ConfigFailures != 0 {
		t.Errorf("the 503 channel = %+v", c)
	}
	// The owner hears of it too (a warning, under the default rules).
	if got := r.inbox(t, r.o1, r.people["o1-owner"].ID, false); !slices.Contains(got, "notify.channel_disabled:bad") {
		t.Errorf("the owner's inbox = %v", got)
	}
	found := false
	for _, e := range r.entries(t, r.o1) {
		if e.Action == "notify.failed" && e.Data["channel"] == "bad" && e.Data["class"] == "config" {
			found = true
		}
	}
	if !found {
		t.Error("no notify.failed entry of the bad channel's config failure")
	}
	// Turned on again, its failures are cleared.
	if err := r.svc.UpdateChannel(ctx, adminOf(r.o1), "bad", ChannelUpdate{Enabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if c := r.channelNamed(t, r.o1, "bad", false); !c.Enabled || c.ConfigFailures != 0 || c.DisabledReason != "" {
		t.Errorf("turned on again = %+v", c)
	}
}

// A sender that panics leaves the worker running: the pass returns, the
// panic is audited as notify.panic (kind and channel only), and the next
// attempt is sent.
func TestSenderPanicRecovered(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	logs := captureLog(t)
	h := r.hook(t, r.o1, "one", false, http.StatusOK)
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"one"}})
	r.svc.deliver.beforeSend = func() { panic("boom " + h.URL + "/in/p4th-t0ken-one") }
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	r.deliver(t, r.t0)
	if n := h.hits.Load(); n != 0 {
		t.Fatalf("%d requests through a panicking sender", n)
	}
	var panicked *audit.Entry
	for _, e := range r.entries(t, r.o1) {
		if e.Action == "notify.panic" {
			panicked = &e
		}
	}
	if panicked == nil || panicked.Data["kind"] != "deploy.failed" || panicked.Data["channel"] != "one" || len(panicked.Data) != 2 {
		t.Fatalf("notify.panic entry = %+v", panicked)
	}
	r.svc.deliver.beforeSend = nil
	r.deliver(t, r.t0.Add(30*time.Second))
	if n := h.hits.Load(); n != 1 {
		t.Errorf("the retry after the panic: %d requests", n)
	}
	if strings.Contains(logs.String(), "p4th") || strings.Contains(logs.String(), "boom") {
		t.Errorf("the log carries the panic's value: %s", logs.String())
	}
}

// flipResolver answers a host's address, which a test changes.
type flipResolver struct {
	mu    sync.Mutex
	addrs map[string]string
}

func (f *flipResolver) set(host, addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs[host] = addr
}

func (f *flipResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.addrs[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return notifyResolver.LookupNetIP(ctx, network, host)
}

// A channel host that resolved public at save and resolves to 127.0.0.1
// at delivery is refused at the dial, as a configuration failure, and the
// local listener sees no connection.
func TestDeliveryDialsOnlyCheckedAddress(t *testing.T) {
	res := &flipResolver{addrs: map[string]string{"flip.example.net": "203.0.113.20"}}
	f := notifyFixture(t, func(c *fixtureConf) { c.NotifyResolver = res })
	ctx := context.Background()
	svc := f.srv.Service()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close()
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	a := adminOf(org)
	if _, err := svc.CreateChannel(ctx, a, ChannelRequest{Name: "flip", Service: "webhook",
		URL: "https://flip.example.net:" + port + "/hook"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveRule(ctx, a, "all", RuleRequest{Channels: []string{"flip"}}); err != nil {
		t.Fatal(err)
	}
	res.set("flip.example.net", "127.0.0.1")
	svc.raise(ctx, nil, notify.Event{Kind: notify.NodeDown, Org: org, Node: "n1", NodeName: "box"})
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	if err := svc.NotifyDeliver(ctx, t0); err != nil {
		t.Fatal(err)
	}
	if n := conns.Load(); n != 0 {
		t.Errorf("the private listener saw %d connections", n)
	}
	var failed *audit.Entry
	for _, e := range f.auditActions(t) {
		if e.Action == "notify.failed" {
			failed = &e
		}
	}
	if failed == nil || failed.Data["class"] != "config" || failed.Data["channel"] != "flip" {
		t.Errorf("notify.failed = %+v", failed)
	}
	c, err := allApps(f.st, org).NotifyChannelByName(ctx, false, "flip")
	if err != nil || c.ConfigFailures != 1 {
		t.Errorf("the channel = %+v, %v", c, err)
	}
}

// No channel URL, path, webhook secret, email address or SMTP password
// reaches the log or any audit entry, whatever the deliveries do: sent,
// refused, failed, dead for want of a server, or panicked.
func TestDeliveryNeverLogsSecrets(t *testing.T) {
	r := newRouteFixture(t, func(c *fixtureConf) {
		// The mail server resolves to a private address: refused at the
		// dial.
		c.NotifyResolver = hostsResolver{"hooks.example.net": "203.0.113.10", "mail.example.net": "127.0.0.1"}
		c.Settings["smtp.host"] = "mail.example.net"
		c.Settings["smtp.from"] = "sheerglass@example.net"
		c.Settings["smtp.username"] = "mailer-user-xyz"
		c.Settings["smtp.password"] = "smtp-pa55word-xyz"
	})
	ctx := context.Background()
	logs := captureLog(t)
	secrets := []string{"p4th-t0ken", "smtp-pa55word-xyz", "own3r@", "adm1n@", "0p3r@"}
	var created []string
	for _, c := range []struct {
		org, name string
		box       bool
		code      int
	}{{r.o1, "ok", false, http.StatusOK}, {r.o1, "denied", false, http.StatusUnauthorized},
		{r.o1, "down", false, http.StatusBadGateway}, {org, "pager", true, http.StatusOK}} {
		r.hook(t, c.org, c.name, c.box, c.code)
		h := r.hooks[c.name]
		created = append(created, h.URL)
	}
	// The webhook secrets, as minted.
	for _, name := range []string{"ok", "denied", "down"} {
		s, err := r.svc.RotateWebhookSecret(ctx, adminOf(r.o1), name)
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, s)
	}
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"ok", "denied", "down"}, Roles: []string{"owner", "admin"}, Email: true})
	r.verify(t, r.people["o1-owner"], "own3r@example.net")
	r.verify(t, r.people["o1-admin"], "adm1n@example.net")
	op, err := r.st.CreateAccount(ctx, "op", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.SetAccountTOTP(ctx, op.ID, totpConfirmed); err != nil {
		t.Fatal(err)
	}
	r.verify(t, op, "0p3r@example.net")
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	r.svc.raise(ctx, nil, notify.Event{Kind: notify.DiskLow, Box: true, Node: "n1", NodeName: "box", Subject: "/", Percent: 97, Severity: notify.Critical})
	r.svc.deliver.beforeSend = func() {}
	for i, d := range []time.Duration{0, 30 * time.Second, 90 * time.Second, 210 * time.Second, 25 * time.Hour} {
		if i == 1 {
			r.svc.deliver.beforeSend = func() { panic("p4th-t0ken smtp-pa55word-xyz") }
		} else {
			r.svc.deliver.beforeSend = nil
		}
		if err := r.svc.NotifyDeliver(ctx, r.t0.Add(d)); err != nil {
			t.Fatal(err)
		}
	}
	var all strings.Builder
	all.WriteString(logs.String())
	for _, o := range []string{r.o1, r.o2, org, platformOrg} {
		all.WriteString(toJSON(t, r.entries(t, o)))
	}
	got := all.String()
	for _, s := range append(secrets, created...) {
		if strings.Contains(got, s) {
			t.Errorf("the log or the audit carries %q", s)
		}
	}
	// The mail went as far as the dial, for the members and the operator.
	for _, o := range []string{r.o1, platformOrg} {
		mailed := false
		for _, e := range r.entries(t, o) {
			if strings.HasSuffix(e.Action, "failed") && e.Data["medium"] == store.MediumEmail && e.Data["class"] == "config" {
				mailed = true
			}
		}
		if !mailed {
			t.Errorf("no refused mail in %s's log", o)
		}
	}
	for _, want := range []string{"notify.sent", "notify.failed", "notify.panic", "platform.notify_sent"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s entry", want)
		}
	}
}
