package api

import (
	"context"
	"fmt"
	"go/ast"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A test message goes to a server the caller chose: an organisation sends
// testSends of them in testSendsFor, whatever the channel, then is refused
// with 429; another organisation and the box are counted apart, and the
// window passes.
func TestSendTestIsRateLimited(t *testing.T) {
	clock := &testClock{t: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}
	r := newRouteFixture(t, func(c *fixtureConf) { c.Now = clock.Now })
	ctx := context.Background()
	one := r.hook(t, r.o1, "one", false, http.StatusOK)
	two := r.hook(t, r.o1, "two", false, http.StatusOK)
	r.hook(t, r.o2, "one", false, http.StatusOK)
	r.hook(t, org, "boxed", true, http.StatusOK)
	a := adminOf(r.o1)
	for i := range testSends {
		if _, err := r.svc.TestChannel(ctx, a, []string{"one", "two"}[i%2]); err != nil {
			t.Fatalf("test %d: %v", i+1, err)
		}
	}
	for _, name := range []string{"one", "two"} {
		_, err := r.svc.TestChannel(ctx, a, name)
		wantKind(t, "a test past the limit", err, KindRateLimited)
		if code, _ := ErrorStatus(err); code != http.StatusTooManyRequests {
			t.Errorf("status = %d", code)
		}
	}
	if n := one.hits.Load() + two.hits.Load(); n != testSends {
		t.Errorf("%d test messages left, want %d", n, testSends)
	}
	if _, err := r.svc.TestChannel(ctx, adminOf(r.o2), "one"); err != nil {
		t.Errorf("another organisation's test: %v", err)
	}
	if _, err := r.svc.TestBoxChannel(ctx, operatorOf(org), "boxed"); err != nil {
		t.Errorf("the box's test: %v", err)
	}
	clock.Add(testSendsFor)
	if _, err := r.svc.TestChannel(ctx, a, "one"); err != nil {
		t.Errorf("a test after the window: %v", err)
	}
}

// An organisation has maxChannels channels at most, and the box as many of
// its own.
func TestChannelsAreCapped(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	for i := range maxChannels {
		r.hook(t, org, fmt.Sprintf("own-%d", i), false, http.StatusOK)
	}
	req := ChannelRequest{Name: "more", Service: "webhook", URL: "https://hooks.example.net/x"}
	_, err := r.svc.CreateChannel(ctx, adminOf(org), req)
	wantKind(t, "a channel past the cap", err, KindConflict)
	if !strings.Contains(err.Error(), "20 channels") {
		t.Errorf("the refusal = %v", err)
	}
	if _, err := r.svc.CreateBoxChannel(ctx, operatorOf(org), req); err != nil {
		t.Errorf("the box's channel: %v", err)
	}
	if _, err := r.svc.CreateChannel(ctx, adminOf(r.o1), req); err != nil {
		t.Errorf("another organisation's: %v", err)
	}
	if err := r.svc.DeleteChannel(ctx, adminOf(org), "own-0"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.CreateChannel(ctx, adminOf(org), req); err != nil {
		t.Errorf("after removing one: %v", err)
	}
}

// Turning a channel off, by hand or after three failures of its settings,
// drops what waits to go through it, and nothing else: turned on again it
// sends only what is raised from then on.
func TestTurnedOffChannelDropsItsBacklog(t *testing.T) {
	for _, how := range []string{"by hand", "by failures"} {
		t.Run(how, func(t *testing.T) {
			r := newRouteFixture(t, nil)
			ctx := context.Background()
			code := http.StatusServiceUnavailable
			if how == "by failures" {
				code = http.StatusUnauthorized
			}
			h := r.hook(t, r.o1, "hook", false, code)
			r.hook(t, r.o1, "other", false, http.StatusServiceUnavailable)
			r.rule(t, r.o1, "jobs", RuleRequest{Kinds: []string{"job.failed"}, Channels: []string{"hook", "other"}})
			for _, job := range []string{"a", "b", "c", "d", "e"} {
				r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", job))
			}
			r.deliver(t, r.t0)
			if how == "by hand" {
				if err := r.svc.UpdateChannel(ctx, adminOf(r.o1), "hook", ChannelUpdate{Enabled: ptr(false)}); err != nil {
					t.Fatal(err)
				}
			} else if n := h.hits.Load(); n != disableAfter {
				t.Fatalf("%d requests before it was turned off, want %d", n, disableAfter)
			}
			if c := r.channelNamed(t, r.o1, "hook", false); c.Enabled {
				t.Fatalf("the channel is on: %+v", c)
			}
			got := r.pending(t, r.o1)
			if slices.Contains(got, "channel:hook") {
				t.Errorf("waiting to go through the channel that is off: %v", got)
			}
			if n := len(slices.DeleteFunc(slices.Clone(got), func(s string) bool { return s != "channel:other" })); n != 5 {
				t.Errorf("the other channel has %d waiting, want 5: %v", n, got)
			}
			before := h.hits.Load()
			h.code.Store(http.StatusOK)
			if err := r.svc.UpdateChannel(ctx, adminOf(r.o1), "hook", ChannelUpdate{Enabled: ptr(true)}); err != nil {
				t.Fatal(err)
			}
			r.deliver(t, r.t0.Add(time.Hour))
			// notify.channel_disabled was raised while it was off and is
			// about it: it goes elsewhere.
			if n := h.hits.Load(); n != before {
				t.Errorf("turned on again, it sent %d old messages", n-before)
			}
		})
	}
}

// What a person saves while a send runs stays: the send's outcome changes
// only the failures and whether the channel is on, and counts for nothing
// when the settings it used were replaced or the channel was turned off.
func TestSendKeepsWhatWasSavedMeanwhile(t *testing.T) {
	for name, tc := range map[string]struct {
		// prior is the failures counted before the send.
		prior  int
		change func(t *testing.T, r *routeFixture, newURL string)
		check  func(t *testing.T, c store.NotifyChannel)
	}{
		"renamed": {1, func(t *testing.T, r *routeFixture, _ string) {
			if err := r.svc.UpdateChannel(context.Background(), adminOf(r.o1), "hook", ChannelUpdate{Name: ptr("pager")}); err != nil {
				t.Error(err)
			}
		}, func(t *testing.T, c store.NotifyChannel) {
			if c.Name != "pager" || !c.Enabled || c.ConfigFailures != 2 {
				t.Errorf("the channel = %+v; want pager, on, with 2 failures", c)
			}
		}},
		"new URL": {2, func(t *testing.T, r *routeFixture, newURL string) {
			if err := r.svc.UpdateChannel(context.Background(), adminOf(r.o1), "hook", ChannelUpdate{URL: &newURL}); err != nil {
				t.Error(err)
			}
		}, func(t *testing.T, c store.NotifyChannel) {
			if !c.Enabled || c.ConfigFailures != 2 || c.Display != "webhook · hooks.example.net" {
				t.Errorf("the channel = %+v; want on, its new host, the old URL's failure not counted", c)
			}
		}},
		"new secret": {2, func(t *testing.T, r *routeFixture, _ string) {
			if _, err := r.svc.RotateWebhookSecret(context.Background(), adminOf(r.o1), "hook"); err != nil {
				t.Error(err)
			}
		}, func(t *testing.T, c store.NotifyChannel) {
			if !c.Enabled {
				t.Errorf("the channel = %+v; want on", c)
			}
		}},
		"turned off": {2, func(t *testing.T, r *routeFixture, _ string) {
			if err := r.svc.UpdateChannel(context.Background(), adminOf(r.o1), "hook", ChannelUpdate{Enabled: ptr(false)}); err != nil {
				t.Error(err)
			}
		}, func(t *testing.T, c store.NotifyChannel) {
			if c.Enabled || c.DisabledReason != "" {
				t.Errorf("the channel = %+v; want off as the person left it, with no reason of SheerGlass's", c)
			}
		}},
		"removed": {2, func(t *testing.T, r *routeFixture, _ string) {
			r.rule(t, r.o1, "jobs", RuleRequest{Kinds: []string{"job.failed"}, Roles: []string{"owner"}})
			if err := r.svc.DeleteChannel(context.Background(), adminOf(r.o1), "hook"); err != nil {
				t.Error(err)
			}
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRouteFixture(t, nil)
			ctx := context.Background()
			h := r.hook(t, r.o1, "hook", false, http.StatusUnauthorized)
			r.rule(t, r.o1, "jobs", RuleRequest{Kinds: []string{"job.failed"}, Channels: []string{"hook"}})
			sc := allApps(r.st, r.o1)
			c := r.channelNamed(t, r.o1, "hook", false)
			c.ConfigFailures = tc.prior
			if err := sc.PutNotifyChannel(ctx, c); err != nil {
				t.Fatal(err)
			}
			r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "a"))
			r.svc.deliver.beforeSend = func() {
				r.svc.deliver.beforeSend = nil
				tc.change(t, r, "https://hooks.example.net/new")
			}
			r.deliver(t, r.t0)
			if n := h.hits.Load(); n != 1 {
				t.Fatalf("%d requests, want 1", n)
			}
			got, err := channelByID(ctx, sc, c.ID)
			if tc.check == nil {
				if err == nil {
					t.Fatalf("the removed channel is back: %+v", got)
				}
			} else if err != nil {
				t.Fatal(err)
			} else {
				tc.check(t, got)
			}
			for _, e := range r.entries(t, r.o1) {
				if e.Action == "notify.failed" && e.Data["channel"] != "hook" {
					t.Errorf("entry = %+v", e)
				}
			}
			if es := pendingOf(t, r.fixture, r.o1, false, notify.ChannelDisabled); len(es) != 0 {
				t.Errorf("notify.channel_disabled was raised: %+v", es)
			}
		})
	}
}

// A message that went out as the server stopped is stored as sent: it is
// not sent again when the server is back.
func TestSentAsTheServerStopsIsStored(t *testing.T) {
	r := newRouteFixture(t, nil)
	h := r.hook(t, r.o1, "hook", false, http.StatusOK)
	r.rule(t, r.o1, "jobs", RuleRequest{Kinds: []string{"job.failed"}, Channels: []string{"hook"}})
	r.svc.raise(context.Background(), nil, r.event(notify.JobFailed, "o1/a1", "a"))
	r.route(t, r.t0)
	sc := allApps(r.st, r.o1)
	ds, err := sc.DueDeliveries(context.Background(), r.t0, false, 10)
	if err != nil || len(ds) != 1 {
		t.Fatalf("due = %v, %v", ds, err)
	}
	se, err := sc.NotifyEvent(context.Background(), ds[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	to := &sentTo{channel: r.channelNamed(t, r.o1, "hook", false)}
	if err := r.svc.settle(ctx, sc, r.o1, eventOf(r.o1, se), ds[0], to, notify.Outcome{OK: true, Status: 200}, r.t0); err != nil {
		t.Errorf("settle: %v", err)
	}
	r.deliver(t, r.t0.Add(time.Hour))
	if n := h.hits.Load(); n != 0 {
		t.Errorf("sent again %d times", n)
	}
}

// What a provider or mail server said (Outcome.Detail) is read where Send
// test shows it, where a delivery's row stores it and where the log takes
// it: never for another answer, event or audit entry.
func TestOutcomeDetailStaysWhereItIsShown(t *testing.T) {
	p := mustCheckAPI(t, "")
	allowed := map[string]string{
		"testChannel":         "Send test's answer, to whoever set the channel up",
		"settle":              "the delivery's stored row",
		"SetAccountEmail":     "the log, beside a general answer",
		"mailPasswordChanged": "the log only: the change's answer says nothing of the mail",
	}
	seen := map[string]bool{}
	for obj, fd := range p.funcs {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Detail" || !strings.HasSuffix(strings.TrimPrefix(p.info.TypeOf(sel.X).String(), "*"), "internal/notify.Outcome") {
				return true
			}
			seen[obj.Name()] = true
			if allowed[obj.Name()] == "" {
				t.Errorf("%s reads what the server said in %s: it reaches only Send test, the stored row and the log", p.at(sel), obj.Name())
			}
			return true
		})
	}
	for name := range allowed {
		if !seen[name] {
			t.Errorf("%s no longer reads Detail: take it off the list", name)
		}
	}
}
