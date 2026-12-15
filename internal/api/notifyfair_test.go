package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// While o1 has 60 deliveries due to a receiver that takes 10 s each (on
// the worker's clock), o2's delivery and the box's are sent in the same
// pass, and the pass stops at its bound; the next pass goes on with o1's.
func TestDeliveryFairAcrossOrgs(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	clk := clock.NewFake(r.t0)
	r.svc.clk = clk
	var slowHits atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.Copy(io.Discard, req.Body)
		slowHits.Add(1)
		clk.Advance(10 * time.Second)
	}))
	t.Cleanup(slow.Close)
	if _, err := r.svc.CreateChannel(ctx, adminOf(r.o1), ChannelRequest{Name: "slow", Service: "webhook", URL: slow.URL + "/in"}); err != nil {
		t.Fatal(err)
	}
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"slow"}})
	two := r.hook(t, r.o2, "two", false, http.StatusOK)
	r.rule(t, r.o2, "all", RuleRequest{Channels: []string{"two"}})
	pager := r.hook(t, org, "pager", true, http.StatusOK)
	for i := range 60 {
		r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "job"+strconv.Itoa(i)))
	}
	r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o2/a1", "nightly"))
	r.svc.raise(ctx, nil, notify.Event{Kind: notify.DiskLow, Node: "n1", NodeName: "box", Subject: "/", Percent: 90})

	r.deliver(t, r.t0)
	if a, b := two.hits.Load(), pager.hits.Load(); a != 1 || b != 1 {
		t.Errorf("first pass: o2's channel got %d, the box's %d; want 1 each", a, b)
	}
	first := slowHits.Load()
	if first == 0 || first >= 20 {
		t.Errorf("first pass sent %d of o1's 60: want some, bounded by the pass's time", first)
	}
	r.deliver(t, r.t0.Add(time.Second))
	if n := slowHits.Load(); n <= first {
		t.Errorf("the next pass sent none of o1's (%d after %d)", n, first)
	}
}

// An event whose routing panics does not stop the pass: the events beside
// it are routed, it is tried again after a wait, and after routeMaxTries
// it is marked failed.
func TestRoutePanicMarkedFailed(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	r.svc.deliver.beforeRoute = func(e store.NotifyEvent) error {
		if e.Subject == "poison" {
			panic("boom")
		}
		return nil
	}
	r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "poison"))
	r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "fine"))
	sc := allApps(r.st, r.o1)
	pending, err := sc.PendingNotifyEvents(ctx, false, 10)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending = %v, %v", pending, err)
	}
	poison := pending[0].ID
	if pending[0].Subject != "poison" {
		poison = pending[1].ID
	}
	now := r.t0
	for i := 1; i <= routeMaxTries; i++ {
		if err := r.svc.NotifyDeliver(ctx, now); err == nil || strings.Contains(err.Error(), "boom") {
			t.Fatalf("pass %d: err = %v, want a failure that does not quote the panic", i, err)
		}
		// Before its wait is over it is not tried.
		if i < routeMaxTries {
			if err := r.svc.NotifyDeliver(ctx, now.Add(retryDelay(i)-time.Second)); err != nil {
				t.Fatalf("pass %d tried the event before its wait: %v", i, err)
			}
		}
		now = now.Add(retryDelay(i))
	}
	if e, err := sc.NotifyEvent(ctx, poison); err != nil || e.State != store.EventFailed {
		t.Errorf("the poison event = %s, %v; want failed", e.State, err)
	}
	if got := r.inbox(t, r.o1, r.people["o1-owner"].ID, false); len(got) != 1 || got[0] != "job.failed:fine" {
		t.Errorf("the owner's inbox = %v", got)
	}
	if err := r.svc.NotifyDeliver(ctx, now.Add(time.Hour)); err != nil {
		t.Errorf("a pass after the event failed: %v", err)
	}
}

// A panic in the pass outside any send or event's routing ends the pass
// with an error and one platform audit entry, and the next pass runs.
func TestPassPanicRecovered(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	r.svc.deliver.passHook = func() { panic("kaboom") }
	if err := r.svc.NotifyDeliver(ctx, r.t0); err == nil || strings.Contains(err.Error(), "kaboom") {
		t.Fatalf("a panicking pass answered %v", err)
	}
	n := 0
	for _, e := range r.entries(t, platformOrg) {
		if e.Action == "platform.notify_panic" && e.Data["where"] == "pass" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d pass panic entries, want 1", n)
	}
	r.svc.deliver.passHook = nil
	if err := r.svc.NotifyDeliver(ctx, r.t0.Add(time.Minute)); err != nil {
		t.Errorf("the next pass: %v", err)
	}
}

// Only consecutive configuration failures turn a channel off: 401, 503,
// 401, 401 leaves it on, with two failures counted.
func TestTransientResetsConfigFailures(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	h := r.hook(t, r.o1, "hook", false, http.StatusUnauthorized)
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"hook"}})
	r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "x"))
	at := r.t0
	for i, code := range []int{401, 503, 401, 401} {
		h.code.Store(int32(code))
		r.deliver(t, at)
		at = at.Add(retryDelay(i + 1))
	}
	if n := h.hits.Load(); n != 4 {
		t.Fatalf("%d attempts, want 4", n)
	}
	if c := r.channelNamed(t, r.o1, "hook", false); !c.Enabled || c.ConfigFailures != 2 {
		t.Errorf("the channel = %+v; want on, with 2 failures", c)
	}
}

// A box kind is the box's whatever its raiser said, and a box event's
// throttle state is apart from the default organisation's own: a box
// channel and an organisation channel of one name, both turned off within
// a minute, are both heard of.
func TestBoxKindsAndKeysApart(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	r.svc.raise(ctx, nil, notify.Event{Kind: notify.DiskLow, Org: r.o1, Node: "n1", Subject: "/", Percent: 90})
	if evs, err := allApps(r.st, r.o1).PendingNotifyEvents(ctx, false, 10); err != nil || len(evs) != 0 {
		t.Errorf("o1's outbox = %v, %v; a box kind went to an organisation", evs, err)
	}
	if evs, err := allApps(r.st, org).PendingNotifyEvents(ctx, true, 10); err != nil || len(evs) != 1 {
		t.Errorf("the box's outbox = %v, %v", evs, err)
	}
	r.svc.raise(ctx, nil, notify.Event{Kind: notify.ChannelDisabled, Org: org, Box: true, Subject: "ops"})
	r.svc.raise(ctx, nil, notify.Event{Kind: notify.ChannelDisabled, Org: org, Subject: "ops"})
	r.route(t, r.t0)
	sc := allApps(r.st, org)
	for _, k := range []string{"notify.channel_disabled///ops", "box/notify.channel_disabled///ops"} {
		if st, ok, err := sc.NotifyStateOf(ctx, k); err != nil || !ok || st.LastSentAt.IsZero() {
			t.Errorf("state %s = %+v, %v, %v; want sent", k, st, ok, err)
		}
	}
}

// A pending email is checked again at its send: a member removed since
// the event was routed is not mailed; one who stays is.
func TestPendingMailRecheckedForAccess(t *testing.T) {
	r := newRouteFixture(t, func(c *fixtureConf) {
		c.NotifyResolver = hostsResolver{"mail.example.net": "127.0.0.1"}
		c.Settings["smtp.host"] = "mail.example.net"
		c.Settings["smtp.from"] = "sheerglass@example.net"
	})
	ctx := context.Background()
	owner, admin := r.people["o1-owner"], r.people["o1-admin"]
	r.verify(t, owner, "owner@example.net")
	r.verify(t, admin, "admin@example.net")
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	r.route(t, r.t0)
	if got := r.pending(t, r.o1); len(got) != 2 {
		t.Fatalf("pending = %v", got)
	}
	if err := allApps(r.st, r.o1).RemoveMember(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	r.deliver(t, r.t0)
	mailed := 0
	for _, e := range r.entries(t, r.o1) {
		if e.Action == "notify.failed" && e.Data["medium"] == store.MediumEmail {
			mailed++
		}
	}
	if mailed != 1 {
		t.Errorf("%d mails tried, want the owner's alone", mailed)
	}
	if got := r.pending(t, r.o1); len(got) != 1 || got[0] != "email:o1-owner" {
		t.Errorf("pending after the pass = %v, want the owner's retry alone", got)
	}
}

// Only an event's own failures count towards its routing tries: ten
// passes on a busy database, or a cancelled one, leave it pending and
// uncounted, and it is routed once the database answers.
func TestRouteTransientNotCounted(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "x"))
	transient := []error{
		errors.New("database is locked (5) (SQLITE_BUSY)"),
		fmt.Errorf("store: notify state: %w", context.Canceled),
		sql.ErrConnDone,
	}
	i := 0
	r.svc.deliver.beforeRoute = func(store.NotifyEvent) error {
		i++
		return transient[i%len(transient)]
	}
	for pass := range 10 {
		if err := r.svc.NotifyDeliver(ctx, r.t0.Add(time.Duration(pass)*time.Hour)); err == nil {
			t.Fatalf("pass %d: no error from a busy database", pass)
		}
	}
	if i != 10 {
		t.Errorf("the event was tried %d times in 10 passes, want every pass", i)
	}
	if n := r.svc.deliver.waiting(); n != 0 {
		t.Errorf("%d events counted as failing", n)
	}
	evs, err := allApps(r.st, r.o1).PendingNotifyEvents(ctx, false, 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("pending after 10 busy passes = %v, %v", evs, err)
	}
	r.svc.deliver.beforeRoute = nil
	r.deliver(t, r.t0.Add(11*time.Hour))
	if e, err := allApps(r.st, r.o1).NotifyEvent(ctx, evs[0].ID); err != nil || e.State != store.EventRouted {
		t.Errorf("the event = %s, %v; want routed", e.State, err)
	}
}

// An event waiting to be routed again that leaves the pending set some
// other way is forgotten, so the count of waiting events stays true.
func TestRetryForgetsEventsNoLongerPending(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "x"))
	r.svc.deliver.beforeRoute = func(store.NotifyEvent) error { return errors.New("a stored rule does not parse") }
	if err := r.svc.NotifyDeliver(ctx, r.t0); err == nil {
		t.Fatal("no error")
	}
	if n := r.svc.deliver.waiting(); n != 1 {
		t.Fatalf("waiting = %d, want 1", n)
	}
	sc := allApps(r.st, r.o1)
	evs, err := sc.PendingNotifyEvents(ctx, false, 10)
	if err != nil || len(evs) != 1 {
		t.Fatal(evs, err)
	}
	if err := sc.SetNotifyEventState(ctx, evs[0].ID, store.EventSuppressed); err != nil {
		t.Fatal(err)
	}
	r.deliver(t, r.t0.Add(time.Second))
	if n := r.svc.deliver.waiting(); n != 0 {
		t.Errorf("waiting = %d after the event left the pending set, want 0", n)
	}
}
