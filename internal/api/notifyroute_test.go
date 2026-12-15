package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// routeFixture is two organisations, o1 and o2, each with apps a1 and a2
// and an owner, an admin and a deployer at organisation scope, beside the
// fixture's default organisation (the box's).
type routeFixture struct {
	*fixture
	svc    *Service
	o1, o2 string
	apps   map[string]store.App     // "o1/a1" ...
	people map[string]store.Account // "o1-owner" ...
	t0     time.Time                // the tests' start time
	hooks  map[string]*hookServer   // by name
}

// hookServer is a webhook receiver answering code, counting requests.
type hookServer struct {
	*httptest.Server
	hits atomic.Int32
	code atomic.Int32
	last atomic.Value // the last body
}

func newHookServer(t *testing.T, code int) *hookServer {
	t.Helper()
	h := &hookServer{}
	h.code.Store(int32(code))
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.last.Store(string(b))
		h.hits.Add(1)
		w.WriteHeader(int(h.code.Load()))
	}))
	t.Cleanup(h.Close)
	return h
}

func newRouteFixture(t *testing.T, opt func(*fixtureConf)) *routeFixture {
	t.Helper()
	f := notifyFixture(t, func(c *fixtureConf) {
		c.Settings["notify.allowed_private_hosts"] = []string{"127.0.0.1"}
		if opt != nil {
			opt(c)
		}
	})
	ctx := context.Background()
	r := &routeFixture{fixture: f, svc: f.srv.Service(), apps: map[string]store.App{}, people: map[string]store.Account{},
		t0: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC), hooks: map[string]*hookServer{}}
	for _, slug := range []string{"o1", "o2"} {
		o, err := f.st.CreateOrg(ctx, slug, "Org "+slug)
		if err != nil {
			t.Fatal(err)
		}
		if slug == "o1" {
			r.o1 = o.ID
		} else {
			r.o2 = o.ID
		}
		for _, app := range []string{"a1", "a2"} {
			a, err := allApps(f.st, o.ID).EnsureApp(ctx, app)
			if err != nil {
				t.Fatal(err)
			}
			r.apps[slug+"/"+app] = a
		}
		for _, role := range []Role{RoleOwner, RoleAdmin, RoleDeployer} {
			name := slug + "-" + string(role)
			r.people[name] = putMember(t, f.st, o.ID, name, role, false)
		}
	}
	return r
}

// orgID is the id of slug ("o1", "o2").
func (r *routeFixture) orgID(slug string) string {
	if slug == "o1" {
		return r.o1
	}
	return r.o2
}

// event is an event of app ("o1/a1"), or of organisation slug ("o1").
func (r *routeFixture) event(kind notify.Kind, where, subject string) notify.Event {
	slug, app, _ := strings.Cut(where, "/")
	e := notify.Event{Kind: kind, Org: r.orgID(slug), Subject: subject, Node: "n1", NodeName: "box"}
	if app != "" {
		a := r.apps[where]
		e.AppID, e.App = a.ID, a.Name
	}
	return e
}

// route routes every organisation's pending events at now, without
// delivering them.
func (r *routeFixture) route(t *testing.T, now time.Time) {
	t.Helper()
	ctx := context.Background()
	lanes, err := r.svc.lanes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.svc.routeAll(ctx, lanes, now, r.svc.waitClock().Now().Add(passMax)); err != nil {
		t.Fatalf("route: %v", err)
	}
}

// deliver runs one pass of the worker at now.
func (r *routeFixture) deliver(t *testing.T, now time.Time) {
	t.Helper()
	if err := r.svc.NotifyDeliver(context.Background(), now); err != nil {
		t.Fatalf("NotifyDeliver at %v: %v", now.Sub(r.t0), err)
	}
}

// inbox is the kinds of account's member inbox in org (box: its box
// rows), oldest first.
func (r *routeFixture) inbox(t *testing.T, org, account string, box bool) []string {
	t.Helper()
	es, err := allApps(r.st, org).Inbox(context.Background(), account, store.InboxFilter{BoxOnly: box})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(es) - 1; i >= 0; i-- {
		out = append(out, es[i].Event.Kind+":"+es[i].Event.Subject)
	}
	return out
}

// pending is org's pending deliveries, as "<medium>:<account or channel name>".
func (r *routeFixture) pending(t *testing.T, org string) []string {
	t.Helper()
	ctx := context.Background()
	sc := allApps(r.st, org)
	ds, err := sc.DueDeliveries(ctx, time.Unix(0, 1<<62), false, 1000)
	if err != nil {
		t.Fatal(err)
	}
	box, err := sc.DueDeliveries(ctx, time.Unix(0, 1<<62), true, 1000)
	if err != nil {
		t.Fatal(err)
	}
	ds = append(ds, box...)
	var out []string
	for _, d := range ds {
		who := d.AccountID
		if d.Medium == store.MediumChannel {
			c, err := channelByID(ctx, sc, d.ChannelID)
			if err != nil {
				t.Fatal(err)
			}
			who = c.Name
		} else {
			for n, p := range r.people {
				if p.ID == d.AccountID {
					who = n
				}
			}
		}
		out = append(out, d.Medium+":"+who)
	}
	return out
}

// verify gives account a verified address.
func (r *routeFixture) verify(t *testing.T, a store.Account, email string) {
	t.Helper()
	ctx := context.Background()
	if err := r.st.SetAccountEmail(ctx, a.ID, email); err != nil {
		t.Fatal(err)
	}
	if err := r.st.MarkEmailVerified(ctx, a.ID, r.t0); err != nil {
		t.Fatal(err)
	}
}

// hook adds a webhook channel name to org (box: to the box) that posts to
// a new receiver answering code.
func (r *routeFixture) hook(t *testing.T, org, name string, box bool, code int) *hookServer {
	t.Helper()
	h := newHookServer(t, code)
	req := ChannelRequest{Name: name, Service: "webhook", URL: h.URL + "/in/p4th-t0ken-" + name}
	var err error
	if box {
		_, err = r.svc.CreateBoxChannel(context.Background(), operatorOf(org), req)
	} else {
		_, err = r.svc.CreateChannel(context.Background(), adminOf(org), req)
	}
	if err != nil {
		t.Fatal(err)
	}
	r.hooks[name] = h
	return h
}

// rule saves a rule of org.
func (r *routeFixture) rule(t *testing.T, org, name string, req RuleRequest) {
	t.Helper()
	if _, err := r.svc.SaveRule(context.Background(), adminOf(org), name, req); err != nil {
		t.Fatal(err)
	}
}

func eq(a, b []string) bool { return strings.Join(a, "|") == strings.Join(b, "|") }

// Under the default rules, service.down (critical) reaches o1's owner and
// admin, not its deployer; its recovery (an info event, matched on the
// severity it clears) reaches the same two; a recovery with no alert
// before it reaches nobody.
func TestRecoveryReachesWhoGotTheAlert(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	owner, admin, dep := r.people["o1-owner"].ID, r.people["o1-admin"].ID, r.people["o1-deployer"].ID
	r.svc.raise(ctx, nil, r.event(notify.ServiceDown, "o1/a1", "web"))
	r.route(t, r.t0)
	for who, id := range map[string]string{"owner": owner, "admin": admin} {
		if got := r.inbox(t, r.o1, id, false); !eq(got, []string{"service.down:web"}) {
			t.Errorf("%s's inbox after the alert = %v", who, got)
		}
	}
	if got := r.inbox(t, r.o1, dep, false); len(got) != 0 {
		t.Errorf("the deployer's inbox = %v", got)
	}

	r.svc.raise(ctx, nil, r.event(notify.ServiceRecovered, "o1/a1", "web"))
	r.route(t, r.t0.Add(3*time.Minute))
	for who, id := range map[string]string{"owner": owner, "admin": admin} {
		if got := r.inbox(t, r.o1, id, false); !eq(got, []string{"service.down:web", "service.recovered:web"}) {
			t.Errorf("%s's inbox after the recovery = %v", who, got)
		}
	}
	if got := r.inbox(t, r.o1, dep, false); len(got) != 0 {
		t.Errorf("the deployer's inbox = %v", got)
	}

	// No alert was sent for api: its recovery goes nowhere.
	r.svc.raise(ctx, nil, r.event(notify.ServiceRecovered, "o1/a1", "api"))
	r.route(t, r.t0.Add(4*time.Minute))
	for _, id := range []string{owner, admin, dep} {
		if got := r.inbox(t, r.o1, id, false); slices.Contains(got, "service.recovered:api") {
			t.Errorf("a recovery with no alert reached %s: %v", id, got)
		}
	}
	// A second recovery of web, its incident closed, goes nowhere either.
	r.svc.raise(ctx, nil, r.event(notify.ServiceRecovered, "o1/a1", "web"))
	r.route(t, r.t0.Add(5*time.Minute))
	if got := r.inbox(t, r.o1, owner, false); len(got) != 2 {
		t.Errorf("the owner's inbox after a second recovery = %v", got)
	}
}

// An admin bound on a1 alone, under a rule to admins, gets a1's events
// only: not a2's, and no organisation event (node.down), which needs an
// organisation binding.
func TestAppScopedMemberGetsOnlyItsAppEvents(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	ada, err := r.st.CreateAccount(ctx, "ada", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(r.st, r.o1).SetBindings(ctx, ada.ID, []store.RoleBinding{
		{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: r.apps["o1/a1"].ID}}); err != nil {
		t.Fatal(err)
	}
	r.rule(t, r.o1, "admins", RuleRequest{Roles: []string{"admin"}})
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a2", ""))
	r.svc.raise(ctx, nil, r.event(notify.NodeDown, "o1", ""))
	r.route(t, r.t0)
	got, err := allApps(r.st, r.o1).Inbox(ctx, ada.ID, store.InboxFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Event.AppID != r.apps["o1/a1"].ID || got[0].Event.Kind != string(notify.DeployFailed) {
		t.Errorf("ada's inbox = %s", toJSON(t, got))
	}
	// The organisation's admin gets all three.
	if got := r.inbox(t, r.o1, r.people["o1-admin"].ID, false); len(got) != 3 {
		t.Errorf("the organisation admin's inbox = %v", got)
	}
}

// An event of o1 reaches nothing of o2: no inbox row of its members, no
// delivery, no request to its channel; o1's own channel gets it.
func TestOtherOrgNeverHears(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	h1 := r.hook(t, r.o1, "one", false, http.StatusOK)
	h2 := r.hook(t, r.o2, "two", false, http.StatusOK)
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"one"}, Roles: []string{"owner", "admin", "deployer"}})
	r.rule(t, r.o2, "all", RuleRequest{Channels: []string{"two"}, Roles: []string{"owner", "admin", "deployer"}})
	for _, p := range r.people {
		r.verify(t, p, p.Name+"@example.net")
	}
	r.svc.raise(ctx, nil, r.event(notify.ServiceDown, "o1/a1", "web"))
	r.svc.raise(ctx, nil, r.event(notify.NodeDown, "o1", ""))
	r.route(t, r.t0)
	if got := r.pending(t, r.o2); len(got) != 0 {
		t.Errorf("o2's deliveries = %v", got)
	}
	r.deliver(t, r.t0)
	for name, p := range r.people {
		for _, o := range []string{r.o1, r.o2} {
			got := r.inbox(t, o, p.ID, false)
			if strings.HasPrefix(name, "o2-") && len(got) != 0 {
				t.Errorf("%s's inbox in %s = %v", name, o, got)
			}
			if strings.HasPrefix(name, "o1-") && o == r.o1 && len(got) != 2 {
				t.Errorf("%s's inbox = %v, want both events", name, got)
			}
		}
	}
	if n := h2.hits.Load(); n != 0 {
		t.Errorf("o2's channel got %d requests", n)
	}
	if n := h1.hits.Load(); n != 2 {
		t.Errorf("o1's channel got %d requests, want 2", n)
	}
}

// A box event reaches every operator with a confirmed authenticator,
// whether or not they belong to the default organisation, and the box's
// channels; not a default-organisation owner without the flag, and no
// organisation's channel.
func TestBoxEventsOnlyOperators(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	op, err := r.st.CreateAccount(ctx, "op", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.SetAccountTOTP(ctx, op.ID, totpConfirmed); err != nil {
		t.Fatal(err)
	}
	unconfirmed, err := r.st.CreateAccount(ctx, "op2", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	olga := putMember(t, r.st, org, "olga", RoleOwner, false)
	box := r.hook(t, org, "pager", true, http.StatusOK)
	dflt := r.hook(t, org, "ops", false, http.StatusOK)
	one := r.hook(t, r.o1, "one", false, http.StatusOK)
	r.rule(t, org, "all", RuleRequest{Channels: []string{"ops"}, Roles: []string{"owner", "admin"}})
	r.rule(t, r.o1, "all", RuleRequest{Channels: []string{"one"}, Roles: []string{"owner", "admin"}})

	r.svc.raise(ctx, nil, notify.Event{Kind: notify.DiskLow, Box: true, Node: "n1", NodeName: "box", Subject: "/", Percent: 90})
	r.deliver(t, r.t0)
	if got := r.inbox(t, org, op.ID, true); !eq(got, []string{"disk.low:/"}) {
		t.Errorf("the operator's box inbox = %v", got)
	}
	for who, id := range map[string]string{"olga": olga.ID, "unconfirmed operator": unconfirmed.ID} {
		if got := append(r.inbox(t, org, id, true), r.inbox(t, org, id, false)...); len(got) != 0 {
			t.Errorf("%s's inbox = %v", who, got)
		}
	}
	if got := r.inbox(t, org, op.ID, false); len(got) != 0 {
		t.Errorf("the operator's member inbox = %v", got)
	}
	if n := box.hits.Load(); n != 1 {
		t.Errorf("the box channel got %d requests, want 1", n)
	}
	if a, b := dflt.hits.Load(), one.hits.Load(); a != 0 || b != 0 {
		t.Errorf("organisations' channels got %d and %d requests", a, b)
	}
	if body, _ := box.last.Load().(string); !strings.Contains(body, `"org":""`) || !strings.Contains(body, "disk.low") {
		t.Errorf("the box channel's body = %s", body)
	}
}

// Two service.down events of one key 5 minutes apart: the first is put in
// the inbox and queued, the second is suppressed.
func TestDedupWindow(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	r.hook(t, r.o1, "one", false, http.StatusOK)
	r.rule(t, r.o1, "crit", RuleRequest{Severities: []string{"critical"}, Channels: []string{"one"}})
	r.verify(t, r.people["o1-owner"], "owner@example.net")
	sc := allApps(r.st, r.o1)
	raise := func() string {
		r.svc.raise(ctx, nil, r.event(notify.ServiceDown, "o1/a1", "web"))
		evs, err := sc.PendingNotifyEvents(ctx, false, 10)
		if err != nil || len(evs) != 1 {
			t.Fatalf("pending = %v, %v", evs, err)
		}
		return evs[0].ID
	}
	first := raise()
	r.route(t, r.t0)
	if got := r.pending(t, r.o1); !eq(got, []string{"email:o1-owner", "channel:one"}) && !eq(got, []string{"channel:one", "email:o1-owner"}) {
		t.Errorf("deliveries of the first = %v", got)
	}
	second := raise()
	r.route(t, r.t0.Add(5*time.Minute))
	if got := r.pending(t, r.o1); len(got) != 2 {
		t.Errorf("deliveries after the second = %v", got)
	}
	if got := r.inbox(t, r.o1, r.people["o1-owner"].ID, false); len(got) != 1 {
		t.Errorf("the owner's inbox = %v", got)
	}
	for id, want := range map[string]string{first: store.EventRouted, second: store.EventSuppressed} {
		e, err := sc.NotifyEvent(ctx, id)
		if err != nil || e.State != want {
			t.Errorf("event %s = %s, %v; want %s", id, e.State, err, want)
		}
	}
}

// A person who muted app a1 still gets a critical a1 event in the inbox,
// but no email; a verified, unmuted peer gets the email; an unverified
// admin gets the inbox row only.
func TestMuteSkipsEmailNotInbox(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	owner, admin := r.people["o1-owner"], r.people["o1-admin"]
	unverified := putMember(t, r.st, r.o1, "o1-admin2", RoleAdmin, false)
	r.people["o1-admin2"] = unverified
	r.verify(t, owner, "owner@example.net")
	r.verify(t, admin, "admin@example.net")
	if err := allApps(r.st, r.o1).PutNotifyMute(ctx, store.NotifyMute{ID: "m1", AccountID: owner.ID,
		AppID: r.apps["o1/a1"].ID, CreatedAt: r.t0}); err != nil {
		t.Fatal(err)
	}
	// A mute that ended mutes nothing.
	if err := allApps(r.st, r.o1).PutNotifyMute(ctx, store.NotifyMute{ID: "m2", AccountID: admin.ID,
		Until: r.t0.Add(-time.Minute), CreatedAt: r.t0.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", ""))
	r.route(t, r.t0)
	for _, p := range []store.Account{owner, admin, unverified} {
		if got := r.inbox(t, r.o1, p.ID, false); !eq(got, []string{"deploy.failed:"}) {
			t.Errorf("%s's inbox = %v", p.Name, got)
		}
	}
	if got := r.pending(t, r.o1); !eq(got, []string{"email:o1-admin"}) {
		t.Errorf("deliveries = %v, want the admin's email alone", got)
	}
	// a2 is not muted: the owner's mail goes.
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a2", ""))
	r.route(t, r.t0)
	if got := r.pending(t, r.o1); len(got) != 3 {
		t.Errorf("deliveries after a2's event = %v", got)
	}
}
