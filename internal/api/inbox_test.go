package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// personActor is account's actor in org, its access read from the store
// now, as each request reads it.
func personActor(t *testing.T, svc *Service, org string, acc store.Account) Actor {
	t.Helper()
	p, err := svc.loadAccess(context.Background(), org, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	return Actor{Org: org, Name: acc.Name, Account: acc.ID, Access: p, Source: audit.SourceCLI, Operator: acc.Operator}
}

// inboxRow puts an event of org (app: its id, "" for the organisation's
// own) in account's inbox, as the router writes it.
func inboxRow(t *testing.T, st *store.Store, org, account string, e store.NotifyEvent) {
	t.Helper()
	ctx := context.Background()
	if e.Kind == "" {
		e.Kind, e.Severity = string(notify.DeployFailed), string(notify.Critical)
	}
	e.DedupKey, e.Title = e.ID, "title of "+e.ID
	if e.At.IsZero() {
		e.At = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	}
	sc := allApps(st, org)
	if err := sc.PutNotifyEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := sc.AddInbox(ctx, account, e); err != nil {
		t.Fatal(err)
	}
}

// inboxIDs is the ids of ns, in order.
func inboxIDs(ns []Notification) []string {
	out := []string{}
	for _, n := range ns {
		out = append(out, n.ID)
	}
	return out
}

// A member who loses an app no longer sees its alerts, read or unread,
// and never sees an organisation-wide event without organisation access.
func TestInboxHidesAppsOutOfReach(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	mia, err := r.st.CreateAccount(ctx, "mia", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(r.st, r.o1).SetMember(ctx, mia.ID, string(RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}
	if err := allApps(r.st, r.o1).SetBindings(ctx, mia.ID, []store.RoleBinding{
		{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: r.apps["o1/a1"].ID},
		{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: r.apps["o1/a2"].ID}}); err != nil {
		t.Fatal(err)
	}
	// The default rules send critical alerts to admins: on a1, on a2, and
	// the organisation's own (which mia, an admin on apps, never gets).
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a1", "web"))
	r.svc.raise(ctx, nil, r.event(notify.DeployFailed, "o1/a2", "web"))
	r.svc.raise(ctx, nil, r.event(notify.NodeDown, "o1", ""))
	r.route(t, r.t0)
	// A row of the organisation's own event, written for mia by hand (as
	// if she had held organisation access then): hidden from her now.
	inboxRow(t, r.st, r.o1, mia.ID, store.NotifyEvent{ID: "org-own"})

	apps := func(ns []Notification) []string {
		var out []string
		for _, n := range ns {
			out = append(out, n.App)
		}
		slices.Sort(out)
		return out
	}
	a := personActor(t, r.svc, r.o1, mia)
	ns, err := r.svc.Inbox(ctx, a, InboxQuery{})
	if err != nil || !slices.Equal(apps(ns), []string{"a1", "a2"}) {
		t.Fatalf("mia's inbox = %s, %v; want a1's and a2's", toJSON(t, ns), err)
	}
	if n, err := r.svc.UnreadCount(ctx, a); err != nil || n != 2 {
		t.Errorf("mia's unread = %d, %v; want 2", n, err)
	}
	owner := personActor(t, r.svc, r.o1, r.people["o1-owner"])
	if _, err := r.svc.RemoveMemberAccess(ctx, owner, "mia", "a2"); err != nil {
		t.Fatal(err)
	}
	a = personActor(t, r.svc, r.o1, mia)
	ns, err = r.svc.Inbox(ctx, a, InboxQuery{})
	if err != nil || !slices.Equal(apps(ns), []string{"a1"}) {
		t.Errorf("mia's inbox after losing a2 = %s, %v; want a1's alone", toJSON(t, ns), err)
	}
	if n, err := r.svc.UnreadCount(ctx, a); err != nil || n != 1 {
		t.Errorf("mia's unread after losing a2 = %d, %v; want 1", n, err)
	}
	// a2 answers as an app that does not exist, whatever its name.
	_, errY := r.svc.Inbox(ctx, a, InboxQuery{App: "a2"})
	_, errU := r.svc.Inbox(ctx, a, InboxQuery{App: "nosuch"})
	if kindOf(errY) != KindNotFound || errY.Error() != strings.ReplaceAll(errU.Error(), "nosuch", "a2") {
		t.Errorf("Inbox(app a2) = %v, want as for an unknown app (%v)", errY, errU)
	}
	// Marking all read marks only what mia reads: a2's row stays unread,
	// and shows again, unread, if she gets a2 back.
	if err := r.svc.MarkRead(ctx, a, MarkReadRequest{All: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := allApps(r.st, r.o1).UnreadCount(ctx, mia.ID, false); err != nil || n != 2 {
		t.Errorf("mia's unread rows in the store = %d, %v; want 2 (a2's and the organisation's, unseen)", n, err)
	}
}

// A person reads every organisation they belong to; their agent, its
// grant's alone; an integration token has no inbox.
func TestInboxAcrossOrgs(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	pia := putMember(t, r.st, r.o1, "pia", RoleOwner, false)
	if err := allApps(r.st, r.o2).SetMember(ctx, pia.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	inboxRow(t, r.st, r.o1, pia.ID, store.NotifyEvent{ID: "e-o1", AppID: r.apps["o1/a1"].ID, App: "a1", At: t0})
	inboxRow(t, r.st, r.o2, pia.ID, store.NotifyEvent{ID: "e-o2", AppID: r.apps["o2/a1"].ID, App: "a1", At: t0.Add(time.Minute)})
	inboxRow(t, r.st, r.o2, pia.ID, store.NotifyEvent{ID: "e-o2-org", At: t0.Add(2 * time.Minute)})

	get := func(tok, query string) (int, []Notification, string) {
		t.Helper()
		code, _, b := r.call(t, tok, "GET", "/v1/notifications"+query, "", nil)
		var ns []Notification
		if code == http.StatusOK {
			if err := json.Unmarshal([]byte(b), &ns); err != nil {
				t.Fatal(err)
			}
		}
		return code, ns, b
	}
	personal := putToken(t, r.st, r.o1, pia.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	code, ns, b := get(personal, "")
	if code != http.StatusOK || !slices.Equal(inboxIDs(ns), []string{"e-o2-org", "e-o2", "e-o1"}) {
		t.Fatalf("pia's inbox = %d %s; want both organisations', newest first", code, b)
	}
	for _, n := range ns {
		want := map[string]string{"e-o1": "o1", "e-o2": "o2", "e-o2-org": "o2"}[n.ID]
		if n.Org != want || n.OrgName != "Org "+want || n.Box {
			t.Errorf("%s: org %q (%q), box %v; want %s", n.ID, n.Org, n.OrgName, n.Box, want)
		}
	}
	if code, ns, b := get(personal, "?org=o2&app=a1"); code != http.StatusOK || !slices.Equal(inboxIDs(ns), []string{"e-o2"}) {
		t.Errorf("?org=o2&app=a1 = %d %s", code, b)
	}
	if code, ns, b := get(personal, "?limit=1"); code != http.StatusOK || !slices.Equal(inboxIDs(ns), []string{"e-o2-org"}) {
		t.Errorf("?limit=1 = %d %s", code, b)
	}
	if code, ns, b := get(personal, "?before="+t0.Add(time.Minute).Format(time.RFC3339)); code != http.StatusOK || !slices.Equal(inboxIDs(ns), []string{"e-o1"}) {
		t.Errorf("?before = %d %s", code, b)
	}
	if code, _, b := get(personal, "?app=nosuch"); code != http.StatusNotFound {
		t.Errorf("?app=nosuch = %d %s, want 404", code, b)
	}
	if code, _, b := r.call(t, personal, "GET", "/v1/notifications/unread", "", nil); code != http.StatusOK || !strings.Contains(b, `"unread":3`) {
		t.Errorf("unread = %d %s, want 3", code, b)
	}

	// pia's agent, granted on o1: o1's rows alone.
	agent := putAgent(t, r.st, r.o1, pia.ID, []string{"read"}, time.Time{})
	if code, ns, b := get(agent.Token, ""); code != http.StatusOK || !slices.Equal(inboxIDs(ns), []string{"e-o1"}) {
		t.Errorf("pia's agent's inbox = %d %s; want o1's alone", code, b)
	}
	if code, _, b := r.call(t, agent.Token, "GET", "/v1/notifications/unread", "", nil); code != http.StatusOK || !strings.Contains(b, `"unread":1`) {
		t.Errorf("the agent's unread = %d %s, want 1", code, b)
	}

	// A personal token of pia limited to o1's a1: o1's a1 alone; nothing
	// of o2's is seen, counted or marked (its app ids are o1's).
	limited, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(r.st, r.o1).PutAPIToken(ctx, store.APIToken{Hash: hashToken(limited), OrgID: r.o1, AccountID: pia.ID,
		Kind: kindPersonal, Name: "ci-a1", Scopes: []string{"read", "deploy", "write", "secrets", "admin"},
		Apps: []string{r.apps["o1/a1"].ID}}); err != nil {
		t.Fatal(err)
	}
	if code, ns, b := get(limited, ""); code != http.StatusOK || !slices.Equal(inboxIDs(ns), []string{"e-o1"}) {
		t.Errorf("the limited token's inbox = %d %s; want o1's a1 alone", code, b)
	}
	if code, _, b := r.call(t, limited, "GET", "/v1/notifications/unread", "", nil); code != http.StatusOK || !strings.Contains(b, `"unread":1`) {
		t.Errorf("the limited token's unread = %d %s, want 1", code, b)
	}
	if code, _, b := r.call(t, limited, "POST", "/v1/notifications/read", `{"all":true}`, nil); code != http.StatusNoContent {
		t.Fatalf("the limited token's read all = %d %s", code, b)
	}
	if n, err := allApps(r.st, r.o2).UnreadCount(ctx, pia.ID, false); err != nil || n != 2 {
		t.Errorf("pia's unread rows in o2 after the limited token read all = %d, %v; want 2", n, err)
	}

	// An integration token: no account, no inbox.
	integ := putToken(t, r.st, r.o1, "", kindIntegration, "ci", []string{"read", "deploy"}, time.Time{})
	for _, path := range []string{"/v1/notifications", "/v1/notifications/unread"} {
		if code, _, b := r.call(t, integ, "GET", path, "", nil); code != http.StatusForbidden {
			t.Errorf("an integration token's GET %s = %d %s, want 403", path, code, b)
		}
	}
	if code, _, b := r.call(t, integ, "POST", "/v1/notifications/read", `{"all":true}`, nil); code != http.StatusForbidden {
		t.Errorf("an integration token's POST read = %d %s, want 403", code, b)
	}

	// Marking all read through the API, explicitly.
	if code, _, b := r.call(t, personal, "POST", "/v1/notifications/read", `{}`, nil); code != http.StatusBadRequest {
		t.Errorf("POST read naming nothing = %d %s, want 400", code, b)
	}
	if code, _, b := r.call(t, personal, "POST", "/v1/notifications/read", `{"all":true}`, nil); code != http.StatusNoContent {
		t.Fatalf("POST read all = %d %s", code, b)
	}
	if code, ns, b := get(personal, "?unread=true"); code != http.StatusOK || len(ns) != 0 {
		t.Errorf("unread after reading all = %d %s", code, b)
	}
}

// An operator reads the box's rows, of no organisation, once; anyone else
// never does.
func TestOperatorBoxInbox(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	def := r.svc.settings.DefaultOrg()
	opal, err := r.st.CreateAccount(ctx, "opal", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	inboxRow(t, r.st, def, opal.ID, store.NotifyEvent{ID: "box-1", Box: true, Kind: string(notify.NodeDown), Severity: string(notify.Critical)})
	op := Actor{Name: "opal", Account: opal.ID, Operator: true, Source: audit.SourceUI} // an operator of no organisation
	ns, err := r.svc.Inbox(ctx, op, InboxQuery{})
	if err != nil || len(ns) != 1 || ns[0].ID != "box-1" || !ns[0].Box || ns[0].Org != "" {
		t.Fatalf("opal's inbox = %s, %v; want the box row", toJSON(t, ns), err)
	}
	if n, err := r.svc.UnreadCount(ctx, op); err != nil || n != 1 {
		t.Errorf("opal's unread = %d, %v; want 1", n, err)
	}
	// An organisation filter leaves the box's rows out.
	if ns, err := r.svc.Inbox(ctx, op, InboxQuery{Org: "o1"}); err != nil || len(ns) != 0 {
		t.Errorf("opal's inbox of o1 = %s, %v", toJSON(t, ns), err)
	}

	// An operator who is also an owner of the default organisation reads
	// each row once, and counts it once.
	if err := allApps(r.st, def).SetMember(ctx, opal.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	inboxRow(t, r.st, def, opal.ID, store.NotifyEvent{ID: "def-own"})
	op = personActor(t, r.svc, def, opal)
	ns, err = r.svc.Inbox(ctx, op, InboxQuery{})
	if err != nil || !slices.Equal(inboxIDs(ns), []string{"def-own", "box-1"}) && !slices.Equal(inboxIDs(ns), []string{"box-1", "def-own"}) {
		t.Errorf("opal's inbox as a default-organisation owner = %s, %v; want each row once", toJSON(t, ns), err)
	}
	if n, err := r.svc.UnreadCount(ctx, op); err != nil || n != 2 {
		t.Errorf("opal's unread as a default-organisation owner = %d, %v; want 2", n, err)
	}
	if err := r.svc.MarkRead(ctx, op, MarkReadRequest{IDs: []string{"box-1"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := r.svc.UnreadCount(ctx, op); err != nil || n != 1 {
		t.Errorf("opal's unread after reading the box row = %d, %v; want 1", n, err)
	}
	// Without the flag (on the public listener, say), no box row.
	op.Operator = false
	if ns, err := r.svc.Inbox(ctx, op, InboxQuery{}); err != nil || slices.Contains(inboxIDs(ns), "box-1") {
		t.Errorf("opal's inbox without the flag = %s, %v", toJSON(t, ns), err)
	}

	// A non-operator with a box row (never written by the router) never
	// reads it.
	nora := r.people["o1-owner"]
	inboxRow(t, r.st, def, nora.ID, store.NotifyEvent{ID: "box-2", Box: true, Kind: string(notify.NodeDown), Severity: string(notify.Critical)})
	a := personActor(t, r.svc, r.o1, nora)
	if ns, err := r.svc.Inbox(ctx, a, InboxQuery{}); err != nil || len(ns) != 0 {
		t.Errorf("a non-operator's inbox = %s, %v; want no box row", toJSON(t, ns), err)
	}
	if n, err := r.svc.UnreadCount(ctx, a); err != nil || n != 0 {
		t.Errorf("a non-operator's unread = %d, %v; want 0", n, err)
	}
}

// Marking another account's row read changes nothing and answers as any
// mark does.
func TestMarkReadOwnOnly(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	ann, ben := r.people["o1-owner"], r.people["o1-admin"]
	inboxRow(t, r.st, r.o1, ben.ID, store.NotifyEvent{ID: "bens", AppID: r.apps["o1/a1"].ID})
	inboxRow(t, r.st, r.o1, ann.ID, store.NotifyEvent{ID: "anns", AppID: r.apps["o1/a1"].ID})
	a := personActor(t, r.svc, r.o1, ann)
	if err := r.svc.MarkRead(ctx, a, MarkReadRequest{IDs: []string{"bens"}}); err != nil {
		t.Errorf("MarkRead(another's) = %v, want nil", err)
	}
	if err := r.svc.MarkRead(ctx, a, MarkReadRequest{IDs: []string{"nosuch"}}); err != nil {
		t.Errorf("MarkRead(unknown) = %v, want nil", err)
	}
	if err := r.svc.MarkRead(ctx, a, MarkReadRequest{All: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := r.svc.UnreadCount(ctx, personActor(t, r.svc, r.o1, ben)); err != nil || n != 1 {
		t.Errorf("ben's unread = %d, %v; want 1", n, err)
	}
	if n, err := r.svc.UnreadCount(ctx, a); err != nil || n != 0 {
		t.Errorf("ann's unread = %d, %v; want 0", n, err)
	}
	for _, req := range []MarkReadRequest{{}, {IDs: []string{"anns"}, All: true}} {
		if err := r.svc.MarkRead(ctx, a, req); kindOf(err) != KindInvalid {
			t.Errorf("MarkRead(%+v) = %v, want invalid", req, err)
		}
	}
}

// A mute naming an app outside the member's scope answers as one naming
// an app that does not exist; another's mute is not found either.
func TestMuteAppOutsideScopeUnknown(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	dee, err := r.st.CreateAccount(ctx, "dee", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(r.st, r.o1).SetMember(ctx, dee.ID, string(RoleDeployer), ""); err != nil {
		t.Fatal(err)
	}
	if err := allApps(r.st, r.o1).SetBindings(ctx, dee.ID, []store.RoleBinding{
		{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: r.apps["o1/a1"].ID}}); err != nil {
		t.Fatal(err)
	}
	a := personActor(t, r.svc, r.o1, dee)
	_, errOut := r.svc.SetMute(ctx, a, MuteRequest{App: "a2"})
	_, errUnknown := r.svc.SetMute(ctx, a, MuteRequest{App: "nosuch"})
	if kindOf(errOut) != KindNotFound || errOut.Error() != strings.ReplaceAll(errUnknown.Error(), "nosuch", "a2") {
		t.Errorf("SetMute(a2) = %v; want as SetMute(nosuch) = %v", errOut, errUnknown)
	}
	m, err := r.svc.SetMute(ctx, a, MuteRequest{App: "a1", Kind: string(notify.ServiceDown), For: "2h"})
	if err != nil || m.App != "a1" || m.Kind != string(notify.ServiceDown) || m.Until.IsZero() {
		t.Fatalf("SetMute(a1) = %+v, %v", m, err)
	}
	for _, bad := range []MuteRequest{{}, {Kind: "nosuch.kind"}, {Kind: string(notify.DeployFailed), For: "soon"}, {Kind: string(notify.DeployFailed), For: "-1h"}} {
		if _, err := r.svc.SetMute(ctx, a, bad); kindOf(err) != KindInvalid {
			t.Errorf("SetMute(%+v) = %v, want invalid", bad, err)
		}
	}
	// The same kind and app again moves the mute's end; no second mute.
	again, err := r.svc.SetMute(ctx, a, MuteRequest{App: "a1", Kind: string(notify.ServiceDown)})
	if err != nil || again.ID != m.ID || !again.Until.IsZero() {
		t.Errorf("SetMute again = %+v, %v; want mute %s, until removed", again, err, m.ID)
	}
	ms, err := r.svc.Mutes(ctx, a)
	if err != nil || len(ms) != 1 || ms[0].ID != m.ID || !ms[0].Until.IsZero() {
		t.Errorf("Mutes = %+v, %v", ms, err)
	}

	// The owner's mute of a2: dee never sees or removes it.
	owner := personActor(t, r.svc, r.o1, r.people["o1-owner"])
	om, err := r.svc.SetMute(ctx, owner, MuteRequest{App: "a2"})
	if err != nil {
		t.Fatal(err)
	}
	errOther := r.svc.DeleteMute(ctx, a, om.ID)
	errNone := r.svc.DeleteMute(ctx, a, "nosuch")
	if kindOf(errOther) != KindNotFound || errOther.Error() != strings.ReplaceAll(errNone.Error(), "nosuch", om.ID) {
		t.Errorf("DeleteMute(owner's) = %v; want as for an unknown id (%v)", errOther, errNone)
	}
	if ms, err := r.svc.Mutes(ctx, owner); err != nil || len(ms) != 1 {
		t.Errorf("the owner's mutes = %+v, %v", ms, err)
	}
	if err := r.svc.DeleteMute(ctx, a, m.ID); err != nil {
		t.Fatal(err)
	}
	if ms, err := r.svc.Mutes(ctx, a); err != nil || len(ms) != 0 {
		t.Errorf("Mutes after removing = %+v, %v", ms, err)
	}
	// An actor of no account (the owner token) has no mutes.
	if _, err := r.svc.Mutes(ctx, OwnerActor(r.o1, audit.SourceCLI)); kindOf(err) != KindForbidden {
		t.Errorf("the owner token's Mutes = %v, want forbidden", err)
	}
}

// Rows at one instant across a page's edge: the (time, id) cursor of the
// last row shown finds the rest, none skipped.
func TestInboxPagesKeepTies(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	pia := r.people["o1-owner"]
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	for _, id := range []string{"r-a", "r-b", "r-c"} {
		inboxRow(t, r.st, r.o1, pia.ID, store.NotifyEvent{ID: id, At: t0})
	}
	inboxRow(t, r.st, r.o1, pia.ID, store.NotifyEvent{ID: "r-old", At: t0.Add(-time.Minute)})
	a := personActor(t, r.svc, r.o1, pia)
	first, err := r.svc.Inbox(ctx, a, InboxQuery{Limit: 2})
	if err != nil || !slices.Equal(inboxIDs(first), []string{"r-c", "r-b"}) {
		t.Fatalf("page 1 = %v, %v", inboxIDs(first), err)
	}
	last := first[len(first)-1]
	next, err := r.svc.Inbox(ctx, a, InboxQuery{Limit: 2, Before: last.At, BeforeID: last.ID})
	if err != nil || !slices.Equal(inboxIDs(next), []string{"r-a", "r-old"}) {
		t.Errorf("page 2 = %v, %v; want r-a then r-old", inboxIDs(next), err)
	}
	// Over HTTP, the same cursor.
	tok := putToken(t, r.st, r.o1, pia.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	code, _, b := r.call(t, tok, "GET", "/v1/notifications?limit=2&before="+last.At.Format(time.RFC3339Nano)+"&before_id="+last.ID, "", nil)
	if code != http.StatusOK || !strings.Contains(b, `"r-a"`) || strings.Contains(b, `"r-b"`) {
		t.Errorf("page 2 over HTTP = %d %s", code, b)
	}
}

// An agent marks its person's notifications read, but never a critical
// one: it stays unread until the person sees it.
func TestAgentMarkReadKeepsCritical(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	pia := r.people["o1-owner"]
	inboxRow(t, r.st, r.o1, pia.ID, store.NotifyEvent{ID: "crit", Kind: string(notify.DeployFailed), Severity: string(notify.Critical)})
	inboxRow(t, r.st, r.o1, pia.ID, store.NotifyEvent{ID: "warn", Kind: string(notify.ServiceDown), Severity: string(notify.Warning)})
	inboxRow(t, r.st, r.o1, pia.ID, store.NotifyEvent{ID: "audit", Kind: string(notify.AuditBroken), Severity: string(notify.Warning)})
	agent := putAgent(t, r.st, r.o1, pia.ID, []string{"read"}, time.Time{})
	for _, body := range []string{`{"ids":["crit"]}`, `{"all":true}`} {
		if code, _, b := r.call(t, agent.Token, "POST", "/v1/notifications/read", body, nil); code != http.StatusNoContent {
			t.Fatalf("the agent's read %s = %d %s", body, code, b)
		}
	}
	unread := func() []string {
		t.Helper()
		ns, err := r.svc.Inbox(ctx, personActor(t, r.svc, r.o1, pia), InboxQuery{Unread: true})
		if err != nil {
			t.Fatal(err)
		}
		return inboxIDs(ns)
	}
	if got := unread(); !slices.Equal(slices.Sorted(slices.Values(got)), []string{"audit", "crit"}) {
		t.Errorf("unread after the agent read all = %v, want crit and audit", got)
	}
	if err := r.svc.MarkRead(ctx, personActor(t, r.svc, r.o1, pia), MarkReadRequest{All: true}); err != nil {
		t.Fatal(err)
	}
	if got := unread(); len(got) != 0 {
		t.Errorf("unread after the person read all = %v", got)
	}
}
