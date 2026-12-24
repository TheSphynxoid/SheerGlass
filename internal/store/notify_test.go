package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// wantDefaultRules checks an organisation's rules are the two defaults.
func wantDefaultRules(t *testing.T, sc *Scoped) {
	t.Helper()
	rules, err := sc.NotifyRules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("%s's rules = %+v, want the two defaults", sc.Org(), rules)
	}
	byID := map[string]NotifyRule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	crit, warn := byID["default-critical"], byID["default-warning"]
	if crit.Name != "Critical alerts" || !slices.Equal(crit.Severities, []string{"critical"}) ||
		!slices.Equal(crit.Roles, []string{"owner", "admin"}) || !crit.Email || !crit.Enabled || crit.CreatedBy != "system" ||
		len(crit.Kinds) != 0 || len(crit.Apps) != 0 || len(crit.Channels) != 0 {
		t.Errorf("%s's default-critical = %+v", sc.Org(), crit)
	}
	if warn.Name != "Warnings" || !slices.Equal(warn.Severities, []string{"warning"}) ||
		!slices.Equal(warn.Roles, []string{"owner", "admin"}) || warn.Email || !warn.Enabled || warn.CreatedBy != "system" {
		t.Errorf("%s's default-warning = %+v", sc.Org(), warn)
	}
}

// TestCreateOrgSeedsDefaultRules: a new organisation, made by CreateOrg or
// EnsureOrg, starts with the two default rules; EnsureOrg on an existing
// one adds none.
func TestCreateOrgSeedsDefaultRules(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	wantDefaultRules(t, scopeAll(s, o.ID))
	if _, err := s.EnsureOrg(ctx, "ensured"); err != nil {
		t.Fatal(err)
	}
	wantDefaultRules(t, scopeAll(s, "ensured"))
	if _, err := s.EnsureOrg(ctx, "ensured"); err != nil {
		t.Fatal(err)
	}
	wantDefaultRules(t, scopeAll(s, "ensured"))
	// Deleting the organisation takes its rules.
	if err := s.DeleteOrg(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_rules WHERE org_id=?`, o.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("rules of a deleted organisation = %d, %v; want 0", n, err)
	}
}

// TestPutNotifyEventSavepoint: inside a transaction, a failed outbox write
// (the table gone, or a duplicate id) leaves the transaction usable: the
// job's next write succeeds and the transaction commits.
func TestPutNotifyEventSavepoint(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		breakOutbox func(tx *Store) error
	}{
		{"table dropped", func(tx *Store) error {
			_, err := Unscoped(tx, "break the outbox").ExecContext(ctx, `DROP TABLE notify_events`)
			return err
		}},
		{"duplicate id", func(tx *Store) error {
			return scopeAll(tx, "o1").PutNotifyEvent(ctx, NotifyEvent{ID: "dup", Kind: "k", Severity: "info", DedupKey: "k"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTest(t)
			// o1 has its key, as after any change: making one looks in every table.
			if err := scopeAll(s, "o1").PutDeployment(ctx, Deployment{ID: "d0", App: "web", SpecVersion: 1, State: "done", Actor: "x"}); err != nil {
				t.Fatal(err)
			}
			err := s.Tx(ctx, func(tx *Store) error {
				if err := tc.breakOutbox(tx); err != nil {
					return err
				}
				sc := scopeAll(tx, "o1")
				if err := sc.PutNotifyEvent(ctx, NotifyEvent{ID: "dup", Kind: "deploy.failed", Severity: "critical", DedupKey: "k"}); err == nil {
					t.Error("PutNotifyEvent on a broken outbox succeeded")
				}
				return sc.PutDeployment(ctx, Deployment{ID: "d1", App: "web", SpecVersion: 1, State: "failed", Actor: "x"})
			})
			if err != nil {
				t.Fatalf("the job's transaction failed: %v", err)
			}
			if _, err := scopeAll(s, "o1").Deployment(ctx, "d1"); err != nil {
				t.Errorf("the job's deployment after commit: %v", err)
			}
		})
	}

	// Outside a transaction the insert runs alone.
	s := openTest(t)
	if err := scopeAll(s, "o1").PutNotifyEvent(ctx, NotifyEvent{Kind: "k", Severity: "info", DedupKey: "k", At: time.Unix(0, 1)}); err != nil {
		t.Fatal(err)
	}
	if v, err := scopeAll(s, "o1").PendingNotifyEvents(ctx, false, 10); err != nil || len(v) != 1 || v[0].ID == "" || v[0].State != EventPending {
		t.Errorf("PendingNotifyEvents = %+v, %v; want one pending event with an id", v, err)
	}
}

// inboxWorld makes o1 with apps a1 and a2 and returns their ids.
func inboxWorld(t *testing.T, s *Store) (a1, a2 string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.EnsureOrg(ctx, "o1"); err != nil {
		t.Fatal(err)
	}
	x, err := scopeAll(s, "o1").EnsureApp(ctx, "a1")
	if err != nil {
		t.Fatal(err)
	}
	y, err := scopeAll(s, "o1").EnsureApp(ctx, "a2")
	if err != nil {
		t.Fatal(err)
	}
	return x.ID, y.ID
}

func putEventInbox(t *testing.T, sc *Scoped, account string, e NotifyEvent) {
	t.Helper()
	ctx := context.Background()
	if e.Kind == "" {
		e.Kind, e.Severity, e.DedupKey, e.Title = "deploy.failed", "critical", e.ID, e.ID
	}
	if err := sc.PutNotifyEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := sc.AddInbox(ctx, account, e); err != nil {
		t.Fatal(err)
	}
}

// TestInboxScopedByAppIDs: an app-scoped handle reads and counts only its
// app's rows, never another app's nor the organisation's own.
func TestInboxScopedByAppIDs(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a1, a2 := inboxWorld(t, s)
	all := scopeAll(s, "o1")
	putEventInbox(t, all, "acc1", NotifyEvent{ID: "e1", AppID: a1, At: time.Unix(0, 1)})
	putEventInbox(t, all, "acc1", NotifyEvent{ID: "e2", AppID: a2, At: time.Unix(0, 2)})
	putEventInbox(t, all, "acc1", NotifyEvent{ID: "e3", AppID: "", At: time.Unix(0, 3)})

	one := s.For(NewScope("o1", AppSet{IDs: []string{a1}}))
	got, err := one.Inbox(ctx, "acc1", InboxFilter{})
	if err != nil || len(got) != 1 || got[0].Event.ID != "e1" || got[0].OrgID != "o1" {
		t.Errorf("Inbox on {a1} = %+v, %v; want e1 alone", got, err)
	}
	if n, err := one.UnreadCount(ctx, "acc1", false); err != nil || n != 1 {
		t.Errorf("UnreadCount on {a1} = %d, %v; want 1", n, err)
	}
	got, err = all.Inbox(ctx, "acc1", InboxFilter{})
	var ids []string
	for _, e := range got {
		ids = append(ids, e.Event.ID)
	}
	if err != nil || !slices.Equal(ids, []string{"e3", "e2", "e1"}) {
		t.Errorf("Inbox on every app = %v, %v; want e3 e2 e1 (newest first)", ids, err)
	}
	if n, err := all.UnreadCount(ctx, "acc1", false); err != nil || n != 3 {
		t.Errorf("UnreadCount on every app = %d, %v; want 3", n, err)
	}
	// An app-scoped handle never writes another app's or the
	// organisation's own row.
	for _, app := range []string{a2, ""} {
		if err := one.AddInbox(ctx, "acc1", NotifyEvent{ID: "x", AppID: app}); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("AddInbox(%q) on {a1} = %v; want ErrOutOfScope", app, err)
		}
		if err := one.PutNotifyEvent(ctx, NotifyEvent{ID: "x", AppID: app, Kind: "k", Severity: "info", DedupKey: "k"}); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("PutNotifyEvent(%q) on {a1} = %v; want ErrOutOfScope", app, err)
		}
	}
}

// TestInboxFilters: the box's rows only with BoxOnly (and never without),
// and the unread, kind, app, severity, before and limit filters.
func TestInboxFilters(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a1, a2 := inboxWorld(t, s)
	all := scopeAll(s, "o1")
	putEventInbox(t, all, "acc", NotifyEvent{ID: "e1", AppID: a1, Kind: "deploy.failed", Severity: "critical", DedupKey: "k", At: time.Unix(0, 1)})
	putEventInbox(t, all, "acc", NotifyEvent{ID: "e2", AppID: a2, Kind: "service.down", Severity: "warning", DedupKey: "k", At: time.Unix(0, 2)})
	putEventInbox(t, all, "acc", NotifyEvent{ID: "box", Box: true, Kind: "upgrade.available", Severity: "info", DedupKey: "k", At: time.Unix(0, 3)})
	if _, err := all.MarkRead(ctx, "acc", []string{"e2"}, false, false, time.Unix(0, 9)); err != nil {
		t.Fatal(err)
	}
	ids := func(f InboxFilter) []string {
		t.Helper()
		got, err := all.Inbox(ctx, "acc", f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range got {
			out = append(out, e.Event.ID)
		}
		return out
	}
	for _, tc := range []struct {
		f    InboxFilter
		want []string
	}{
		{InboxFilter{}, []string{"e2", "e1"}},
		{InboxFilter{BoxOnly: true}, []string{"box"}},
		{InboxFilter{Unread: true}, []string{"e1"}},
		{InboxFilter{Kind: "service.down"}, []string{"e2"}},
		{InboxFilter{AppID: a1}, []string{"e1"}},
		{InboxFilter{Severity: "critical"}, []string{"e1"}},
		{InboxFilter{Before: time.Unix(0, 2)}, []string{"e1"}},
		// The id cursor: rows at Before whose id sorts below BeforeID.
		{InboxFilter{Before: time.Unix(0, 2), BeforeID: "e3"}, []string{"e2", "e1"}},
		{InboxFilter{Before: time.Unix(0, 2), BeforeID: "e2"}, []string{"e1"}},
		{InboxFilter{Limit: 1}, []string{"e2"}},
	} {
		if got := ids(tc.f); !slices.Equal(got, tc.want) {
			t.Errorf("Inbox(%+v) = %v, want %v", tc.f, got, tc.want)
		}
	}
	got, _ := all.Inbox(ctx, "acc", InboxFilter{AppID: a2})
	if len(got) != 1 || got[0].ReadAt != time.Unix(0, 9).UTC() {
		t.Errorf("e2's read time = %+v", got)
	}
}

// TestMarkReadOnlyOwnRows: marking every row read marks the account's
// own, never another account's.
func TestMarkReadOnlyOwnRows(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a1, _ := inboxWorld(t, s)
	all := scopeAll(s, "o1")
	for _, id := range []string{"e1", "e2"} {
		putEventInbox(t, all, "acc1", NotifyEvent{ID: id, AppID: a1, At: time.Unix(0, 1)})
		if err := all.AddInbox(ctx, "acc2", NotifyEvent{ID: id, AppID: a1, At: time.Unix(0, 1)}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := all.MarkRead(ctx, "acc1", nil, false, false, time.Unix(0, 5)); err != nil || n != 2 {
		t.Errorf("MarkRead(acc1, all) = %d, %v; want 2", n, err)
	}
	if n, err := all.UnreadCount(ctx, "acc2", false); err != nil || n != 2 {
		t.Errorf("acc2's unread after acc1 read all = %d, %v; want 2", n, err)
	}
	if n, err := all.MarkRead(ctx, "acc2", []string{}, false, false, time.Unix(0, 5)); err != nil || n != 0 {
		t.Errorf("MarkRead(acc2, none) = %d, %v; want 0", n, err)
	}
	if n, err := all.MarkRead(ctx, "acc2", []string{"e2"}, false, false, time.Unix(0, 5)); err != nil || n != 1 {
		t.Errorf("MarkRead(acc2, e2) = %d, %v; want 1", n, err)
	}
	if n, err := all.MarkRead(ctx, "acc2", []string{"e2"}, false, false, time.Unix(0, 6)); err != nil || n != 0 {
		t.Errorf("MarkRead(acc2, e2) again = %d, %v; want 0 (already read)", n, err)
	}
}

// TestDeleteNotifyMuteOfAnotherIsNotFound: a mute is deleted only by its
// own account; another's answers as one that does not exist.
func TestDeleteNotifyMuteOfAnotherIsNotFound(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	if err := sc.PutNotifyMute(ctx, NotifyMute{ID: "m1", AccountID: "acc1", Kind: "deploy.failed", CreatedAt: time.Unix(0, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := sc.DeleteNotifyMute(ctx, "acc2", "m1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteNotifyMute by another = %v; want ErrNotFound", err)
	}
	if err := sc.DeleteNotifyMute(ctx, "acc1", "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteNotifyMute of a missing mute = %v; want ErrNotFound", err)
	}
	if m, err := sc.NotifyMutes(ctx, "acc1"); err != nil || len(m) != 1 {
		t.Fatalf("acc1's mutes = %+v, %v; want m1 kept", m, err)
	}
	if err := sc.PutNotifyMute(ctx, NotifyMute{ID: "m1", AccountID: "acc2"}); !errors.Is(err, ErrExists) {
		t.Errorf("PutNotifyMute over another's = %v; want ErrExists", err)
	}
	if err := sc.DeleteNotifyMute(ctx, "acc1", "m1"); err != nil {
		t.Errorf("DeleteNotifyMute by its own account = %v", err)
	}
	if m, err := sc.NotifyMutes(ctx, ""); err != nil || len(m) != 0 {
		t.Errorf("mutes after delete = %+v, %v; want none", m, err)
	}
}

// TestDueDeliveries: only pending deliveries due by now, oldest first;
// PutDelivery updates an existing one by id.
func TestDueDeliveries(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	for _, d := range []NotifyDelivery{
		{ID: "late", NextAt: time.Unix(0, 30)},
		{ID: "second", NextAt: time.Unix(0, 20)},
		{ID: "first", NextAt: time.Unix(0, 10)},
		{ID: "future", NextAt: time.Unix(0, 100)},
		{ID: "sent", NextAt: time.Unix(0, 5), State: DeliverySent},
		{ID: "dead", NextAt: time.Unix(0, 5), State: DeliveryDead},
	} {
		d.EventID, d.Medium, d.ChannelID, d.CreatedAt = "e", MediumChannel, "c", time.Unix(0, 1)
		if err := sc.PutDelivery(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	ids := func() []string {
		t.Helper()
		got, err := sc.DueDeliveries(ctx, time.Unix(0, 30), false, 10)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range got {
			out = append(out, d.ID)
		}
		return out
	}
	if got := ids(); !slices.Equal(got, []string{"first", "second", "late"}) {
		t.Errorf("DueDeliveries = %v, want first second late", got)
	}
	if err := sc.PutDelivery(ctx, NotifyDelivery{ID: "first", State: DeliverySent, Attempts: 1, NextAt: time.Unix(0, 10), SentAt: time.Unix(0, 11)}); err != nil {
		t.Fatal(err)
	}
	if got := ids(); !slices.Equal(got, []string{"second", "late"}) {
		t.Errorf("DueDeliveries after first was sent = %v, want second late", got)
	}
	// Another organisation's deliveries are not this one's.
	if got, err := scopeAll(s, "o2").DueDeliveries(ctx, time.Unix(0, 1000), false, 10); err != nil || len(got) != 0 {
		t.Errorf("o2's due deliveries = %+v, %v; want none", got, err)
	}
}

// TestNotifyChannelsRulesState: channels and rules by id, with their
// names unique per organisation (and per box flag for channels); state by
// key and prefix; the sweep by age.
func TestNotifyChannelsRulesState(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	c := NotifyChannel{ID: "c1", Name: "ops", Kind: "shoutrrr", Service: "slack", Display: "slack (hooks.example.net)",
		Enabled: true, CreatedBy: "acc", CreatedAt: time.Unix(0, 1)}
	if err := sc.PutNotifyChannel(ctx, c); err != nil {
		t.Fatal(err)
	}
	// A box channel may share the name.
	if err := sc.PutNotifyChannel(ctx, NotifyChannel{ID: "c2", Name: "ops", Box: true, Kind: "webhook", Service: "webhook", Display: "x", CreatedBy: "acc"}); err != nil {
		t.Fatal(err)
	}
	if err := sc.PutNotifyChannel(ctx, NotifyChannel{ID: "c3", Name: "ops", Kind: "webhook", Service: "webhook", Display: "x", CreatedBy: "acc"}); !errors.Is(err, ErrExists) {
		t.Errorf("a second channel named ops = %v; want ErrExists", err)
	}
	c.Enabled, c.ConfigFailures, c.DisabledReason, c.CreatedBy = false, 3, "HTTP 404", "someone else"
	if err := sc.PutNotifyChannel(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := sc.NotifyChannelByName(ctx, false, "ops")
	if err != nil || got.ID != "c1" || got.Enabled || got.ConfigFailures != 3 || got.DisabledReason != "HTTP 404" || got.CreatedBy != "acc" {
		t.Errorf("channel after update = %+v, %v", got, err)
	}
	if _, err := sc.NotifyChannelByName(ctx, false, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("NotifyChannelByName(nope) = %v; want ErrNotFound", err)
	}
	if box, err := sc.NotifyChannels(ctx, true); err != nil || len(box) != 1 || box[0].ID != "c2" {
		t.Errorf("box channels = %+v, %v; want c2", box, err)
	}
	if err := sc.DeleteNotifyChannel(ctx, "c2"); err != nil {
		t.Fatal(err)
	}
	if err := sc.DeleteNotifyChannel(ctx, "c2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting c2 twice = %v; want ErrNotFound", err)
	}

	r := NotifyRule{ID: "r1", Name: "deploys", Kinds: []string{"deploy.failed"}, Apps: []string{"app-id"}, Channels: []string{"c1"},
		Enabled: true, CreatedBy: "acc", UpdatedAt: time.Unix(0, 2)}
	if err := sc.PutNotifyRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := sc.PutNotifyRule(ctx, NotifyRule{ID: "r2", Name: "deploys", CreatedBy: "acc"}); !errors.Is(err, ErrExists) {
		t.Errorf("a second rule named deploys = %v; want ErrExists", err)
	}
	rules, err := sc.NotifyRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var mine *NotifyRule
	for i := range rules {
		if rules[i].ID == "r1" {
			mine = &rules[i]
		}
	}
	if mine == nil || !slices.Equal(mine.Apps, []string{"app-id"}) || !slices.Equal(mine.Channels, []string{"c1"}) ||
		!slices.Equal(mine.Kinds, []string{"deploy.failed"}) || mine.UpdatedAt != time.Unix(0, 2).UTC() {
		t.Errorf("rule r1 = %+v", mine)
	}
	if err := sc.DeleteNotifyRule(ctx, "r1"); err != nil {
		t.Fatal(err)
	}

	for _, st := range []NotifyState{
		{Key: "svc/id1/web", Open: true, Severity: "critical", PendingSince: time.Unix(0, 1), Data: []byte(`{"x":1}`)},
		{Key: "svc/id2/db"},
		{Key: "seen/id1/pg"},
	} {
		if err := sc.PutNotifyState(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	if err := sc.PutNotifyState(ctx, NotifyState{Key: "svc/id1/web", LastSentAt: time.Unix(0, 7)}); err != nil {
		t.Fatal(err)
	}
	st, ok, err := sc.NotifyStateOf(ctx, "svc/id1/web")
	if err != nil || !ok || st.Open || st.LastSentAt != time.Unix(0, 7).UTC() || st.Data != nil {
		t.Errorf("state after replace = %+v, %v, %v", st, ok, err)
	}
	if _, ok, err := sc.NotifyStateOf(ctx, "nope"); ok || err != nil {
		t.Errorf("NotifyStateOf(nope) = %v, %v; want not found", ok, err)
	}
	list, err := sc.NotifyStates(ctx, "svc/")
	if err != nil || len(list) != 2 || list[0].Key != "svc/id1/web" || list[1].Key != "svc/id2/db" {
		t.Errorf("NotifyStates(svc/) = %+v, %v", list, err)
	}
	if list, err := sc.NotifyStates(ctx, "%"); err != nil || len(list) != 0 {
		t.Errorf("NotifyStates(%%) = %+v, %v; a prefix is not a pattern", list, err)
	}

	// The sweep: events and inbox rows before the first cutoff, deliveries
	// made before the second.
	putEventInbox(t, sc, "acc", NotifyEvent{ID: "old", At: time.Unix(0, 1)})
	putEventInbox(t, sc, "acc", NotifyEvent{ID: "new", At: time.Unix(0, 100)})
	for _, d := range []NotifyDelivery{{ID: "d-old", CreatedAt: time.Unix(0, 1)}, {ID: "d-new", CreatedAt: time.Unix(0, 100)}} {
		d.EventID, d.Medium, d.NextAt = "e", MediumEmail, time.Unix(0, 1)
		if err := sc.PutDelivery(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	// And of the throttle's keys, those closed and sent before the third.
	for _, st := range []NotifyState{
		{Key: "job.failed/old", LastSentAt: time.Unix(0, 1)}, {Key: "job.failed/new", LastSentAt: time.Unix(0, 100)},
		{Key: "token.expiring/open", Open: true, LastSentAt: time.Unix(0, 1)}, {Key: "never/sent", PendingSince: time.Unix(0, 1)},
		{Key: "seen/x", PendingSince: time.Unix(0, 1), LastSentAt: time.Unix(0, 1)}, {Key: "svc/x", LastSentAt: time.Unix(0, 1)}} {
		if err := sc.PutNotifyState(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	if err := sc.SweepNotify(ctx, time.Unix(0, 50), time.Unix(0, 50), time.Unix(0, 50)); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{"job.failed/old": false, "job.failed/new": true, "token.expiring/open": true,
		"never/sent": true, "seen/x": true, "svc/x": true} {
		if _, ok, err := sc.NotifyStateOf(ctx, key); err != nil || ok != want {
			t.Errorf("state %s kept: %v, %v; want %v", key, ok, err, want)
		}
	}
	if inbox, err := sc.Inbox(ctx, "acc", InboxFilter{}); err != nil || len(inbox) != 1 || inbox[0].Event.ID != "new" {
		t.Errorf("inbox after sweep = %+v, %v; want new", inbox, err)
	}
	if due, err := sc.DueDeliveries(ctx, time.Unix(0, 1000), false, 10); err != nil || len(due) != 1 || due[0].ID != "d-new" {
		t.Errorf("deliveries after sweep = %+v, %v; want d-new", due, err)
	}
}

// The box's events and their deliveries are read apart from the
// organisation's own, so the router gives each its share; a delivery
// whose event is gone counts as the organisation's.
func TestNotifyBoxLane(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	for _, e := range []NotifyEvent{{ID: "eb", Box: true}, {ID: "eo"}} {
		e.Kind, e.Severity, e.DedupKey, e.Title, e.At = "disk.low", "warning", e.ID, e.ID, time.Unix(0, 1)
		if err := sc.PutNotifyEvent(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []NotifyDelivery{{ID: "d-b", EventID: "eb"}, {ID: "d-o", EventID: "eo"}, {ID: "d-x", EventID: "gone"}} {
		d.Medium, d.ChannelID, d.NextAt, d.CreatedAt = MediumChannel, "c", time.Unix(0, 1), time.Unix(0, 1)
		if err := sc.PutDelivery(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, box := range []bool{true, false} {
		evs, err := sc.PendingNotifyEvents(ctx, box, 10)
		ds, err2 := sc.DueDeliveries(ctx, time.Unix(0, 5), box, 10)
		if err != nil || err2 != nil {
			t.Fatal(err, err2)
		}
		var got []string
		for _, e := range evs {
			got = append(got, e.ID)
		}
		for _, d := range ds {
			got = append(got, d.ID)
		}
		want := []string{"eo", "d-o", "d-x"}
		if box {
			want = []string{"eb", "d-b"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("box=%v: %v, want %v", box, got, want)
		}
	}
}

// Transient knows the database's passing trouble from a row's.
func TestTransient(t *testing.T) {
	for _, err := range []error{errors.New("database is locked (5) (SQLITE_BUSY)"), context.Canceled,
		fmt.Errorf("x: %w", context.DeadlineExceeded), sql.ErrConnDone, errors.New("sql: database is closed")} {
		if !Transient(err) {
			t.Errorf("Transient(%v) = false", err)
		}
	}
	for _, err := range []error{nil, ErrNotFound, errors.New("UNIQUE constraint failed: x"), errors.New("store: a stored list does not parse")} {
		if Transient(err) {
			t.Errorf("Transient(%v) = true", err)
		}
	}
}
