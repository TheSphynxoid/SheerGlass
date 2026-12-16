package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// putInboxRow puts an event of the fixture's organisation (box: the
// box's) in account's inbox, as the router writes it.
func putInboxRow(t *testing.T, st *store.Store, account, id, title string, box bool, at time.Time) {
	t.Helper()
	ctx := context.Background()
	e := store.NotifyEvent{ID: id, Kind: "node.down", Severity: "critical", Box: box, Title: title, Link: "/nodes",
		DedupKey: id, At: at}
	sc := allApps(st, fixtureOrg)
	if err := sc.PutNotifyEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := sc.AddInbox(ctx, account, e); err != nil {
		t.Fatal(err)
	}
}

var unreadRE = regexp.MustCompile(`data-unread-count>([0-9+]+)<`)

// bellOf is the bell's count on a page, "" when it shows none.
func bellOf(page string) string {
	if m := unreadRE.FindStringSubmatch(page); m != nil {
		return m[1]
	}
	return ""
}

// The Inbox page lists the person's notifications, and the bell counts the
// unread ones; marking all read clears it. Mutes are listed, added and
// removed on the page.
func TestInboxPageAndBell(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	dana := f.defaultAccount(t)
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	putInboxRow(t, f.st, dana.ID, "ev-1", "Node box is down", false, t0)
	putInboxRow(t, f.st, dana.ID, "ev-2", "Backup of <db> failed", false, t0.Add(time.Minute))
	putInboxRow(t, f.st, dana.ID, "ev-box", "A release is out", true, t0.Add(2*time.Minute))

	res := f.get(t, c, "/notifications", nil)
	page := body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /notifications = %d: %.500s", res.StatusCode, page)
	}
	for _, want := range []string{"Node box is down", "Backup of &lt;db&gt; failed", "A release is out", `href="/nodes"`, "Mark all read", "Box"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not show %q", want)
		}
	}
	if got := bellOf(page); got != "3" {
		t.Errorf("the bell = %q, want 3", got)
	}
	// Every page's top bar has the bell.
	if got := bellOf(body(t, f.get(t, c, "/tokens", nil))); got != "3" {
		t.Errorf("the bell on /tokens = %q, want 3", got)
	}
	// A severity filter.
	if page := body(t, f.get(t, c, "/notifications?severity=warning", nil)); strings.Contains(page, "Node box is down") {
		t.Error("?severity=warning shows a critical notification")
	}

	if res := f.post(t, "/notifications/read", url.Values{"all": {"yes"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("mark all read = %d", res.StatusCode)
	}
	page = body(t, f.get(t, c, "/notifications", nil))
	if got := bellOf(page); got != "" {
		t.Errorf("the bell after marking all read = %q, want none", got)
	}
	if strings.Contains(page, "Mark all read") {
		t.Error("the page offers Mark all read with nothing unread")
	}
	actor, err := f.svc.SessionActor(context.Background(), dana.ID, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.UnreadCount(context.Background(), actor); err != nil || n != 0 {
		t.Errorf("unread after marking all read = %d, %v", n, err)
	}

	// Above 99, the bell says 99+.
	for i := range 100 {
		putInboxRow(t, f.st, dana.ID, fmt.Sprintf("bulk-%03d", i), "bulk", false, t0.Add(time.Hour+time.Duration(i)*time.Second))
	}
	if got := bellOf(body(t, f.get(t, c, "/notifications", nil))); got != "99+" {
		t.Errorf("the bell with 100 unread = %q, want 99+", got)
	}

	// A mute: added, listed, removed.
	if res := f.post(t, "/notifications/mutes", url.Values{"kind": {"service.down"}, "for": {"2h"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("mute = %d: %.300s", res.StatusCode, body(t, res))
	}
	ms, err := f.svc.Mutes(context.Background(), actor)
	if err != nil || len(ms) != 1 || ms[0].Kind != "service.down" {
		t.Fatalf("mutes = %+v, %v", ms, err)
	}
	if page := body(t, f.get(t, c, "/notifications", nil)); !strings.Contains(page, "/notifications/mutes/"+ms[0].ID+"/delete") {
		t.Error("the page does not list the mute")
	}
	res = f.post(t, "/notifications/mutes", url.Values{"app": {"nosuch"}})
	if b := body(t, res); res.StatusCode != http.StatusNotFound || !strings.Contains(b, `app &#34;nosuch&#34; not found`) && !strings.Contains(b, `app "nosuch" not found`) {
		t.Errorf("mute of an unknown app = %d: %.500s", res.StatusCode, b)
	}
	if res := f.post(t, "/notifications/mutes/"+ms[0].ID+"/delete", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("unmute = %d", res.StatusCode)
	}
	if ms, err := f.svc.Mutes(context.Background(), actor); err != nil || len(ms) != 0 {
		t.Errorf("mutes after removing = %+v, %v", ms, err)
	}
}

// An operator of no organisation reads the box's notifications on the
// Inbox page, and the platform shell's bell counts them.
func TestInboxPlatformOperator(t *testing.T) {
	f := newUIFixture(t)
	opal := f.bareOperator(t, "opal")
	putInboxRow(t, f.st, opal.ID, "box-1", "Node box is down", true, time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	c := f.signInAs(t, opal)
	res := f.get(t, c, "/notifications", nil)
	page := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "Node box is down") {
		t.Fatalf("GET /notifications = %d: %.500s", res.StatusCode, page)
	}
	if strings.Contains(page, `action="/notifications/mutes"`) {
		t.Error("an operator of no organisation is offered mutes")
	}
	if got := bellOf(body(t, f.get(t, c, "/platform", nil))); got != "1" {
		t.Errorf("the platform shell's bell = %q, want 1", got)
	}
	if res := f.post(t, "/notifications/read", url.Values{"id": {"box-1"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("mark read = %d", res.StatusCode)
	}
	if got := bellOf(body(t, f.get(t, c, "/platform", nil))); got != "" {
		t.Errorf("the bell after reading = %q, want none", got)
	}
}

// The same sign is on the bell, beside Notifications and in the tab's title,
// and the page asks for it without keeping its session alive.
func TestUnreadSign(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	dana := f.defaultAccount(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	ask := func() (count, said string, critical bool) {
		t.Helper()
		res := f.get(t, c, "/notifications/unread", nil)
		var out struct {
			Count, Said string
			Critical    bool
		}
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("GET /notifications/unread: %d, %v", res.StatusCode, err)
		}
		return out.Count, out.Said, out.Critical
	}
	signs := func(page string) (hidden, critical int) {
		for _, m := range regexp.MustCompile(`<span class="(unread[^"]*)" data-unread( hidden)?>`).FindAllStringSubmatch(page, -1) {
			if m[2] != "" {
				hidden++
			}
			if strings.Contains(m[1], "unread-critical") {
				critical++
			}
		}
		return hidden, critical
	}

	page := body(t, f.get(t, c, "/tokens", nil))
	if h, crit := signs(page); h != 2 || crit != 0 || !strings.Contains(page, "<title>Tokens ") {
		t.Errorf("nothing unread: %d hidden and %d critical signs", h, crit)
	}
	if n, _, crit := ask(); n != "" || crit {
		t.Errorf("nothing unread: asked %q, %v", n, crit)
	}

	e := store.NotifyEvent{ID: "ev-w", Kind: "backup.failed", Severity: "warning", Title: "A backup failed", Link: "/backups", DedupKey: "w", At: at}
	if err := allApps(f.st, fixtureOrg).PutNotifyEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, fixtureOrg).AddInbox(ctx, dana.ID, e); err != nil {
		t.Fatal(err)
	}
	page = body(t, f.get(t, c, "/tokens", nil))
	if h, crit := signs(page); h != 0 || crit != 0 || !strings.Contains(page, "<title>(1) Tokens ") {
		t.Errorf("one warning: %d hidden and %d critical signs", h, crit)
	}
	if n, said, crit := ask(); n != "1" || said != " unread" || crit {
		t.Errorf("one warning: asked %q %q %v", n, said, crit)
	}
	putInboxRow(t, f.st, dana.ID, "ev-c", "Node box is down", false, at.Add(time.Minute))
	page = body(t, f.get(t, c, "/tokens", nil))
	if h, crit := signs(page); h != 0 || crit != 2 || !strings.Contains(page, "<title>(2) Tokens ") {
		t.Errorf("a critical one: %d hidden and %d critical signs", h, crit)
	}
	if n, said, crit := ask(); n != "2" || !strings.Contains(said, "critical") || !crit {
		t.Errorf("a critical one: asked %q %q %v", n, said, crit)
	}
	// Once the critical one is read, it counts no longer.
	if res := f.post(t, "/notifications/read", url.Values{"id": {"ev-c"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("mark read = %d", res.StatusCode)
	}
	if n, said, crit := ask(); n != "1" || said != " unread" || crit {
		t.Errorf("the critical one read: asked %q %q %v", n, said, crit)
	}
	if h, crit := signs(body(t, f.get(t, c, "/tokens", nil))); h != 0 || crit != 0 {
		t.Errorf("the critical one read: %d hidden and %d critical signs", h, crit)
	}
	// Somebody else has none of them.
	eli := f.signInAs(t, f.account(t, "eli", api.RoleOwner))
	if h, _ := signs(body(t, f.get(t, eli, "/tokens", nil))); h != 2 {
		t.Error("another person sees the sign")
	}

	// The entry leads to what is counted, and the two pages to each other.
	if !strings.Contains(page, `class="nav-item" href="/notifications"`) {
		t.Error("the sidebar's Notifications does not open the inbox")
	}
	for path, current := range map[string]string{"/notifications": "Inbox", "/notify": "Channels and rules"} {
		page := body(t, f.get(t, c, path, nil))
		if !strings.Contains(page, `aria-current="page">`+current+"</a>") || !strings.Contains(page, `class="tab" href="/notify"`) || !strings.Contains(page, `class="tab" href="/notifications"`) {
			t.Errorf("%s has no tabs, or %s is not the current one", path, current)
		}
		if !regexp.MustCompile(`<a class="nav-item" href="/notifications"[^>]*aria-current="page"`).MatchString(page) {
			t.Errorf("%s: Notifications is not the current entry", path)
		}
	}

	// Who may read the channels, and change none, gets the tab to them.
	vera := f.signInAs(t, f.account(t, "vera", api.RoleViewer))
	if page := body(t, f.get(t, vera, "/notifications", nil)); !strings.Contains(page, `class="tab" href="/notify"`) {
		t.Error("a viewer's inbox has no tab to the channels")
	}
	if res := f.get(t, vera, "/notify", nil); res.StatusCode != http.StatusOK {
		t.Errorf("a viewer's /notify: %d", res.StatusCode)
	}

	// Asking is no use of the session: one left alone ends all the same.
	now := time.Now()
	f.sessions.Now = func() time.Time { return now }
	body(t, f.get(t, c, "/tokens", nil))
	for range 13 {
		now = now.Add(time.Hour)
		f.get(t, c, "/notifications/unread", nil)
	}
	if res := f.get(t, c, "/notifications/unread", map[string]string{"HX-Request": "true"}); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("after 13 hours of asking alone: %d, want the session over", res.StatusCode)
	}
}
