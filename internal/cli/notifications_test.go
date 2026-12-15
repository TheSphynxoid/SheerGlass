package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Against a temporary server: the inbox lists the person's notification,
// marks it read, and a mute is added, listed and removed.
func TestNotificationsCLI(t *testing.T) {
	h, st := realServer(t)
	ctx := context.Background()
	acc, err := st.AccountByName(ctx, "olive")
	if err != nil {
		t.Fatal(err)
	}
	e := store.NotifyEvent{ID: "ev-1", Kind: "node.down", Severity: "critical", Title: "Node box is down", DedupKey: "k",
		At: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}
	sc := allApps(st, api.DefaultOrg)
	if err := sc.PutNotifyEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := sc.AddInbox(ctx, acc.ID, e); err != nil {
		t.Fatal(err)
	}
	if code := h.run("notifications", "--unread"); code != 0 || !strings.Contains(h.stdout.String(), "Node box is down") {
		t.Fatalf("notifications: exit %d: %s %s", code, h.stdout, h.stderr)
	}
	if code := h.run("notifications", "read"); code == 0 {
		t.Error("notifications read with no id and no --all succeeded")
	}
	if code := h.run("notifications", "read", "--all"); code != 0 {
		t.Fatalf("read --all: exit %d: %s", code, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("notifications", "--unread", "--json"); code != 0 || strings.TrimSpace(h.stdout.String()) != "[]" {
		t.Errorf("unread after read --all: exit %d: %s", code, h.stdout)
	}

	if code := h.run("notify", "mute", "--kind", "service.down", "--for", "2h"); code != 0 {
		t.Fatalf("mute: exit %d: %s", code, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("notify", "mutes", "--json"); code != 0 {
		t.Fatalf("mutes: exit %d: %s", code, h.stderr)
	}
	var ms []api.MuteView
	if err := json.Unmarshal(h.stdout.Bytes(), &ms); err != nil || len(ms) != 1 || ms[0].Kind != "service.down" || ms[0].Until.IsZero() {
		t.Fatalf("mutes = %s, %v", h.stdout, err)
	}
	if code := h.run("notify", "unmute", ms[0].ID); code != 0 {
		t.Fatalf("unmute: exit %d: %s", code, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("notify", "mutes", "--json"); code != 0 || strings.TrimSpace(h.stdout.String()) != "[]" {
		t.Errorf("mutes after unmute: exit %d: %s", code, h.stdout)
	}
}

// A cell holds nothing a terminal would act on: no break, no colour, no
// other control or format character.
func TestOneLineCell(t *testing.T) {
	for in, want := range map[string]string{
		"two\nlines\r\tand a tab":              "two lines  and a tab",
		"\x1b[31mred\x1b[0m \x07bell\u009b2J":  "[31mred[0m bell2J",
		"\x1b]0;title\x07":                     "]0;title",
		"right-to-left \u202egnp.exe\u2066":    "right-to-left gnp.exe",
		"a line\u2028separator, bad \xff byte": "a line separator, bad  byte",
		"café ✓ 東京":                            "café ✓ 東京",
	} {
		if got := oneLineCell(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
