package components

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAgo runs the table that TestBrowserAgo runs against app.js, which
// keeps the words right while a page is open.
func TestAgo(t *testing.T) {
	b, err := os.ReadFile("testdata/ago.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Now   time.Time
		Cases []struct {
			Ago  int
			Want string
		}
	}
	if err := json.Unmarshal(b, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Cases) < 10 {
		t.Fatalf("%d cases", len(table.Cases))
	}
	for _, c := range table.Cases {
		if got := Ago(table.Now.Add(-time.Duration(c.Ago)*time.Second), table.Now); got != c.Want {
			t.Errorf("%d s ago: %q, want %q", c.Ago, got, c.Want)
		}
	}
	if got := Ago(time.Time{}, table.Now); got != "—" {
		t.Errorf("no time: %q, want a dash", got)
	}
}

// TestTime: the exact time stands beside the relative one, for who has no
// mouse to point with, and for paper.
func TestTime(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 20, 0, 0, time.UTC)
	tunis := time.FixedZone("", 3600)
	if got, want := renderString(t, Time(now.Add(-18*time.Minute).In(tunis), now)),
		`<time datetime="2026-12-15T14:02:00Z" data-ago="1080">18 min ago</time><span class="time-exact">2026-12-15 14:02 UTC</span>`; strings.ReplaceAll(got, "> <", "><") != want {
		t.Errorf("Time = %s\nwant %s", got, want)
	}
	// A time that is exact by itself is said once, and nothing changes it.
	if got, want := renderString(t, Time(now.Add(2*time.Hour), now)), `<time datetime="2026-12-15T16:20:00Z">2026-12-15 16:20 UTC</time>`; got != want {
		t.Errorf("in 2 hours: %s\nwant %s", got, want)
	}
	if got, want := renderString(t, Time(now.Add(-39*24*time.Hour), now)), `<time datetime="2026-11-06T14:20:00Z">2026-11-06 14:20 UTC</time>`; got != want {
		t.Errorf("39 days ago: %s\nwant %s", got, want)
	}
	if got := renderString(t, Time(time.Time{}, now)); got != "—" {
		t.Errorf("no time: %q, want a dash", got)
	}
}
