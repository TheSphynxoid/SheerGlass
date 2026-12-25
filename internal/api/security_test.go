package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The flaw of these tests, with a fix for v0.4 and one for v0.5. Its texts
// hold markup, which the notice allows.
const (
	flawID     = "SG-2026-002"
	flawTitle  = "A <b>crafted</b> name"
	flawAllows = "Read <i>another</i> app's logs."
	flawDo     = "Look for <script>odd</script> names."
)

// flaw is an entry of a notice as JSON; change adjusts it.
func flaw(change func(m map[string]any)) map[string]any {
	m := map[string]any{"id": flawID, "advisory": "GHSA-abcd-1234-wxyz", "severity": "high",
		"title": flawTitle, "allows": flawAllows, "do": flawDo,
		"affected": []map[string]string{{"from": "v0.4.0", "to": "v0.4.4"}, {"from": "v0.5.0", "to": "v0.5.0"}},
		"fixed":    []string{"v0.4.5", "v0.5.1"}, "fixed_from": "v0.5.1"}
	if change != nil {
		change(m)
	}
	return m
}

func noticeJSON(t *testing.T, serial int, fixes ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"format": 1, "serial": serial, "issued": "2026-12-15", "fixes": fixes})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// secFixture is a box with a clock of its own and a security.json.
type secFixture struct {
	*routeFixture
	paths UpdatePaths
	now   time.Time
}

func newSecFixture(t *testing.T, running string, settings map[string]any) *secFixture {
	t.Helper()
	dir := t.TempDir()
	s := &secFixture{paths: UpdatePaths{Request: dir + "/request.json", Status: dir + "/status.json", Latest: dir + "/latest.json",
		Skipped: dir + "/skipped.json", Security: dir + "/security.json", OldBackups: dir + "/old-backups.json"}}
	s.routeFixture = newRouteFixture(t, func(c *fixtureConf) {
		c.Version, c.UpdatePaths = running, s.paths
		for k, v := range settings {
			c.Settings[k] = v
		}
	})
	s.now = time.Now().UTC().Truncate(time.Second)
	s.svc.clock = func() time.Time { return s.now }
	// The list built in is the tests' own, of serial 1, whatever the
	// release's list holds by now.
	s.svc.builtinNotice = noticeJSON(t, 1)
	s.follows(t, running)
	return s
}

// follows makes the fixture's own node one that was last heard from as
// version, whatever the clock does after that.
func (s *secFixture) follows(t *testing.T, version string) {
	t.Helper()
	if err := allApps(s.st, org).PutNotifyState(context.Background(), store.NotifyState{Key: agentVersionKey(s.nodeID), Data: []byte(version)}); err != nil {
		t.Fatal(err)
	}
}

// write leaves security.json as a good check a minute ago would.
func (s *secFixture) write(t *testing.T, notice []byte, change func(*upgrade.SecurityFile), versions ...string) {
	t.Helper()
	at := s.now.Add(-time.Minute)
	f := upgrade.SecurityFile{CheckedAt: at, OKAt: at, Versions: versions, Notice: notice}
	if change != nil {
		change(&f)
	}
	if err := upgrade.WriteSecurity(s.paths.Security, f); err != nil {
		t.Fatal(err)
	}
}

func (s *secFixture) raw(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(s.paths.Security, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (s *secFixture) state(t *testing.T) *SecurityState {
	t.Helper()
	st, err := s.svc.Security(context.Background(), org)
	if err != nil || st == nil {
		t.Fatalf("Security = %v, %v", st, err)
	}
	return st
}

// warnings are Status's security warnings for the owner.
func (s *secFixture) warnings(t *testing.T) (problem, check []Warning) {
	t.Helper()
	st, err := s.svc.Status(context.Background(), adminOf(org))
	if err != nil {
		t.Fatal(err)
	}
	return warningsOf(st.Warnings, WarnSecurityProblem), warningsOf(st.Warnings, WarnSecurityCheck)
}

// pass watches and routes at now, and returns the security events raised,
// as "kind:id".
func (s *secFixture) pass(t *testing.T) []string {
	t.Helper()
	watchAt(t, s.svc, s.now)
	var out []string
	for _, k := range []notify.Kind{notify.SecurityAffected, notify.SecurityFixed} {
		for _, e := range pendingOf(t, s.fixture, org, true, k) {
			out = append(out, e.Kind+":"+e.Subject)
		}
	}
	routeAt(t, s.svc, s.now)
	slices.Sort(out) // two events of one time come in any order
	return out
}

// Ruling B4's table, row by row.
func TestSecurityState(t *testing.T) {
	problem := func(word string, ago time.Duration) func(*secFixture, *upgrade.SecurityFile) {
		return func(s *secFixture, f *upgrade.SecurityFile) { f.Problem, f.OKAt = word, s.now.Add(-ago) }
	}
	never := func(word string) func(*secFixture, *upgrade.SecurityFile) {
		return func(_ *secFixture, f *upgrade.SecurityFile) { f.Problem, f.OKAt = word, time.Time{} }
	}
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name, running string
		missing       bool
		change        func(*secFixture, *upgrade.SecurityFile)
		want, reason  string
		warns         bool // a status warning about the check
	}{
		// A known entry covers this version: affected, whatever the check.
		{name: "affected", running: "v0.4.0", want: "affected"},
		{name: "affected, the last check failed", running: "v0.4.0", change: problem("signature", 10*day), want: "affected", reason: "signed", warns: true},
		{name: "affected, no success for long", running: "v0.4.4", change: problem("unreachable", 10*day), want: "affected", reason: "3 days", warns: true},
		// No entry covers it, and a check succeeded in the last 3 days.
		{name: "not affected", running: "v0.4.5", want: "not_affected"},
		{name: "not affected, 3 days to the second", running: "v0.4.5", change: problem("", 3*day), want: "not_affected"},
		{name: "not affected, unreachable since", running: "v0.4.5", change: problem("unreachable", 2*day), want: "not_affected"},
		// Unknown.
		{name: "never checked", running: "v0.4.5", missing: true, want: "unknown", reason: "first check"},
		{name: "never succeeded", running: "v0.4.5", change: never("unreachable"), want: "unknown", reason: "no usable answer", warns: true},
		{name: "no success for 3 days", running: "v0.4.5", change: problem("", 3*day+time.Second), want: "unknown", reason: "3 days", warns: true},
		{name: "unreachable for 3 days", running: "v0.4.5", change: problem("unreachable", 3*day+time.Second), want: "unknown", reason: "3 days", warns: true},
		{name: "wrong signature", running: "v0.4.5", change: problem("signature", time.Hour), want: "unknown", reason: "signed", warns: true},
		{name: "malformed", running: "v0.4.5", change: problem("malformed", time.Hour), want: "unknown", reason: "own rules", warns: true},
		{name: "newer format", running: "v0.4.5", change: problem("format", time.Hour), want: "unknown", reason: "newer format", warns: true},
		{name: "older", running: "v0.4.5", change: problem("older", time.Hour), want: "unknown", reason: "hiding", warns: true},
		// A build that is no release.
		{name: "a build after an affected release", running: "v0.4.4+3.gabc1234", want: "affected"},
		{name: "a build after a fixed release", running: "v0.4.5+3.gabc1234", want: "unknown", reason: "development build", warns: true},
		{name: "a build of no release", running: "dev", want: "unknown", reason: "development build", warns: true},
		{name: "the list does not say", running: "v0.4.5", change: func(_ *secFixture, f *upgrade.SecurityFile) {
			f.Notice = []byte(`{"format":1,"serial":1000000,"issued":"2026-12-15","fixes":[{"id":"SG-2026-002","severity":"low","title":"t","allows":"a","do":"d",
				"affected":[{"from":"v0.3.0","to":"v0.3.1"}],"fixed":["v0.3.2"],"fixed_from":""}]}`)
		}, want: "unknown", reason: "does not say", warns: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, tc.running, nil)
			if !tc.missing {
				s.write(t, noticeJSON(t, 2, flaw(nil)), func(f *upgrade.SecurityFile) {
					if tc.change != nil {
						tc.change(s, f)
					}
				}, "v0.5.1", "v0.4.5")
			}
			st := s.state(t)
			if st.State != tc.want || (st.Reason == "") != (tc.reason == "") || !strings.Contains(st.Reason, tc.reason) {
				t.Errorf("state %q, reason %q; want %q, %q", st.State, st.Reason, tc.want, tc.reason)
			}
			if (len(st.Fixes) > 0) != (tc.want == "affected") || st.Fixes == nil {
				t.Errorf("fixes = %+v", st.Fixes)
			}
			problem, check := s.warnings(t)
			if (len(problem) > 0) != (tc.want == "affected") || (len(check) > 0) != tc.warns {
				t.Errorf("warnings: %+v, %+v", problem, check)
			}
			if tc.warns && !strings.Contains(check[0].Message, st.Reason) {
				t.Errorf("the warning %q lacks the reason %q", check[0].Message, st.Reason)
			}
		})
	}
}

// The unknown words, and every way the file itself can be wrong, read as
// unknown, warn, and name the command that checks again.
func TestUnreadableIsNeverNotAffected(t *testing.T) {
	okAt := func(s *secFixture, d time.Duration) string { return s.now.Add(d).Format(time.RFC3339) }
	good := string(noticeJSON(t, 2, flaw(nil)))
	for name, body := range map[string]func(s *secFixture) string{
		"empty":                   func(*secFixture) string { return "" },
		"garbage":                 func(*secFixture) string { return "{garbage" },
		"null":                    func(*secFixture) string { return "null" },
		"an empty object":         func(*secFixture) string { return "{}" },
		"a wrong type":            func(*secFixture) string { return `{"ok_at":5}` },
		"too large":               func(*secFixture) string { return `{"x":"` + strings.Repeat("x", 600<<10) + `"}` },
		"a success without list":  func(s *secFixture) string { return `{"ok_at":"` + okAt(s, -time.Hour) + `","versions":[]}` },
		"an unknown word":         func(s *secFixture) string { return secFile(okAt(s, -time.Hour), "expired", good) },
		"an unknown word of ours": func(s *secFixture) string { return secFile(okAt(s, -time.Hour), "Signature", good) },
		"dated in the future":     func(s *secFixture) string { return secFile(okAt(s, time.Hour), "", good) },
		"never in order":          func(*secFixture) string { return secFile("0001-01-01T00:00:00Z", "", good) },
		"a malformed list":        func(s *secFixture) string { return secFile(okAt(s, -time.Hour), "", `{"format":1}`) },
		"a list of a newer format": func(s *secFixture) string {
			return secFile(okAt(s, -time.Hour), "", strings.Replace(good, `"format":1`, `"format":2`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSecFixture(t, "v0.4.5", nil)
			s.raw(t, body(s))
			st := s.state(t)
			if st.State != "unknown" || !strings.Contains(st.Reason, "systemctl start sheerglass-update-check.service") {
				t.Errorf("state %q, reason %q", st.State, st.Reason)
			}
			if st.CheckedAt != nil && st.CheckedAt.After(s.now) {
				t.Errorf("checked at %v, in the future", st.CheckedAt)
			}
			if _, check := s.warnings(t); len(check) != 1 {
				t.Errorf("warnings: %+v", check)
			}
			// What the file may hold never leaves it.
			if strings.Contains(st.Reason, "expired") || strings.Contains(st.Reason, "garbage") {
				t.Errorf("the reason quotes the file: %q", st.Reason)
			}
		})
	}
	// A directory in its place: a read error that is not "missing".
	s := newSecFixture(t, "v0.4.5", nil)
	if err := os.Mkdir(s.paths.Security, 0o755); err != nil {
		t.Fatal(err)
	}
	if st := s.state(t); st.State != "unknown" || !strings.Contains(st.Reason, "can't be read") {
		t.Errorf("a directory: %+v", st)
	}
}

func secFile(okAt, problem, notice string) string {
	return fmt.Sprintf(`{"checked_at":%q,"ok_at":%q,"problem":%q,"versions":["v0.4.5"],"notice":%s}`, okAt, okAt, problem, notice)
}

// The list built in counts until the kept one is newer, in both
// directions.
func TestTheNewerListCounts(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	s.svc.builtinNotice = noticeJSON(t, 5, flaw(nil))
	if st := s.state(t); st.State != "affected" {
		t.Errorf("never online: %+v", st)
	}
	none := flaw(func(m map[string]any) {
		m["affected"] = []map[string]string{{"from": "v0.1.0", "to": "v0.1.0"}}
		m["fixed"], m["fixed_from"] = []string{"v0.1.1"}, "v0.1.1"
	})
	s.write(t, noticeJSON(t, 4, none), nil, "v0.4.0")
	if st := s.state(t); st.State != "affected" {
		t.Errorf("an older kept list: %+v", st)
	}
	s.write(t, noticeJSON(t, 6, none), nil, "v0.4.0")
	if st := s.state(t); st.State != "not_affected" {
		t.Errorf("a newer kept list: %+v", st)
	}
}

// A check that never finishes does not stay silent: a day after the first
// pass of this version without the file, it is a warning. An upgrade starts
// the day again, a restart does not.
func TestNoCheckForADayWarns(t *testing.T) {
	s := newSecFixture(t, "v0.4.5", nil)
	quiet := func(when string) {
		t.Helper()
		s.pass(t)
		if _, check := s.warnings(t); len(check) != 0 {
			t.Errorf("%s: %+v", when, check)
		}
	}
	quiet("at first")
	s.now = s.now.Add(23 * time.Hour)
	restartWatch(s.svc)
	quiet("after 23 hours and a restart")
	s.now = s.now.Add(time.Hour)
	if _, check := s.warnings(t); len(check) != 1 || !strings.Contains(check[0].Message, "sheerglass-update-check.service") {
		t.Errorf("after a day: %+v", check)
	}
	if st := s.state(t); st.State != "unknown" || !strings.Contains(st.Reason, "a day") {
		t.Errorf("after a day: %+v", st)
	}
	s.svc.version = "v0.4.6"
	quiet("after an upgrade")
}

// One critical event per fix, sent again every 7 days, none after a
// restart; the update closes it.
func TestAffectedRaisesOnce(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	second := flaw(func(m map[string]any) { m["id"], m["severity"] = "SG-2026-003", "low" })
	s.write(t, noticeJSON(t, 2, flaw(nil), second), nil, "v0.4.5", "v0.4.0")
	start := s.now
	both := []string{"security.affected:" + flawID, "security.affected:SG-2026-003"}
	watchAt(t, s.svc, s.now)
	es := pendingOf(t, s.fixture, org, true, notify.SecurityAffected)
	if len(es) != 2 {
		t.Fatalf("raised %+v", es)
	}
	text := ""
	for _, e := range es {
		if e.Subject == flawID {
			text = e.Body
		}
		if e.Severity != "critical" || !e.Box || !strings.Contains(e.Title, e.Subject) || strings.Contains(e.Title, flawTitle) {
			t.Errorf("event %+v", e)
		}
	}
	for _, want := range []string{flawTitle, flawAllows, flawDo, "high", "v0.4.0", "Install v0.4.5", "sheerglass upgrade --to v0.4.5",
		"https://github.com/TheSphynxoid/SheerGlass/security/advisories/GHSA-abcd-1234-wxyz"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	routeAt(t, s.svc, s.now)

	for _, d := range []time.Duration{time.Hour, 3 * 24 * time.Hour, 7*24*time.Hour - time.Minute} {
		s.now = start.Add(d)
		restartWatch(s.svc)
		if got := s.pass(t); len(got) != 0 {
			t.Errorf("after %v: raised %v", d, got)
		}
	}
	s.now = start.Add(7 * 24 * time.Hour)
	restartWatch(s.svc)
	if got := s.pass(t); !slices.Equal(got, both) {
		t.Errorf("after 7 days: raised %v", got)
	}

	// The answer goes to unknown: that closes nothing, whatever makes it so.
	s.svc.version = "v0.4.5"
	restartWatch(s.svc)
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("no good check for 7 days: raised %v", got)
	}
	s.write(t, noticeJSON(t, 2, flaw(nil), second), func(f *upgrade.SecurityFile) { f.Problem = "older" }, "v0.4.5")
	restartWatch(s.svc)
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("a problem: raised %v", got)
	}
	s.write(t, noticeJSON(t, 2, flaw(nil), second), nil, "v0.4.5")
	s.svc.version = "v0.4.5+1.gabc1234"
	restartWatch(s.svc)
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("a development build: raised %v", got)
	}
	// Not affected: each is closed, once.
	s.svc.version = "v0.4.5"
	s.follows(t, "v0.4.5")
	restartWatch(s.svc)
	if got := s.pass(t); !slices.Equal(got, []string{"security.fixed:" + flawID, "security.fixed:SG-2026-003"}) {
		t.Errorf("after the update: raised %v", got)
	}
	restartWatch(s.svc)
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("closed twice: %v", got)
	}
}

// One of two flaws is fixed: its alert closes, the other's stays.
func TestOneOfTwoFixed(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	later := flaw(func(m map[string]any) {
		m["id"] = "SG-2026-003"
		m["affected"] = []map[string]string{{"from": "v0.4.0", "to": "v0.4.5"}, {"from": "v0.5.0", "to": "v0.5.0"}}
		m["fixed"] = []string{"v0.4.6", "v0.5.1"}
	})
	s.write(t, noticeJSON(t, 2, flaw(nil), later), nil, "v0.4.5")
	if got := s.pass(t); len(got) != 2 {
		t.Fatalf("raised %v", got)
	}
	s.svc.version = "v0.4.5"
	s.follows(t, "v0.4.5")
	s.now = s.now.Add(time.Hour)
	restartWatch(s.svc)
	if got := s.pass(t); !slices.Equal(got, []string{"security.fixed:" + flawID}) {
		t.Errorf("raised %v", got)
	}
}

// With automatic patches on the alert still comes, and says that the patch
// will be installed; but not of one that it will not install.
func TestAutomaticPatchAndAlert(t *testing.T) {
	const itself = "SheerGlass will install v0.4.5 by itself"
	for _, tc := range []struct {
		name     string
		auto     bool
		versions []string
		prepare  func(*testing.T, *secFixture)
		want     bool
	}{
		{"on", true, []string{"v0.5.1", "v0.4.5"}, nil, true},
		{"on, requested already", true, []string{"v0.4.5"}, func(t *testing.T, s *secFixture) {
			if err := upgrade.WriteRequest(s.paths.Request, upgrade.Request{Version: "v0.4.5", Auto: true, By: "auto"}); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"on, the request is stuck", true, []string{"v0.4.5"}, func(t *testing.T, s *secFixture) {
			if err := upgrade.WriteRequest(s.paths.Request, upgrade.Request{Version: "v0.4.5", Auto: true, By: "auto"}); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-UpdateStuckAfter - time.Minute)
			if err := os.Chtimes(s.paths.Request, old, old); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"on, another version is requested", true, []string{"v0.5.1", "v0.4.5"}, func(t *testing.T, s *secFixture) {
			if err := upgrade.WriteRequest(s.paths.Request, upgrade.Request{Version: "v0.5.1", By: "olga"}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"on, another version is being installed", true, []string{"v0.5.1", "v0.4.5"}, func(t *testing.T, s *secFixture) {
			if err := upgrade.WriteStatus(s.paths.Status, upgrade.Status{State: upgrade.StateUpgrading, From: "v0.4.0", To: "v0.5.1", At: s.now}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"off", false, []string{"v0.5.1", "v0.4.5"}, nil, false},
		{"on, tried and rolled back", true, []string{"v0.4.5"}, func(t *testing.T, s *secFixture) {
			if err := upgrade.WriteStatus(s.paths.Status, upgrade.Status{State: upgrade.StateRolledBack, From: "v0.4.0", To: "v0.4.5", At: s.now, Backup: "/b"}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"on, skipped", true, []string{"v0.4.5"}, func(t *testing.T, s *secFixture) {
			if _, err := upgrade.AddSkipped(s.paths.Skipped, "v0.4.5", upgrade.SkipManualRollback, s.now); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"on, the skipped list can't be read", true, []string{"v0.4.5"}, func(t *testing.T, s *secFixture) {
			if err := os.WriteFile(s.paths.Skipped, []byte("{"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"on, only a new minor", true, []string{"v0.5.1"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": tc.auto})
			s.write(t, noticeJSON(t, 2, flaw(nil)), nil, tc.versions...)
			if tc.prepare != nil {
				tc.prepare(t, s)
			}
			watchAt(t, s.svc, s.now)
			es := pendingOf(t, s.fixture, org, true, notify.SecurityAffected)
			if len(es) != 1 {
				t.Fatalf("raised %+v", es)
			}
			if strings.Contains(es[0].Body, itself) != tc.want {
				t.Errorf("the text:\n%s", es[0].Body)
			}
			if f := s.state(t).Fixes[0]; f.Automatic != tc.want {
				t.Errorf("fix %+v", f)
			}
		})
	}
}

// Which version is offered: one that is published and has the fix, of the
// running minor first.
func TestInstallVersion(t *testing.T) {
	for _, tc := range []struct {
		name, running string
		versions      []string
		change        func(map[string]any)
		install       string
		byHand        bool
		pending, next string
	}{
		// A new minor's fix does not stand in for the own one to come.
		{"the own fix comes first", "v0.4.0", []string{"v0.4.4"}, func(m map[string]any) {
			m["fixed"] = []string{"v0.5.1", "v0.4.5"}
		}, "", false, "v0.4.5", "v0.4.5 fixes this and is being published."},
		{"no own fix: the first of a new minor", "v0.4.0", []string{"v0.4.4"}, func(m map[string]any) {
			m["fixed"] = []string{"v0.6.0", "v0.5.1"}
		}, "", false, "v0.5.1", "v0.5.1 fixes this and is being published."},
		{"own minor first", "v0.4.0", []string{"v0.5.1", "v0.4.5", "v0.4.4"}, nil, "v0.4.5", false, "", "Install v0.4.5. Run `sheerglass upgrade --to v0.4.5`."},
		{"a later patch has it too", "v0.4.0", []string{"v0.4.6", "v0.4.5"}, nil, "v0.4.6", false, "", "Install v0.4.6"},
		{"only a new minor", "v0.4.0", []string{"v0.5.1", "v0.5.0", "v0.4.4"}, nil, "v0.5.1", true, "v0.4.5", "needs a person"},
		{"the new minor is affected too", "v0.4.0", []string{"v0.5.0", "v0.4.4"}, nil, "", false, "v0.4.5", "v0.4.5 fixes this and is being published."},
		{"no fix yet", "v0.4.0", []string{"v0.4.4"}, func(m map[string]any) { m["fixed"], m["fixed_from"] = []string{}, "" }, "", false, "", "No release fixes this yet."},
		{"limited", "v0.4.4", []string{"v0.4.4"}, func(m map[string]any) {
			m["fixed"], m["fixed_from"], m["limited"] = []string{}, "", []string{"v0.4.4"}
		}, "", false, "", "limits the problem"},
		{"a patch limits it", "v0.4.0", []string{"v0.4.4", "v0.4.3"}, func(m map[string]any) {
			m["fixed"], m["fixed_from"], m["limited"] = []string{}, "", []string{"v0.4.3", "v0.4.4"}
		}, "v0.4.4", false, "", "v0.4.4 limits this problem, but does not fix it: a fix is still to come. Run `sheerglass upgrade --to v0.4.4`."},
		{"a patch limits it, the fix is coming", "v0.4.0", []string{"v0.4.4"}, func(m map[string]any) {
			m["fixed"], m["fixed_from"], m["limited"] = []string{"v0.6.0"}, "v0.6.0", []string{"v0.4.4"}
		}, "v0.4.4", false, "v0.6.0", "a fix is still to come. Run `sheerglass upgrade --to v0.4.4`. v0.6.0 fixes this and is being published."},
		{"a new minor limits it", "v0.4.0", []string{"v0.5.0", "v0.4.4"}, func(m map[string]any) {
			m["fixed"], m["fixed_from"], m["limited"] = []string{}, "", []string{"v0.5.0"}
		}, "v0.5.0", true, "", "v0.5.0 limits this problem, but does not fix it: a fix is still to come. It is a new minor version, so it needs a person. Run"},
		{"fixed in a new minor, limited in the own one", "v0.4.0", []string{"v0.6.0", "v0.4.4"}, func(m map[string]any) {
			m["fixed"], m["fixed_from"], m["limited"] = []string{"v0.6.0"}, "v0.6.0", []string{"v0.4.4"}
		}, "v0.6.0", true, "", "v0.4.4 limits this without a new minor version, but does not fix it. To install that instead, run `sheerglass upgrade --to v0.4.4`."},
		{"a development build", "v0.4.4+2.gabc1234", []string{"v0.4.5"}, nil, "v0.4.5", true, "", "Install v0.4.5 by hand"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, tc.running, nil)
			s.write(t, noticeJSON(t, 2, flaw(tc.change)), nil, tc.versions...)
			f := s.state(t).Fixes[0]
			if f.InstallVersion != tc.install || f.ByHand != tc.byHand || f.PendingVersion != tc.pending {
				t.Errorf("fix %+v", f)
			}
			if next := f.Next(tc.running); !strings.Contains(next, tc.next) {
				t.Errorf("next: %q, want %q", next, tc.next)
			}
			if f.Limits != strings.Contains(tc.name, "limits it") {
				t.Errorf("limits = %v", f.Limits)
			}
			if f.Limited != (tc.name == "limited") {
				t.Errorf("limited = %v", f.Limited)
			}
		})
	}
}

// Who is told which flaw this server has: the operators, and whoever sees
// the default organisation's update notice.
func TestSecurityAudience(t *testing.T) {
	ctx := context.Background()
	s := newSecFixture(t, "v0.4.0", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	viewer := func(o string, scope authz.BindingScope) Actor {
		return Actor{Org: o, Name: "val", Source: "cli", Access: authz.Principal{Org: o, Account: "val",
			Bindings: []authz.Binding{{Role: RoleViewer, Scope: scope}}}}
	}
	app, err := allApps(s.st, org).EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	whole, onApp := authz.BindingScope{Kind: authz.ScopeOrg}, authz.BindingScope{Kind: authz.ScopeApp, App: app.ID}
	operator := func(a Actor) Actor { a.Operator = true; return a }
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		a      Actor
		status bool // may call GET /v1/update at all
		want   bool
	}{
		{"a reader of the default organisation", ctx, viewer(org, whole), true, true},
		{"an operator in another organisation", ctx, operator(viewer(s.o1, whole)), true, true},
		{"an operator with a role on one app", ctx, operator(viewer(org, onApp)), false, true},
		{"another organisation", ctx, viewer(s.o1, whole), true, false},
		{"an app-scoped member", ctx, viewer(org, onApp), false, false},
		{"a reader on the public listener", WithPublic(ctx), viewer(org, whole), true, false},
		{"an operator on the public listener", WithPublic(ctx), operator(viewer(org, whole)), true, false},
	} {
		st, err := s.svc.Status(tc.ctx, tc.a)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := len(warningsOf(st.Warnings, WarnSecurityProblem)) > 0; got != tc.want {
			t.Errorf("%s: status tells %v, want %v", tc.name, got, tc.want)
		}
		if !tc.status {
			continue
		}
		info, err := s.svc.UpdateInfo(tc.ctx, tc.a)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := info.Security != nil; got != tc.want {
			t.Errorf("%s: the update info tells %v, want %v", tc.name, got, tc.want)
		}
	}
	if st, err := s.svc.Security(ctx, s.o1); st != nil || err != nil {
		t.Errorf("Security of another organisation = %+v, %v", st, err)
	}
	if st, err := s.svc.BoxSecurity(ctx, viewer(org, whole)); st != nil || errCode(err) != http.StatusForbidden {
		t.Errorf("BoxSecurity for no operator = %+v, %v", st, err)
	}
	if st, err := s.svc.BoxSecurity(WithPublic(ctx), operator(viewer(org, whole))); st != nil || err != nil {
		t.Errorf("BoxSecurity on the public listener = %+v, %v", st, err)
	}
	// Not signed in.
	_, err = testClient(t, s.http.URL, "").Update(ctx)
	wantStatus(t, err, http.StatusUnauthorized)
	// The alert reaches operators alone.
	op := putMember(t, s.st, s.o2, "olga", RoleViewer, true)
	if err := s.st.SetAccountTOTP(ctx, op.ID, totpConfirmed); err != nil {
		t.Fatal(err)
	}
	s.pass(t)
	for name, acc := range s.people {
		if got := s.inbox(t, org, acc.ID, true); len(got) != 0 {
			t.Errorf("%s is told %v", name, got)
		}
	}
	if got := s.inbox(t, org, op.ID, true); !slices.Contains(got, "security.affected:"+flawID) {
		t.Errorf("the operator is told %v", got)
	}
}

// The notice's texts are text: an email escapes their markup; the log and
// the audit log have none of them.
func TestNoticeTextIsText(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	s := newSecFixture(t, "v0.4.0", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	watchAt(t, s.svc, s.now)
	es := pendingOf(t, s.fixture, org, true, notify.SecurityAffected)
	if len(es) != 1 {
		t.Fatalf("raised %+v", es)
	}
	m := notify.Render(eventOf(org, es[0]), "")
	for _, want := range []string{"A &lt;b&gt;crafted&lt;/b&gt; name", "Read &lt;i&gt;another&lt;/i&gt; app&#39;s logs.", "&lt;script&gt;odd&lt;/script&gt;"} {
		if !strings.Contains(m.HTML, want) {
			t.Errorf("the mail lacks %q:\n%s", want, m.HTML)
		}
	}
	if strings.Contains(m.HTML, "<b>") || strings.Contains(m.HTML, "<script") || strings.Contains(m.Subject, "<") {
		t.Errorf("markup in the mail: %s\n%s", m.Subject, m.HTML)
	}
	routeAt(t, s.svc, s.now)
	s.warnings(t)
	if _, err := s.owner.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{org, platformOrg} {
		entries, err := s.log.List(context.Background(), allApps(s.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(entries)
		logs.Write(b)
	}
	for _, text := range []string{"crafted", "another", "odd"} {
		if strings.Contains(logs.String(), text) {
			t.Errorf("a log holds %q", text)
		}
	}
}

// entry is a flaw with its own id, severity and ranges.
func entry(id, severity, from, to string, fixed ...string) map[string]any {
	return flaw(func(m map[string]any) {
		m["id"], m["severity"] = id, severity
		m["affected"] = []map[string]string{{"from": from, "to": to}}
		m["fixed"], m["fixed_from"] = fixed, fixed[len(fixed)-1]
	})
}

// The version named is free of every known problem, if one is.
func TestInstallVersionIsFreeOfTheOthers(t *testing.T) {
	a := entry("SG-2026-001", "high", "v0.4.0", "v0.4.4", "v0.4.5")
	// Only v0.4.5 has b, so this server does not show it.
	b := entry("SG-2026-002", "critical", "v0.4.5", "v0.4.5", "v0.5.0")
	low := entry("SG-2026-003", "low", "v0.4.0", "v0.5.9", "v0.6.0")
	newLow := entry("SG-2026-004", "low", "v0.4.5", "v0.5.9", "v0.6.0")
	onlyLow := entry("SG-2026-005", "low", "v0.4.0", "v0.4.4", "v0.4.5")
	for _, tc := range []struct {
		name     string
		fixes    []map[string]any
		versions []string
		install  []string // of each problem, the worst first
		remain   bool
	}{
		{"a new minor without any", []map[string]any{a, b}, []string{"v0.5.1", "v0.4.5"}, []string{"v0.5.1"}, false},
		{"none is free: the one that fixes the worst", []map[string]any{low, a}, []string{"v0.4.5", "v0.4.4"}, []string{"v0.4.5", ""}, true},
		{"none is free, and the own minor is as good", []map[string]any{a, newLow}, []string{"v0.5.1", "v0.4.5"}, []string{"v0.4.5"}, true},
		{"never to a worse one", []map[string]any{onlyLow, b}, []string{"v0.4.5"}, []string{""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, "v0.4.0", nil)
			s.write(t, noticeJSON(t, 2, tc.fixes...), nil, tc.versions...)
			st := s.state(t)
			var got []string
			for _, f := range st.Fixes {
				got = append(got, f.InstallVersion)
			}
			if !slices.Equal(got, tc.install) {
				t.Fatalf("install %q, want %q", got, tc.install)
			}
			if f := st.Fixes[0]; f.OthersRemain != tc.remain || strings.Contains(f.Short(), "still has other known problems") != tc.remain ||
				strings.Contains(f.Next("v0.4.0"), "still has other known problems") != tc.remain {
				t.Errorf("others remain = %v: %q, %q", f.OthersRemain, f.Short(), f.Next("v0.4.0"))
			}
		})
	}
}

// The problems come worst first, whatever their order in the list.
func TestWorstFirst(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	var es []map[string]any
	for i, sev := range []string{"medium", "critical", "low", "high"} {
		es = append(es, entry(fmt.Sprintf("SG-2026-%03d", i+1), sev, "v0.4.0", "v0.4.4", "v0.4.5"))
	}
	s.write(t, noticeJSON(t, 2, es...), nil, "v0.4.5")
	var got []string
	for _, f := range s.state(t).Fixes {
		got = append(got, f.Severity)
	}
	if !slices.Equal(got, []string{"critical", "high", "medium", "low"}) {
		t.Errorf("order: %v", got)
	}
}

// checkedLater leaves notice as a good check at the fixture's time would.
func (s *secFixture) checkedLater(t *testing.T, d time.Duration) {
	t.Helper()
	s.now = s.now.Add(d)
	restartWatch(s.svc)
}

// A list older than one this server has seen says nothing: the answer is
// unknown, and the alert stays and comes again, also after a restart.
func TestAnOlderListClosesNothing(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	other := entry("SG-2026-001", "low", "v0.3.0", "v0.3.1", "v0.3.2")
	s.write(t, noticeJSON(t, 5, other, flaw(nil)), nil, "v0.4.5")
	if got := s.pass(t); len(got) != 1 {
		t.Fatalf("raised %v", got)
	}
	unknown := func(step string) {
		t.Helper()
		st := s.state(t)
		if st.State != "unknown" || !strings.Contains(st.Reason, flawID) {
			t.Errorf("%s: state %+v", step, st)
		}
		if _, check := s.warnings(t); len(check) != 1 {
			t.Errorf("%s: warnings %+v", step, check)
		}
	}
	// Lower, though it names the flaw as fixed by then.
	s.checkedLater(t, time.Hour)
	s.write(t, noticeJSON(t, 4, other), nil, "v0.4.5")
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("an older list: raised %v", got)
	}
	unknown("an older list")
	if st := s.state(t); !strings.Contains(st.Reason, "older") || st.CheckedAt != nil {
		t.Errorf("an older list: %+v", st)
	}
	// After the update it still can't say so.
	s.svc.version = "v0.4.5"
	s.write(t, noticeJSON(t, 4, flaw(nil)), nil, "v0.4.5")
	restartWatch(s.svc)
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("an older list after the update: raised %v", got)
	}
	unknown("after the update")

	s.svc.version = "v0.4.0"
	s.checkedLater(t, 7*24*time.Hour)
	s.write(t, noticeJSON(t, 4, other), nil, "v0.4.5")
	watchAt(t, s.svc, s.now)
	es := pendingOf(t, s.fixture, org, true, notify.SecurityAffected)
	if len(es) != 1 || es[0].Subject != flawID || !strings.Contains(es[0].Body, "not known") || !strings.Contains(es[0].Body, "older") {
		t.Errorf("after 7 days: %+v", es)
	}
	routeAt(t, s.svc, s.now)

	// The newest list again, and the update: closed.
	s.svc.version = "v0.4.5"
	s.follows(t, "v0.4.5")
	s.checkedLater(t, time.Hour)
	s.write(t, noticeJSON(t, 5, other, flaw(nil)), nil, "v0.4.5")
	if got := s.pass(t); !slices.Equal(got, []string{"security.fixed:" + flawID}) {
		t.Errorf("the newest list: raised %v", got)
	}
	if st := s.state(t); st.State != "not_affected" || st.Reason != "" {
		t.Errorf("the newest list: %+v", st)
	}
}

// No alert is needed: a server that was never affected remembers too.
func TestAnOlderListIsUnknownWithoutAnAlert(t *testing.T) {
	s := newSecFixture(t, "v0.4.5", nil)
	s.write(t, noticeJSON(t, 5, flaw(nil)), nil, "v0.4.5")
	s.pass(t)
	s.write(t, noticeJSON(t, 4, flaw(nil)), nil, "v0.4.5")
	if st := s.state(t); st.State != "unknown" || !strings.Contains(st.Reason, "older") {
		t.Errorf("state %+v", st)
	}
	// A later pass does not lower what is remembered.
	s.checkedLater(t, time.Hour)
	s.pass(t)
	if st := s.state(t); st.State != "unknown" {
		t.Errorf("state %+v", st)
	}
}

// Only a list from the checked file is remembered: neither the built-in one,
// whose build may be nobody's release, nor one that can't be read.
func TestOnlyACheckedListIsRemembered(t *testing.T) {
	s := newSecFixture(t, "v0.4.5", nil)
	good := s.svc.builtinNotice
	s.svc.builtinNotice = noticeJSON(t, 900, flaw(nil))
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	s.pass(t)
	s.raw(t, `{"checked_at":"2026-12-15T12:00:00Z","ok_at":"2026-12-15T12:00:00Z","versions":["v0.4.5"],"notice":{"format":1,"serial":901}}`)
	s.checkedLater(t, time.Hour)
	s.pass(t)
	s.svc.builtinNotice = good
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	if st := s.state(t); st.State != "not_affected" {
		t.Errorf("state %+v", st)
	}
}

// A database restored from before the newest list knows no higher serial.
// The file does, and an open alert that the list does not name counts too:
// no entry is ever taken out of the list.
func TestRestoredDatabaseIsNoAllClear(t *testing.T) {
	ctx := context.Background()
	s := newSecFixture(t, "v0.4.0", nil)
	other := entry("SG-2026-001", "low", "v0.3.0", "v0.3.1", "v0.3.2")
	s.write(t, noticeJSON(t, 5, other, flaw(nil)), nil, "v0.4.5")
	s.pass(t)
	if err := s.svc.watchScope(org).DeleteNotifyState(ctx, seenSerialKey); err != nil {
		t.Fatal(err)
	}
	if st := s.state(t); st.State != "affected" {
		t.Errorf("with the file: %+v", st)
	}
	s.write(t, noticeJSON(t, 4, other), nil, "v0.4.5")
	s.checkedLater(t, time.Hour)
	if got := s.pass(t); len(got) != 0 {
		t.Errorf("raised %v", got)
	}
	if st := s.state(t); st.State != "unknown" || !strings.Contains(st.Reason, flawID) {
		t.Errorf("without the serial: %+v", st)
	}
	// The other way round, the database is ahead of a new box's file.
	if err := s.svc.watchScope(org).PutNotifyState(ctx, store.NotifyState{Key: seenSerialKey, Data: []byte("not a number")}); err != nil {
		t.Fatal(err)
	}
	s.svc.version = "v0.3.2"
	if st := s.state(t); st.State != "unknown" || !strings.Contains(st.Reason, "remembers") {
		t.Errorf("a serial that can't be read: %+v", st)
	}
}

// The file goes while an alert is open: a warning at once, not after a day.
func TestALostFileWarnsAtOnce(t *testing.T) {
	for _, builtin := range []bool{false, true} {
		s := newSecFixture(t, "v0.4.0", nil)
		if builtin { // raised by the built-in list: no file was ever there
			s.svc.builtinNotice = noticeJSON(t, 900, flaw(nil))
		} else {
			s.write(t, noticeJSON(t, 900, flaw(nil)), nil, "v0.4.5")
		}
		if got := s.pass(t); len(got) != 1 {
			t.Fatalf("raised %v", got)
		}
		if builtin {
			s.svc.version = "v0.4.5"
		} else if err := os.Remove(s.paths.Security); err != nil {
			t.Fatal(err)
		}
		st := s.state(t)
		if _, check := s.warnings(t); st.State != "unknown" || len(check) != 1 || !strings.Contains(check[0].Message, flawID) ||
			!strings.Contains(check[0].Message, "systemctl start sheerglass-update-check.service") {
			t.Errorf("builtin %v: %+v, %+v", builtin, st, check)
		}
		s.checkedLater(t, 7*24*time.Hour)
		if got := s.pass(t); !slices.Equal(got, []string{"security.affected:" + flawID}) {
			t.Errorf("builtin %v: after 7 days: %v", builtin, got)
		}
	}
}

// The clock was ahead when the missing check was first noted.
func TestMissingCheckNotedInTheFuture(t *testing.T) {
	s := newSecFixture(t, "v0.4.5", nil)
	right := s.now
	s.now = right.Add(365 * 24 * time.Hour)
	s.pass(t)
	s.now = right
	restartWatch(s.svc)
	s.pass(t)
	s.checkedLater(t, 25*time.Hour)
	s.pass(t)
	if _, check := s.warnings(t); len(check) != 1 {
		t.Errorf("a day after the clock was set right: %+v", check)
	}
}

// What only adds to the answer does not take it away.
func TestAnswerWithoutSettings(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": true})
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	s.svc.settings = settings.NewHolder(org, func(context.Context, string) (*settings.Snapshot, error) { return nil, errors.New("no settings") })
	if st := s.state(t); st.State != "affected" || st.Fixes[0].Automatic || st.Fixes[0].InstallVersion != "v0.4.5" {
		t.Errorf("state %+v", st)
	}
	if err := s.svc.watchSecurity(context.Background(), s.now); err != nil {
		t.Error(err)
	}
	if es := pendingOf(t, s.fixture, org, true, notify.SecurityAffected); len(es) != 1 {
		t.Errorf("raised %+v", es)
	}
}

// An operator elsewhere is told who can run the command, which is refused
// to them.
func TestAdviceForAnotherOrganisation(t *testing.T) {
	ctx := context.Background()
	s := newSecFixture(t, "v0.4.0", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	op := func(o string) Actor { a := adminOf(o); a.Operator = true; return a }
	const who = "member of the default organisation"
	for o, want := range map[string]bool{org: false, s.o1: true} {
		info, err := s.svc.UpdateInfo(ctx, op(o))
		if err != nil {
			t.Fatal(err)
		}
		box, err := s.svc.BoxSecurity(ctx, op(o))
		if err != nil {
			t.Fatal(err)
		}
		st, err := s.svc.Status(ctx, op(o))
		if err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{
			"update info": info.Security.Fixes[0].Next("v0.4.0"), "page": box.Fixes[0].Says("v0.4.0"),
			"status": warningsOf(st.Warnings, WarnSecurityProblem)[0].Message} {
			if strings.Contains(text, who) != want {
				t.Errorf("%s in %s: %q", name, o, text)
			}
		}
	}
}

// A channel that cuts a long text off still says what to install.
func TestAlertSaysWhatToInstallFirst(t *testing.T) {
	f := SecurityFix{ID: flawID, Severity: "high", Title: "T", Allows: strings.Repeat("a", 500), Do: strings.Repeat("d", 500), InstallVersion: "v0.4.5"}
	text := securityText("v0.4.0", f)
	if i := strings.Index(text, "Install v0.4.5"); i < 0 || i > strings.Index(text, "What it allows") {
		t.Errorf("at %d:\n%s", i, text)
	}
}

// While every release has some known problem: the advice for a lesser one
// never leads away from that for a greater one, what is published and not
// advised is named with the reason, and what automatic updates install is
// what AutoUpdate then asks for.
func TestAdviceMatchesWhatIsInstalled(t *testing.T) {
	high := flaw(func(m map[string]any) {
		m["id"] = "SG-2026-001"
		m["affected"] = []map[string]string{{"from": "v0.4.0", "to": "v0.4.4"}, {"from": "v0.5.0", "to": "v0.5.9"}}
		m["fixed"], m["fixed_from"] = []string{"v0.4.5", "v0.6.0"}, "v0.6.0"
	})
	low := entry("SG-2026-002", "low", "v0.4.0", "v0.4.9", "v0.5.0")
	one := entry("SG-2026-003", "high", "v0.4.0", "v0.4.4", "v0.4.5")
	asBad := entry("SG-2026-004", "high", "v0.4.5", "v0.4.9", "v0.5.0")
	worse := entry("SG-2026-005", "critical", "v0.4.5", "v0.4.9", "v0.5.0")
	newLow := entry("SG-2026-006", "low", "v0.4.5", "v0.4.9", "v0.5.0")
	newLow2 := entry("SG-2026-007", "low", "v0.4.5", "v0.4.9", "v0.5.0")
	const all = "Automatic updates will install v0.4.5 all the same."
	for _, tc := range []struct {
		name     string
		fixes    []map[string]any
		versions []string
		auto     string   // what AutoUpdate asks for; "" with automatic updates off
		next     []string // of each problem, the worst first, without the command
	}{
		{"a lesser problem", []map[string]any{low, high}, []string{"v0.5.1", "v0.4.5"}, "", []string{
			"Install v0.4.5. It still has other known problems: no release is free of them all yet.",
			"v0.5.1 fixes this, but has another known problem that is worse."}},
		{"as bad", []map[string]any{one, asBad}, []string{"v0.4.5"}, "", []string{
			"v0.4.5 fixes this, but has another known problem that is as bad."}},
		{"worse", []map[string]any{one, worse}, []string{"v0.4.5"}, "", []string{
			"v0.4.5 fixes this, but has another known problem that is worse."}},
		{"as bad, by itself", []map[string]any{one, asBad}, []string{"v0.4.5"}, "v0.4.5", []string{
			"v0.4.5 fixes this, but has another known problem that is as bad. " + all}},
		{"a new minor is free of all", []map[string]any{one, asBad}, []string{"v0.5.1", "v0.4.5"}, "v0.4.5", []string{
			"v0.5.1 fixes this. It is a new minor version, so it needs a person. " + all + " It fixes this, but has another known problem that is as bad."}},
		{"the running minor fixes it too", []map[string]any{one, newLow}, []string{"v0.5.1", "v0.4.5"}, "", []string{
			"v0.5.1 fixes this. It is a new minor version, so it needs a person. v0.4.5 fixes this too without a new minor version, but has another known problem that is less severe."}},
		{"and leaves two", []map[string]any{one, newLow, newLow2}, []string{"v0.5.1", "v0.4.5"}, "", []string{
			"v0.5.1 fixes this. It is a new minor version, so it needs a person. v0.4.5 fixes this too without a new minor version, but has other known problems that are less severe."}},
		{"and brings a worse one", []map[string]any{one, worse}, []string{"v0.5.1", "v0.4.5"}, "", []string{
			"v0.5.1 fixes this. It is a new minor version, so it needs a person. v0.4.5 fixes this too without a new minor version, but has another known problem that is worse."}},
		{"the running minor fixes it too, by itself", []map[string]any{one, newLow}, []string{"v0.5.1", "v0.4.5"}, "v0.4.5", []string{
			"v0.5.1 fixes this. It is a new minor version, so it needs a person. " + all + " It fixes this, but has another known problem that is less severe."}},
		{"a patch without the fix", []map[string]any{one}, []string{"v0.4.4"}, "v0.4.4", []string{
			"v0.4.5 fixes this and is being published. Automatic updates will install v0.4.4 all the same. It does not fix this."}},
		{"a lesser problem, by itself", []map[string]any{low, high}, []string{"v0.5.1", "v0.4.5"}, "v0.4.5", []string{
			"SheerGlass will install v0.4.5 by itself. It still has other known problems: no release is free of them all yet.",
			"v0.5.1 fixes this, but has another known problem that is worse. " + all + " It does not fix this."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": tc.auto != ""})
			s.write(t, noticeJSON(t, 2, tc.fixes...), nil, tc.versions...)
			st := s.state(t)
			var got []string
			for _, f := range st.Fixes {
				got = append(got, f.Says("v0.4.0"))
				if next := f.Next("v0.4.0"); strings.Contains(next, "sheerglass upgrade --to") != (f.InstallVersion != "") ||
					f.InstallVersion == "" && next != f.Says("v0.4.0") {
					t.Errorf("next: %q", next)
				}
				if p := f.PatchVersion; p != "" && (!strings.Contains(f.Short(), p+" fixes this too") ||
					!strings.Contains(f.Next("v0.4.0"), "To install that instead, run `sheerglass upgrade --to "+p+"`.")) {
					t.Errorf("patch: %q, %q", f.Short(), f.Next("v0.4.0"))
				}
				// The banner's short form leaves nothing of it out.
				if f.AlsoInstalled != "" && !strings.Contains(f.Short(), f.AlsoInstalled) {
					t.Errorf("short: %q", f.Short())
				}
			}
			if !slices.Equal(got, tc.next) {
				t.Errorf("says\n%q, want\n%q", got, tc.next)
			}
			v, err := s.svc.AutoUpdate(context.Background(), org)
			if err != nil || v != tc.auto {
				t.Errorf("AutoUpdate = %q, %v; want %q", v, err, tc.auto)
			}
		})
	}
}

// A check that works is not said to fail, whatever else is open.
func TestCheckIsBlamedOnlyForAFault(t *testing.T) {
	const blame = "The check for security problems does not work."
	s := newSecFixture(t, "v0.4.0", nil)
	gone := entry("SG-2026-001", "low", "v0.4.0", "v0.4.4", "v0.4.5")
	s.write(t, noticeJSON(t, 2, gone, flaw(nil)), nil, "v0.4.5")
	s.pass(t)
	s.write(t, noticeJSON(t, 3, flaw(nil)), nil, "v0.4.5")
	st := s.state(t)
	_, check := s.warnings(t)
	if st.State != "affected" || st.CheckFailed || len(check) != 1 || strings.Contains(check[0].Message, blame) ||
		!strings.Contains(check[0].Message, "can't settle") || !strings.Contains(check[0].Message, "SG-2026-001") {
		t.Errorf("a good check: %+v, %+v", st, check)
	}
	s.write(t, noticeJSON(t, 3, flaw(nil)), func(f *upgrade.SecurityFile) { f.Problem = "signature" }, "v0.4.5")
	st = s.state(t)
	if _, check = s.warnings(t); !st.CheckFailed || len(check) != 1 || !strings.Contains(check[0].Message, blame) {
		t.Errorf("a fault: %+v, %+v", st, check)
	}
}

// Before the first check, an affected server says that it is still to come,
// and neither warns of it nor blames it.
func TestFirstCheckIsNotBlamed(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	s.svc.builtinNotice = noticeJSON(t, 5, flaw(nil))
	st := s.state(t)
	problem, check := s.warnings(t)
	if st.State != "affected" || st.CheckFailed || !strings.HasPrefix(st.Reason, "The first check has not finished yet.") || len(problem) != 1 || len(check) != 0 {
		t.Errorf("affected: %+v, %+v", st, check)
	}
	s.svc.version = "v0.4.5"
	if st = s.state(t); st.State != "unknown" || st.CheckFailed || !strings.HasPrefix(st.Reason, "The first check has not finished yet.") {
		t.Errorf("unknown: %+v", st)
	}
}

// A patch that only limits a problem is offered as that, by hand and by
// itself, and never beside advice that is better for a worse problem.
func TestLimitingPatch(t *testing.T) {
	limited := flaw(func(m map[string]any) {
		m["fixed"], m["fixed_from"], m["limited"] = []string{}, "", []string{"v0.4.4"}
	})
	worse := entry("SG-2026-009", "critical", "v0.4.4", "v0.4.9", "v0.5.0")
	asBad := entry("SG-2026-008", "critical", "v0.4.0", "v0.4.4", "v0.4.5")
	fixed := flaw(func(m map[string]any) {
		m["fixed"], m["fixed_from"], m["limited"] = []string{"v0.6.0"}, "v0.6.0", []string{"v0.4.4"}
	})
	inNew := entry("SG-2026-007", "critical", "v0.6.0", "v0.6.0", "v0.6.1")
	for _, tc := range []struct {
		name  string
		auto  bool
		fixes []map[string]any
		pub   []string
		want  []string // Says, the worst first
		short string   // of the last
	}{
		{"by hand", false, []map[string]any{limited}, []string{"v0.4.4"},
			[]string{"v0.4.4 limits this problem, but does not fix it: a fix is still to come."},
			"Install v0.4.4. It limits this problem, but does not fix it: a fix is still to come."},
		{"by itself", true, []map[string]any{limited}, []string{"v0.4.4"},
			[]string{"SheerGlass will install v0.4.4 by itself. It limits this problem, but does not fix it: a fix is still to come."},
			"SheerGlass will install v0.4.4 by itself. It limits this problem, but does not fix it: a fix is still to come."},
		{"it brings a worse one", false, []map[string]any{limited, worse}, []string{"v0.4.4"},
			[]string{"v0.4.4 limits this problem, but does not fix it, and has another known problem that is worse."},
			"v0.4.4 limits this problem, but does not fix it, and has another known problem that is worse."},
		{"another version is better", true, []map[string]any{limited, asBad}, []string{"v0.4.5", "v0.4.4"},
			[]string{"SheerGlass will install v0.4.5 by itself. It still has other known problems: no release is free of them all yet.",
				"v0.4.4 limits this problem, but does not fix it, and has another known problem that is worse. Automatic updates will install v0.4.5 all the same. It does not fix this."},
			"v0.4.4 limits this problem, but does not fix it, and has another known problem that is worse. Automatic updates will install v0.4.5 all the same. It does not fix this."},
		{"the fix has a worse one", false, []map[string]any{fixed, inNew}, []string{"v0.6.0", "v0.4.4"},
			[]string{"v0.4.4 limits this problem, but does not fix it. v0.6.0 fixes this, but has another known problem that is worse."},
			"Install v0.4.4. It limits this problem, but does not fix it. v0.6.0 fixes this, but has another known problem that is worse."},
		{"the fix has a worse one, by itself", true, []map[string]any{fixed, inNew}, []string{"v0.6.0", "v0.4.4"},
			[]string{"SheerGlass will install v0.4.4 by itself. It limits this problem, but does not fix it. v0.6.0 fixes this, but has another known problem that is worse."},
			"SheerGlass will install v0.4.4 by itself. It limits this problem, but does not fix it. v0.6.0 fixes this, but has another known problem that is worse."},
		{"neither the fix nor the limit is advised", false, []map[string]any{fixed, inNew, asBad}, []string{"v0.6.0", "v0.4.5", "v0.4.4"},
			[]string{"Install v0.4.5. It still has other known problems: no release is free of them all yet.",
				"v0.6.0 fixes this, but has another known problem that is worse. v0.4.4 limits this problem, but does not fix it, and has another known problem that is worse."},
			"v0.6.0 fixes this, but has another known problem that is worse. v0.4.4 limits this problem, but does not fix it, and has another known problem that is worse."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": tc.auto})
			s.write(t, noticeJSON(t, 2, tc.fixes...), nil, tc.pub...)
			var got []string
			for _, f := range s.state(t).Fixes {
				got = append(got, f.Says("v0.4.0"))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("says\n%q, want\n%q", got, tc.want)
			}
			fs := s.state(t).Fixes
			if got := fs[len(fs)-1].Short(); got != tc.short {
				t.Errorf("short %q", got)
			}
		})
	}
}

// A damaged skipped.json is said where the person looks.
func TestDamagedSkippedIsSaid(t *testing.T) {
	for _, auto := range []bool{true, false} {
		s := newSecFixture(t, "v0.4.0", map[string]any{"updates.auto_patch": auto})
		s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
		said := func() (string, int) {
			info, err := s.svc.UpdateInfo(context.Background(), adminOf(org))
			if err != nil {
				t.Fatal(err)
			}
			st, err := s.svc.Status(context.Background(), adminOf(org))
			if err != nil {
				t.Fatal(err)
			}
			w := warningsOf(st.Warnings, WarnAutoPatchPaused)
			if len(w) == 1 && w[0].Message != info.AutoPatchPaused {
				t.Errorf("status %q, update %q", w[0].Message, info.AutoPatchPaused)
			}
			return info.AutoPatchPaused, len(w)
		}
		if m, n := said(); m != "" || n != 0 {
			t.Errorf("in order: %q, %d", m, n)
		}
		if err := os.WriteFile(s.paths.Skipped, []byte("{"), 0o644); err != nil {
			t.Fatal(err)
		}
		if m, n := said(); (n == 1) != auto || strings.Contains(m, "sudo rm ") != auto {
			t.Errorf("damaged, automatic updates %v: %q, %d", auto, m, n)
		}
	}
}

// Older upgrade backups that wait for the recovery key are said where the
// operators look: sheerglass status and the Updates page, of the default
// organisation alone.
func TestOldBackupsWaitingAreSaid(t *testing.T) {
	ctx := context.Background()
	s := newSecFixture(t, "v0.4.0", nil)
	said := func(o string) (string, []Warning) {
		info, err := s.svc.UpdateInfo(ctx, adminOf(o))
		if err != nil {
			t.Fatal(err)
		}
		st, err := s.svc.Status(ctx, adminOf(o))
		if err != nil {
			t.Fatal(err)
		}
		return info.OldBackups, warningsOf(st.Warnings, WarnOldBackups)
	}
	if m, w := said(org); m != "" || len(w) != 0 {
		t.Errorf("without a note: %q, %v", m, w)
	}
	if err := upgrade.WriteOldBackupsNote(s.paths.OldBackups, 2); err != nil {
		t.Fatal(err)
	}
	m, w := said(org)
	if !strings.Contains(m, "2 older upgrade backups") || !strings.Contains(m, "sudo sheerglassd check-recovery-key") || len(w) != 1 || w[0].Message != m {
		t.Errorf("waiting: %q, %v", m, w)
	}
	if m, w := said(s.o1); m != "" || len(w) != 0 {
		t.Errorf("another organisation: %q, %v", m, w)
	}
	if err := upgrade.WriteOldBackupsNote(s.paths.OldBackups, 0); err != nil {
		t.Fatal(err)
	}
	if m, w := said(org); m != "" || len(w) != 0 {
		t.Errorf("once checked: %q, %v", m, w)
	}
}
