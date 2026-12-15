package api

import (
	"bytes"
	"context"
	"encoding/json"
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
		Skipped: dir + "/skipped.json", Security: dir + "/security.json"}}
	s.routeFixture = newRouteFixture(t, func(c *fixtureConf) {
		c.Version, c.UpdatePaths = running, s.paths
		for k, v := range settings {
			c.Settings[k] = v
		}
	})
	s.now = time.Now().UTC().Truncate(time.Second)
	s.svc.clock = func() time.Time { return s.now }
	return s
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
			f.Notice = []byte(`{"format":1,"serial":7,"issued":"2026-12-15","fixes":[{"id":"SG-2026-002","severity":"low","title":"t","allows":"a","do":"d",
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
		{"own minor first", "v0.4.0", []string{"v0.5.1", "v0.4.5", "v0.4.4"}, nil, "v0.4.5", false, "", "Install v0.4.5. Run `sheerglass upgrade --to v0.4.5`."},
		{"a later patch has it too", "v0.4.0", []string{"v0.4.6", "v0.4.5"}, nil, "v0.4.6", false, "", "Install v0.4.6"},
		{"only a new minor", "v0.4.0", []string{"v0.5.1", "v0.5.0", "v0.4.4"}, nil, "v0.5.1", true, "v0.4.5", "needs a person"},
		{"the new minor is affected too", "v0.4.0", []string{"v0.5.0", "v0.4.4"}, nil, "", false, "v0.4.5", "v0.4.5 fixes this and is being published."},
		{"no fix yet", "v0.4.0", []string{"v0.4.4"}, func(m map[string]any) { m["fixed"], m["fixed_from"] = []string{}, "" }, "", false, "", "No release fixes this yet."},
		{"limited", "v0.4.4", []string{"v0.4.4"}, func(m map[string]any) {
			m["fixed"], m["fixed_from"], m["limited"] = []string{}, "", []string{"v0.4.4"}
		}, "", false, "", "limits the problem"},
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
