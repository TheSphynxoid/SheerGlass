package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// testRepo is a throwaway repository whose remote-tracking branches stand
// for what is pushed, as in the checkout of the release workflow.
type testRepo struct {
	t   *testing.T
	dir string
	n   int
}

func newTestRepo(t *testing.T) *testRepo {
	r := &testRepo{t: t, dir: t.TempDir()}
	gitIn(t, r.dir, "init", "-q", "-b", "main")
	gitIn(t, r.dir, "config", "core.autocrlf", "false")
	return r
}

func (r *testRepo) put(name, text string) {
	r.t.Helper()
	p := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// release commits what was put (and something of its own) and tags it.
func (r *testRepo) release(tag string) {
	r.t.Helper()
	r.n++
	r.put("work.txt", fmt.Sprint(r.n))
	gitIn(r.t, r.dir, "add", "-A")
	gitIn(r.t, r.dir, "commit", "-q", "-m", "work")
	gitIn(r.t, r.dir, "tag", "-a", "-m", tag, tag)
}

// push makes branch on the remote what HEAD is.
func (r *testRepo) push(branch string) {
	r.t.Helper()
	gitIn(r.t, r.dir, "update-ref", "refs/remotes/origin/"+branch, "HEAD")
}

func (r *testRepo) branch(name, from string) {
	r.t.Helper()
	gitIn(r.t, r.dir, "checkout", "-q", "-b", name, from)
}

func (r *testRepo) checkout(name string) {
	r.t.Helper()
	gitIn(r.t, r.dir, "checkout", "-q", name)
}

// rule runs a rule and returns the job's summary.
func (r *testRepo) rule(name, tag string) (string, error) {
	r.t.Helper()
	sum := filepath.Join(r.t.TempDir(), "summary.md")
	_, _, err := runTool(r.t, map[string]string{"GITHUB_STEP_SUMMARY": sum}, name, "--dir", r.dir, "--tag", tag)
	b, rerr := os.ReadFile(sum)
	if rerr != nil && !os.IsNotExist(rerr) {
		r.t.Fatal(rerr)
	}
	return string(b), err
}

func (r *testRepo) passes(name, tag string) {
	r.t.Helper()
	if sum, err := r.rule(name, tag); err != nil || sum != "" {
		r.t.Errorf("%s %s: %v, summary %q; want a pass without a warning", name, tag, err, sum)
	}
}

func (r *testRepo) warns(name, tag, want string) {
	r.t.Helper()
	if sum, err := r.rule(name, tag); err != nil || !strings.Contains(sum, want) {
		r.t.Errorf("%s %s: %v, summary %q; want a pass that warns of %q", name, tag, err, sum, want)
	}
}

func (r *testRepo) refuses(name, tag, want string) {
	r.t.Helper()
	if _, err := r.rule(name, tag); err == nil || !strings.Contains(err.Error(), want) {
		r.t.Errorf("%s %s: %v; want a refusal with %q", name, tag, err, want)
	}
}

func entry(id, affected, fixed string, more ...string) string {
	return fmt.Sprintf(`{"id":%q,"severity":"high","title":"T","allows":"A.","do":"D.","affected":[%s],"fixed":[%s]%s}`,
		id, affected, fixed, strings.Join(more, ""))
}

func span(from, to string) string { return fmt.Sprintf(`{"from":%q,"to":%q}`, from, to) }

func list(serial int, entries ...string) string {
	return fmt.Sprintf(`{"format":1,"serial":%d,"issued":"2026-12-15","fixes":[%s]}`+"\n", serial, strings.Join(entries, ","))
}

func row(tag, text string) string {
	return "| Version | What |\n|---|---|\n| " + tag + "  | " + text + " |\n"
}

var (
	first  = entry("SG-2026-001", span("v0.13.1", "v0.17.3"), `"v0.17.4"`)
	second = entry("SG-2026-002", span("v0.18.0", "v0.18.0")+","+span("v0.19.0", "v0.19.0"), `"v0.18.1","v0.19.1"`)
)

func TestNoticeRule(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.17.4")
	r.release("v0.18.0")
	r.refuses("notice-rule", "v0.18.0", "has no release/security.json")

	r.put("release/security.json", list(1, first))
	r.put("docs/releasing.md", row("v0.19.0", "Things"))
	r.release("v0.19.0")
	r.passes("notice-rule", "v0.19.0")

	// Each case is the release after v0.19.0, on its own branch. v0.18.1 has
	// the same list: two wrong tags pushed together don't vouch for each other.
	fixed, other := row("v0.19.1", "Fixes SG-2026-002 and more"), row("v0.19.1", "Fixes a thing")
	for name, c := range map[string]struct{ list, row, refused string }{
		"unchanged":                   {list(1, first), other, ""},
		"a fix":                       {list(2, first, second), fixed, ""},
		"changed, same serial":        {list(1, first, second), fixed, "without a higher serial"},
		"one byte, same serial":       {list(1, first) + "\n", other, "without a higher serial"},
		"the serial jumps":            {list(3, first, second), fixed, "want 2"},
		"a new serial, nothing new":   {list(2, first), other, "nothing changed"},
		"an id is gone":               {list(2, second), fixed, "SG-2026-001"},
		"not in the row":              {list(2, first, second), other, "SG-2026-002"},
		"a longer id in the row":      {list(2, first, second), row("v0.19.1", "SG-2026-0020"), "SG-2026-002"},
		"in another row":              {list(2, first, second), row("v0.19.10", "SG-2026-002"), "SG-2026-002"},
		"malformed":                   {`{"format":1}`, fixed, "security notice"},
		"a newer format":              {`{"format":2}`, fixed, "newer"},
		"a misspelled key":            {list(2, first, strings.Replace(second, `"fixed"`, `"limitted":["v0.18.0"],"fixed"`, 1)), fixed, "limitted"},
		"a misspelled key in a range": {list(2, first, strings.Replace(second, `{"from"`, `{"form":"x","from"`, 1)), fixed, "form"},
		"a misspelled key on top":     {strings.Replace(list(2, first, second), `"serial"`, `"seriel":3,"serial"`, 1), fixed, "seriel"},
		"silences an open problem":    {list(2, first, entry("SG-2026-002", span("v0.18.0", "v0.19.0"), "")), other, "v0.19.1"},
		"keeps an open problem":       {list(2, first, entry("SG-2026-002", span("v0.18.0", "v0.19.1"), "")), other, ""},
	} {
		r.put("release/security.json", c.list)
		r.put("docs/releasing.md", c.row)
		r.release("v0.18.1") // the other fix, so that it exists
		gitIn(t, r.dir, "tag", "-a", "-m", "x", "v0.19.1")
		_, err := r.rule("notice-rule", "v0.19.1")
		if c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("%s: %v, want %q", name, err, c.refused)
		}
		gitIn(t, r.dir, "tag", "-d", "v0.19.1", "v0.18.1")
		gitIn(t, r.dir, "reset", "-q", "--hard", "v0.19.0")
	}
}

// Both branches carry the same list, and an older minor's release is held
// to the newer one's list too.
func TestNoticeRuleAcrossBranches(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.17.4")
	r.put("release/security.json", list(1, first))
	r.release("v0.18.0")
	r.release("v0.19.0")
	r.put("release/security.json", list(2, first, second))
	r.put("docs/releasing.md", row("v0.19.1", "SG-2026-002"))
	r.release("v0.19.1")
	r.warns("notice-rule", "v0.19.1", "v0.18.1") // named as fixed, and not there yet

	r.branch("release/v0.18", "v0.18.0")
	r.put("docs/releasing.md", row("v0.18.1", "SG-2026-002"))
	r.release("v0.18.1")
	r.refuses("notice-rule", "v0.18.1", "v0.19.1")
	gitIn(t, r.dir, "tag", "-d", "v0.18.1")
	r.put("release/security.json", list(2, first, second))
	r.release("v0.18.1")
	r.passes("notice-rule", "v0.18.1")
	r.passes("notice-rule", "v0.19.1")

	// A list that cannot be compared with is never passed over.
	for _, bad := range []string{"{}", `{"format":2}`} {
		r.put("release/security.json", bad)
		r.release("v0.20.0")
		r.refuses("notice-rule", "v0.18.1", "v0.20.0")
		gitIn(t, r.dir, "tag", "-d", "v0.20.0")
	}
}

func TestNoticeRuleFirstSerial(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.put("release/security.json", list(2, first))
	r.release("v0.19.0")
	r.refuses("notice-rule", "v0.19.0", "want 1")
}

// A flaw that came after an older minor is no reason to call that minor
// affected, but whoever approves the release is told.
func TestNoticeRuleOpenProblemInANewerMinor(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.19.0", "v0.19.0"), "")))
	r.release("v0.18.5")
	r.warns("notice-rule", "v0.18.5", "SG-2026-001")
}

func TestNoticeGaps(t *testing.T) {
	t.Parallel()
	released := []string{"v0.13.0", "v0.13.1", "v0.17.2", "v0.17.3", "v0.17.4", "v0.18.0", "v0.18.4", "v0.18.5", "v0.18.6", "v0.19.0", "v0.19.1", "v0.19.2", "v0.20.0"}
	// v0.18.5 and v0.18.6 come from release/v0.18, after v0.19.0.
	within := func(v string) (has []string, _ error) {
		for _, x := range released {
			branched := x == "v0.18.5" || x == "v0.18.6"
			if semver.Compare(x, v) <= 0 && (!branched || semver.MajorMinor(v) == "v0.18") {
				has = append(has, x)
			}
		}
		return has, nil
	}
	for name, c := range map[string]struct{ affected, fixed, want string }{
		"one line":                      {span("v0.13.1", "v0.17.3"), `"v0.17.4"`, ""},
		"two lines":                     {span("v0.13.1", "v0.18.4") + "," + span("v0.19.0", "v0.19.0"), `"v0.18.5","v0.19.1"`, ""},
		"one release":                   {span("v0.20.0", "v0.20.0"), ``, ""},
		"before a fix":                  {span("v0.13.1", "v0.17.2"), `"v0.17.4"`, "v0.17.3"},
		"the newer line is forgotten":   {span("v0.13.1", "v0.18.4"), `"v0.18.5","v0.19.1"`, "v0.19.0"},
		"fixed in the older line only":  {span("v0.13.1", "v0.18.4"), `"v0.18.5"`, "v0.19.0"},
		"the newer line had the fix":    {span("v0.13.1", "v0.18.4"), `"v0.18.5","v0.19.0"`, ""},
		"no fix yet, and a new release": {span("v0.13.1", "v0.19.2"), ``, "v0.20.0"},
		"a minor without a fix":         {span("v0.13.1", "v0.18.6"), `"v0.20.0"`, "v0.19.0"},
		"the flaw came back":            {span("v0.18.0", "v0.18.0") + "," + span("v0.18.5", "v0.18.5"), `"v0.18.4"`, "v0.18.6"},
		"never in between":              {span("v0.13.1", "v0.17.3") + "," + span("v0.18.4", "v0.19.2"), `"v0.17.4","v0.18.5","v0.20.0"`, ""},
	} {
		// Not through ParseNotice, which refuses some of these by itself.
		var f release.Fix
		if err := json.Unmarshal([]byte(entry("SG-2026-001", c.affected, c.fixed)), &f); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, _ := noticeGap(f, released, within); got != c.want {
			t.Errorf("%s: gap %q, want %q", name, got, c.want)
		}
	}

	// And the rule compares with the tags there are.
	r := newTestRepo(t)
	for _, v := range []string{"v0.17.4", "v0.18.0"} {
		r.release(v)
	}
	r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.13.1", "v0.17.4"), `"v0.19.0"`)))
	r.put("docs/releasing.md", row("v0.19.0", "SG-2026-001"))
	r.release("v0.19.0")
	r.refuses("notice-rule", "v0.19.0", "v0.18.0")
}

// A flaw fixed only in v0.18.5, while v0.19.0 is out without the fix. A
// cherry-pick leaves no proof in the history, so a person gives the answer.
func TestNoticeRuleWantsProofOfTheFix(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.4")
	r.release("v0.19.0")
	r.branch("release/v0.18", "v0.18.4")
	r.put("docs/releasing.md", row("v0.18.5", "SG-2026-001"))
	r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.13.1", "v0.18.4"), `"v0.18.5"`)))
	r.release("v0.18.5")
	r.refuses("notice-rule", "v0.18.5", "v0.19.0")

	gitIn(t, r.dir, "tag", "-d", "v0.18.5")
	r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.13.1", "v0.18.4"), `"v0.18.5","v0.19.0"`)))
	r.release("v0.18.5")
	r.passes("notice-rule", "v0.18.5")

	// v0.19.1 has v0.19.0 in its history, and v0.18.6 has v0.18.5.
	r.release("v0.18.6")
	r.passes("notice-rule", "v0.18.6")
	r.checkout("main")
	r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.13.1", "v0.18.4"), `"v0.18.5","v0.19.0"`)))
	r.release("v0.19.1")
	r.passes("notice-rule", "v0.19.1")
}

func TestNoticeRuleWarnsOfSize(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	for _, v := range []string{"v0.17.3", "v0.17.4"} {
		r.release(v)
	}
	r.put("release/security.json", list(1, first+strings.Repeat(" ", noticeWarnBytes)))
	r.release("v0.19.0")
	r.warns("notice-rule", "v0.19.0", "256 KiB")

	var many []string
	for i := range noticeWarnFixes + 1 {
		many = append(many, strings.Replace(first, "SG-2026-001", fmt.Sprintf("SG-2026-%03d", i), 1))
	}
	r.put("release/security.json", list(1, many...))
	gitIn(t, r.dir, "tag", "-d", "v0.19.0")
	r.release("v0.19.0")
	r.warns("notice-rule", "v0.19.0", "500 fixes")
}

func TestBranchRule(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.0")
	r.push("main")
	r.passes("branch-rule", "v0.18.0")
	r.release("v0.18.3")
	r.release("v0.18.4")
	r.refuses("branch-rule", "v0.18.4", "main") // not pushed there
	r.push("main")
	r.passes("branch-rule", "v0.18.4")
	r.release("v0.19.0")
	r.release("v0.19.1")
	r.push("main")
	r.passes("branch-rule", "v0.19.0")
	r.passes("branch-rule", "v0.19.1")

	// The fix for the older minor, before and after its branch is pushed.
	r.branch("release/v0.18", "v0.18.4")
	r.release("v0.18.5")
	r.refuses("branch-rule", "v0.18.5", "release/v0.18")
	r.push("other")
	r.push("release/v0.17")
	r.refuses("branch-rule", "v0.18.5", "release/v0.18")
	r.push("release/v0.18")
	r.passes("branch-rule", "v0.18.5")

	// Without the release before it.
	r.branch("short", "v0.18.3")
	r.release("v0.18.6")
	r.push("release/v0.18")
	r.refuses("branch-rule", "v0.18.6", "v0.18.5")

	// The newest minor is released from main only.
	r.branch("release/v0.19", "v0.19.1")
	r.release("v0.19.2")
	r.push("release/v0.19")
	r.refuses("branch-rule", "v0.19.2", "main")

	// A maintenance branch that took in main holds a newer release.
	r.checkout("release/v0.18")
	gitIn(t, r.dir, "merge", "-q", "-X", "ours", "-m", "merge", "main")
	r.release("v0.18.7")
	r.push("release/v0.18")
	r.refuses("branch-rule", "v0.18.7", "v0.19.")

	r.refuses("branch-rule", "v0.18", "not a release tag")
	r.refuses("branch-rule", "v0.18.9", "v0.18.9") // no such tag
}

// SECURITY.md promises fixes for two minors, the older one for 30 days.
// More is allowed, but whoever approves the release is told.
func TestBranchRuleWarnsPastThePromise(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.0")
	r.release("v0.19.0")
	r.push("main")
	r.branch("release/v0.18", "v0.18.0")
	r.release("v0.18.1")
	r.push("release/v0.18")
	for days, want := range map[int]int{29: 0, 31: 1} {
		w, err := branchRule(r.dir, "v0.18.1", time.Now().AddDate(0, 0, days))
		if err != nil || len(w) != want {
			t.Errorf("after %d days: %v, %v; want %d warnings", days, w, err, want)
		}
	}
	r.checkout("main")
	r.release("v0.20.0")
	r.push("main")
	r.warns("branch-rule", "v0.18.1", "v0.20")
}

func TestPatchRuleOnAMaintenanceBranch(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.put("internal/store/migrations/0001_a.sql", "select 1;")
	r.release("v0.18.0")
	r.put("internal/store/migrations/0002_b.sql", "select 2;")
	r.release("v0.19.0")
	r.branch("release/v0.18", "v0.18.0")
	r.release("v0.18.1")
	r.passes("patch-rule", "v0.18.1")
	r.put("internal/store/migrations/0002_b.sql", "select 2;")
	r.release("v0.18.2")
	r.refuses("patch-rule", "v0.18.2", "a patch release may not carry a database migration")
}

func TestNotLatest(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	latest := func(tag string) string {
		t.Helper()
		out, _, err := runTool(t, nil, "is-latest", "--dir", r.dir, "--tag", tag)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	r.release("v0.18.5")
	gitIn(t, r.dir, "tag", "v0.99.0-rc1") // not a release
	if got := latest("v0.18.5"); got != "true\n" {
		t.Errorf("the only release: %q", got)
	}
	r.release("v0.9.0")
	r.release("v0.19.0")
	if got := latest("v0.18.5"); got != "false\n" {
		t.Errorf("v0.18.5 once v0.19.0 exists: %q", got)
	}
	r.release("v0.19.1")
	if got := latest("v0.19.1"); got != "true\n" {
		t.Errorf("v0.19.1: %q", got)
	}
	if out, _, err := runTool(t, nil, "is-latest", "--dir", r.dir, "--tag", "v0.19.9"); err == nil {
		t.Errorf("a tag that does not exist: %q", out)
	}
}

func TestNoticeNotes(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.put("release/security.json", list(2, first,
		`{"id":"SG-2026-002","advisory":"GHSA-aaaa-bbbb-cccc","severity":"low","title":"A <b> title","allows":"Read *all*.","do":"Upgrade.",
		"affected":[`+span("v0.18.0", "v0.18.1")+","+span("v0.19.0", "v0.19.0")+`],"fixed":["v0.18.2","v0.19.1"],"limited":["v0.18.1"]}`))
	for _, v := range []string{"v0.18.1", "v0.18.2", "v0.18.3"} {
		r.release(v)
	}
	notes := func(tag string) string {
		t.Helper()
		out, _, err := runTool(t, nil, "notice-notes", "--dir", r.dir, "--tag", tag)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := notes("v0.18.2")
	for _, want := range []string{"## Security", "SG-2026-002", "low", `A \<b\> title`, `Read \*all\*.`, "Upgrade.",
		"v0.18.0 to v0.18.1, v0.19.0", "v0.18.2, v0.19.1",
		"https://github.com/" + release.DefaultRepo + "/security/advisories/GHSA-aaaa-bbbb-cccc"} {
		if !strings.Contains(got, want) {
			t.Errorf("the notes lack %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "SG-2026-001") {
		t.Errorf("the notes name another release's fix:\n%s", got)
	}
	if got := notes("v0.18.1"); !strings.Contains(got, "still affected") {
		t.Errorf("a release that only limits the problem:\n%s", got)
	}
	if got := notes("v0.18.3"); got != "" {
		t.Errorf("a release without a security fix: %q", got)
	}
}
