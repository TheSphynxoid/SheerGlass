package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

	flaws   []string // lines of release/security-origins.txt, for the flaws in the list
	origins string   // more of it, whatever the list says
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
	if b, err := os.ReadFile(filepath.Join(r.dir, "release", "security.json")); err == nil {
		origins := "# who\n"
		for _, l := range r.flaws {
			if strings.Contains(string(b), strings.Fields(l)[0]) {
				origins += l
			}
		}
		r.put("release/security-origins.txt", origins+r.origins)
	}
	gitIn(r.t, r.dir, "add", "-A")
	// Each commit is a minute after the one before it.
	cmd := exec.Command("git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "work")
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), fmt.Sprintf("GIT_COMMITTER_DATE=%d +0000", 1767225600+60*r.n))
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git commit: %v\n%s", err, out)
	}
	gitIn(r.t, r.dir, "tag", "-a", "-m", tag, tag)
}

// flaw commits the flaw id.
func (r *testRepo) flaw(id string) {
	r.t.Helper()
	gitIn(r.t, r.dir, "commit", "-q", "--allow-empty", "-m", id)
	r.flaws = append(r.flaws, id+" "+r.commit("HEAD")+"\n")
}

func (r *testRepo) commit(ref string) string {
	r.t.Helper()
	out, err := git(r.dir, "rev-parse", ref+"^{commit}")
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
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

// entry is a flaw in the list. The last fixed version is the one from which
// on all have the fix, unless more says otherwise.
func entry(id, affected, fixed string, more ...string) string {
	from := `""`
	if fixed != "" {
		from = fixed[strings.LastIndex(fixed, ",")+1:]
	}
	if len(more) > 0 {
		from = strconv.Quote(more[0])
	}
	return fmt.Sprintf(`{"id":%q,"severity":"high","title":"T","allows":"A.","do":"D.","affected":[%s],"fixed":[%s],"fixed_from":%s}`,
		id, affected, fixed, from)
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
	r.flaw("SG-2026-001")
	r.release("v0.17.3")
	r.release("v0.17.4")
	r.flaw("SG-2026-002")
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
	r.flaw("SG-2026-001")
	r.release("v0.17.3")
	r.release("v0.17.4")
	r.flaw("SG-2026-002")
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

func TestListAgainstHistory(t *testing.T) {
	t.Parallel()
	tags := []string{"v0.13.0", "v0.13.1", "v0.17.3", "v0.17.4", "v0.18.0", "v0.18.4", "v0.18.5", "v0.18.6", "v0.18.7", "v0.19.0", "v0.19.1", "v0.19.2", "v0.20.0"}
	// The releases with x in their history. Those of v0.18 from v0.18.5 on
	// come from release/v0.18, after v0.19.0. A flaw's commit is named by
	// the first release with it.
	with := func(x string) (has []string, _ error) {
		x = strings.TrimPrefix(x, "refs/tags/")
		branched := semver.MajorMinor(x) == "v0.18" && semver.Compare(x, "v0.18.5") >= 0
		for _, v := range tags {
			if semver.Compare(x, v) <= 0 && (!branched || semver.MajorMinor(v) == "v0.18") {
				has = append(has, v)
			}
		}
		return has, nil
	}
	old, both := span("v0.13.1", "v0.18.4"), span("v0.13.1", "v0.18.4")+","+span("v0.19.0", "v0.19.0")
	again := span("v0.13.1", "v0.17.3") + "," + span("v0.19.0", "v0.19.0")
	const silent, unclear, extra = " has the flaw", " could not tell", "affected, and no commit"
	for name, c := range map[string]struct{ origins, affected, fixed, from, tag, want string }{
		"one line":                          {"v0.13.1", span("v0.13.1", "v0.17.3"), `"v0.17.4"`, "v0.17.4", "v0.20.0", ""},
		"two lines":                         {"v0.13.1", both, `"v0.18.5","v0.19.1"`, "v0.19.1", "v0.20.0", ""},
		"two lines, the older":              {"v0.13.1", both, `"v0.18.5","v0.19.1"`, "v0.19.1", "v0.18.7", ""},
		"fixed in the older line only":      {"v0.13.1", old, `"v0.18.5"`, "", "v0.18.5", "v0.19.0" + silent},
		"and said to be in all later":       {"v0.13.1", old, `"v0.18.5"`, "v0.18.5", "v0.18.5", "v0.19.0" + silent},
		"the newer line had it before":      {"v0.13.1", old, `"v0.18.5","v0.19.0"`, "v0.19.0", "v0.20.0", ""},
		"no claim, the newest is open":      {"v0.13.1", old + "," + span("v0.19.0", "v0.20.0"), `"v0.18.5"`, "", "v0.18.6", ""},
		"no claim, all supported fixed":     {"v0.13.1", both, `"v0.18.5","v0.19.1","v0.20.0"`, "", "v0.20.0", "every supported minor"},
		"no claim, a later minor":           {"v0.13.1", both, `"v0.18.5","v0.19.1"`, "", "v0.20.0", "v0.20.0" + unclear},
		"no fix yet, the tag is silent":     {"v0.13.1", span("v0.13.1", "v0.19.2"), ``, "", "v0.20.0", "v0.20.0" + silent},
		"no fix yet, the tag is covered":    {"v0.13.1", span("v0.13.1", "v0.20.0"), ``, "", "v0.20.0", ""},
		"no fix yet, older than it":         {"v0.20.0", span("v0.20.0", "v0.20.0"), ``, "", "v0.18.7", ""},
		"the range starts late":             {"v0.13.0", span("v0.13.1", "v0.17.3"), `"v0.17.4"`, "v0.17.4", "v0.20.0", "v0.13.0" + silent},
		"the range starts early":            {"v0.13.1", span("v0.13.0", "v0.17.3"), `"v0.17.4"`, "v0.17.4", "v0.20.0", "v0.13.0 " + extra},
		"the lowest range is missing":       {"v0.13.1", span("v0.18.0", "v0.18.4"), `"v0.18.5","v0.19.0"`, "v0.19.0", "v0.20.0", "v0.13.1" + silent},
		"no origin":                         {"", span("v0.13.1", "v0.17.3"), `"v0.17.4"`, "v0.17.4", "v0.20.0", "does not name"},
		"an unsupported minor is forgotten": {"v0.13.1 v0.19.0", again, `"v0.17.4","v0.19.1"`, "v0.19.1", "v0.20.0", ""},
		"and gets a release":                {"v0.13.1 v0.19.0", again, `"v0.17.4","v0.19.1"`, "v0.19.1", "v0.18.6", "v0.18.6" + unclear},
		// The flaw of v0.18.4 is fixed in v0.18.5 and comes back in v0.18.6.
		"it came back": {"v0.18.4 v0.18.6", span("v0.18.4", "v0.18.4") + "," + span("v0.18.6", "v0.18.6"), `"v0.18.5","v0.18.7","v0.19.0"`, "v0.19.0",
			"v0.20.0", ""},
		"it came back, and the list is silent": {"v0.18.4 v0.18.6", span("v0.18.4", "v0.18.4"), `"v0.18.5","v0.19.0"`, "v0.19.0", "v0.20.0", "v0.18.6" + silent},
		"it came back, without a commit": {"v0.18.4", span("v0.18.4", "v0.18.4") + "," + span("v0.18.6", "v0.18.6"), `"v0.18.5","v0.18.7","v0.19.0"`, "v0.19.0",
			"v0.20.0", "v0.18.6 " + extra},
	} {
		n, err := release.ParseNotice([]byte(list(1, entry("SG-2026-001", c.affected, c.fixed, c.from))))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = checkHistory(n.Fixes[0], strings.Fields(c.origins), tags, with)
		if err == nil {
			err = checkAnswers(n.Fixes[0], c.tag, tags)
		}
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// A flaw fixed in v0.18.5, while v0.19.0 is out without the fix, with a real
// history. Each branch runs its own copy of the rule, on its own tag.
func TestNoticeRuleOnBothBranches(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.3")
	r.flaw("SG-2026-001")
	r.release("v0.18.4")
	r.release("v0.19.0")
	gitIn(t, r.dir, "branch", "release/v0.18", "v0.18.4")
	old, newer := span("v0.18.4", "v0.18.4"), span("v0.19.0", "v0.19.0")
	for _, c := range []struct{ name, entry, want string }{
		{"whole", entry("SG-2026-001", old+","+newer, `"v0.18.5","v0.19.1"`), ""},
		{"the newer minor is forgotten", entry("SG-2026-001", old, `"v0.18.5"`, ""), "v0.19.0 has the flaw"},
		{"a false fixed_from", entry("SG-2026-001", old, `"v0.18.5"`), "v0.19.0 has the flaw"},
		{"no fixed_from", entry("SG-2026-001", old+","+newer, `"v0.18.5","v0.19.1"`, ""), "every supported minor"},
		{"no fix yet", entry("SG-2026-001", old+","+newer, ``), "v0.18.5 has the flaw"},
		{"an unknown key", strings.Replace(entry("SG-2026-001", old+","+newer, `"v0.18.5","v0.19.1"`), `"fixed"`, `"limitted":[],"fixed"`, 1), "limitted"},
	} {
		for branch, tag := range map[string]string{"release/v0.18": "v0.18.5", "main": "v0.19.1"} {
			r.checkout(branch)
			r.put("docs/releasing.md", row(tag, "SG-2026-001"))
			r.put("release/security.json", list(1, c.entry))
			r.release(tag)
		}
		for _, tag := range []string{"v0.18.5", "v0.19.1"} {
			if c.want == "" {
				r.passes("notice-rule", tag)
			} else {
				r.refuses("notice-rule", tag, c.want)
			}
		}
		gitIn(t, r.dir, "tag", "-d", "v0.18.5", "v0.19.1")
		for _, branch := range []string{"release/v0.18", "main"} {
			r.checkout(branch)
			gitIn(t, r.dir, "reset", "-q", "--hard", "HEAD~1")
		}
	}
}

func TestNoticeRuleReadsTheOrigins(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.flaw("SG-2026-001")
	right := r.flaws[0]
	r.flaws = nil
	r.release("v0.17.3")
	r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.17.3", "v0.17.3"), `"v0.17.4"`)))
	r.put("docs/releasing.md", row("v0.17.4", "SG-2026-001"))
	for origins, want := range map[string]string{
		right:                             "",
		"# " + right:                      "does not name the commit",
		right + "SG-2026-01" + right[11:]: `names "SG-2026-01"`,
		right[:30] + "\n":                 "line 2 is not an id and a full commit",
		"SG-2026-001\n":                   "line 2 is not an id and a full commit",
		"SG-2026-001 " + strings.Repeat("0", 40) + "\n": "git for-each-ref",
	} {
		r.origins = origins
		r.release("v0.17.4")
		if want == "" {
			r.passes("notice-rule", "v0.17.4")
		} else {
			r.refuses("notice-rule", "v0.17.4", want)
		}
		gitIn(t, r.dir, "tag", "-d", "v0.17.4")
	}
}

// A faulty commit on main that was copied to the older minor, as
// docs/releasing.md says to copy fixes, is in that minor too.
func TestNoticeRuleFollowsCherryPicks(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.0")
	r.release("v0.19.0")
	r.flaw("SG-2026-001")
	picked := r.commit("HEAD")
	r.release("v0.19.1")
	r.branch("release/v0.18", "v0.18.0")
	gitIn(t, r.dir, "cherry-pick", "-x", "--allow-empty", picked)
	theCopy := "SG-2026-001 " + r.commit("HEAD") + "\n"
	r.release("v0.18.1")

	older, newer := span("v0.18.1", "v0.18.1"), span("v0.19.1", "v0.19.1")
	for _, c := range []struct{ origins, entry, want string }{
		{"", entry("SG-2026-001", newer, `"v0.19.2"`), "is a cherry-pick of " + picked[:12]},
		{theCopy, entry("SG-2026-001", newer, `"v0.19.2"`), "v0.18.1 has the flaw"},
		{theCopy, entry("SG-2026-001", older+","+newer, `"v0.18.2","v0.19.0","v0.19.2"`), ""},
	} {
		r.origins = c.origins
		for branch, tag := range map[string]string{"release/v0.18": "v0.18.2", "main": "v0.19.2"} {
			r.checkout(branch)
			r.put("docs/releasing.md", row(tag, "SG-2026-001"))
			r.put("release/security.json", list(1, c.entry))
			r.release(tag)
		}
		for _, tag := range []string{"v0.18.2", "v0.19.2"} {
			if c.want == "" {
				r.passes("notice-rule", tag)
			} else {
				r.refuses("notice-rule", tag, c.want)
			}
		}
		if c.want != "" {
			gitIn(t, r.dir, "tag", "-d", "v0.18.2", "v0.19.2")
		}
	}
}

// The older minor took the faulty commit and its correction together, so it
// never had the flaw. The mark names the correction, and every release with
// the copy must have that too. The approver is told of a new mark only.
func TestNoticeRuleTakesAHarmlessCopy(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.1")
	r.release("v0.19.0")
	r.flaw("SG-2026-001")
	faulty := r.commit("HEAD")
	r.release("v0.19.1")
	gitIn(t, r.dir, "commit", "-q", "--allow-empty", "-m", "the correction")
	correction := r.commit("HEAD")
	pick := func(c string) string {
		gitIn(t, r.dir, "cherry-pick", "-x", "--allow-empty", c)
		return r.commit("HEAD")
	}
	r.branch("release/v0.18", "v0.18.1")
	theCopy := pick(faulty)
	gitIn(t, r.dir, "branch", "without", "HEAD")
	picked := pick(correction)
	// The correction came first, so the copy brought the flaw in after all.
	r.branch("wrong-order", "v0.18.1")
	early := pick(correction)
	late := pick(faulty)
	// The correction was made again by hand, and nothing records that.
	r.branch("by-hand", "without")
	gitIn(t, r.dir, "commit", "-q", "--allow-empty", "-m", "the correction, by hand")
	byHand := r.commit("HEAD")

	both := func(older, origins string) {
		r.origins = origins
		for branch, tag := range map[string]string{older: "v0.18.2", "main": "v0.19.2"} {
			r.checkout(branch)
			r.put("docs/releasing.md", row(tag, "SG-2026-001"))
			r.put("release/security.json", list(1, entry("SG-2026-001", span("v0.19.1", "v0.19.1"), `"v0.19.2"`)))
			r.release(tag)
		}
	}
	undo := func() { gitIn(t, r.dir, "tag", "-d", "v0.18.2", "v0.19.2") }
	mark := func(of, correction string) string {
		return "SG-2026-001 " + of + " harmless " + correction + " both came in *one* PR\n"
	}
	for _, c := range []struct{ older, correction, want string }{
		{"release/v0.18", correction, "its correction " + correction[:12] + " (there as " + picked[:12] + ")."},
		{"release/v0.18", picked, "its correction " + picked[:12] + " (a copy of " + correction[:12] + ")."},
		{"by-hand", byHand, "its correction " + byHand[:12] + ". Check"},
		{"without", theCopy, "the correction that it is said to hold itself."},
	} {
		both(c.older, mark(theCopy, c.correction))
		for _, tag := range []string{"v0.18.2", "v0.19.2"} {
			r.warns("notice-rule", tag, "SG-2026-001: commit "+theCopy[:12]+" is a copy of "+faulty[:12])
			r.warns("notice-rule", tag, `harmless: "both came in \*one\* PR". It is in v0.18.2, with `+c.want)
		}
		undo()
	}
	good := mark(theCopy, correction)
	for _, c := range []struct{ older, origins, want string }{
		{"without", good, "v0.18.2 has commit " + theCopy[:12]},
		{"by-hand", good, "v0.18.2 has commit " + theCopy[:12]},
		{"wrong-order", mark(late, correction), "v0.18.2 has commit " + late[:12]},
		{"wrong-order", mark(late, early), "v0.18.2 has commit " + late[:12]},
		{"without", mark(theCopy, faulty), "is the faulty commit or a copy of it"},
		{"release/v0.18", mark(theCopy, strings.Repeat("1", 40)), "the correction 1111"},
		{"release/v0.18", "", "is a cherry-pick of"},
		{"release/v0.18", "SG-2026-001 " + theCopy + " harmless\n", "line 3 is not"},
		{"release/v0.18", "SG-2026-001 " + theCopy + " harmless because I say so\n", "line 3 is not"},
		{"release/v0.18", "SG-2026-001 " + theCopy + " harmless " + correction + "\n", "line 3 is not"},
		{"release/v0.18", strings.Replace(good, "harmless", "safe", 1), "line 3 is not"},
		{"release/v0.18", good + good, "line 4 marks a commit harmless for the second time"},
		{"release/v0.18", good + "SG-2026-001 " + theCopy + "\n", "brought the flaw in, and that it is harmless"},
		{"release/v0.18", good + mark(correction, correction), "no release has it as a cherry-pick"},
		{"release/v0.18", good + strings.Replace(good, "SG-2026-001", "SG-2026-002", 1), "not in the list"},
	} {
		both(c.older, c.origins)
		r.refuses("notice-rule", "v0.18.2", c.want)
		r.refuses("notice-rule", "v0.19.2", c.want)
		undo()
	}

	// The next list has the mark too: nothing new to look at, until the mark
	// changes. It is still checked, also in an older minor's new release.
	both("release/v0.18", good)
	next := func(branch, tag, origins string) {
		r.origins = origins
		r.checkout(branch)
		r.put("release/security.json", list(2, strings.Replace(entry("SG-2026-001", span("v0.19.1", "v0.19.1"), `"v0.19.2"`), `"A."`, `"B."`, 1)))
		r.release(tag)
	}
	next("main", "v0.19.3", good)
	r.passes("notice-rule", "v0.19.3")
	next("main", "v0.19.4", mark(theCopy, picked))
	r.warns("notice-rule", "v0.19.4", "newly marked harmless")
	gitIn(t, r.dir, "tag", "-d", "v0.19.4")
	next("without", "v0.18.3", good)
	r.refuses("notice-rule", "v0.18.3", "v0.18.3 has commit "+theCopy[:12])
}

// What nobody can prove is shown to whoever approves the release.
func TestNoticeRuleWarnsOfClaims(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.flaw("SG-2026-001")
	r.release("v0.17.3")
	r.release("v0.17.4")
	r.put("release/security.json", list(1, first))
	r.flaw("SG-2026-002")
	r.release("v0.18.0")
	r.release("v0.19.0")
	r.passes("notice-rule", "v0.19.0")

	r.branch("release/v0.18", "v0.18.0")
	r.put("docs/releasing.md", row("v0.18.1", "SG-2026-002"))
	r.put("release/security.json", list(2, first, entry("SG-2026-002", span("v0.18.0", "v0.18.0"), `"v0.18.1","v0.19.0"`)))
	r.release("v0.18.1")
	r.warns("notice-rule", "v0.18.1", "SG-2026-002 is said to be fixed in v0.19.0, which was out before")
	if sum, _ := r.rule("notice-rule", "v0.18.1"); strings.Contains(sum, "fixed in v0.18.1") || strings.Contains(sum, "SG-2026-001") {
		t.Errorf("a warning too many: %s", sum)
	}
	gitIn(t, r.dir, "tag", "-d", "v0.18.1")

	// The first entry loses a version it had, for one that had the flaw.
	r.put("release/security.json", list(2, entry("SG-2026-001", span("v0.17.3", "v0.17.3"), `"v0.17.4"`)))
	r.put("docs/releasing.md", row("v0.18.1", "x"))
	r.release("v0.18.1")
	r.passes("notice-rule", "v0.18.1") // v0.13.1 to v0.17.2 have no tags here
	gitIn(t, r.dir, "tag", "-d", "v0.18.1")
	r.checkout("main")
	r.put("release/security.json", list(2, first, entry("SG-2026-002", span("v0.18.0", "v0.19.0"), "")))
	r.put("docs/releasing.md", row("v0.20.0", "SG-2026-002"))
	gitIn(t, r.dir, "tag", "-d", "v0.19.0")
	r.release("v0.19.0")
	r.put("release/security.json", list(3, first, entry("SG-2026-002", span("v0.18.0", "v0.18.0"), `"v0.19.0"`)))
	r.release("v0.20.0")
	r.warns("notice-rule", "v0.20.0", "SG-2026-002 no longer calls v0.19.0 affected, as the list of v0.19.0 did")
}

func TestNoticeRuleKeepsAnIDToItsFlaw(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.flaw("SG-2026-001")
	r.release("v0.17.3")
	r.release("v0.17.4")
	r.put("release/security.json", list(1, first))
	r.release("v0.18.0")
	old := r.flaws[0]
	retitled := strings.Replace(first, `"title":"T"`, `"title":"Other"`, 1)
	for _, c := range map[string]struct {
		entry string
		moved bool // it names another commit
		want  string
	}{
		"another title and commit": {retitled, true, "is another flaw"},
		"only the title":           {retitled, false, ""},
		"only the commit":          {strings.Replace(first, `"allows":"A."`, `"allows":"B."`, 1), true, ""},
	} {
		r.flaws = []string{old}
		if c.moved {
			r.flaws = []string{"SG-2026-001 " + r.commit("v0.17.3") + "\n"}
		}
		r.put("release/security.json", list(2, c.entry))
		r.release("v0.18.1")
		if c.want == "" {
			r.passes("notice-rule", "v0.18.1")
		} else {
			r.refuses("notice-rule", "v0.18.1", c.want)
		}
		gitIn(t, r.dir, "tag", "-d", "v0.18.1")
		gitIn(t, r.dir, "reset", "-q", "--hard", "v0.18.0")
	}
}

// Two corrections in a row, of the title and then of the commit.
func TestNoticeRuleTakesTwoCorrections(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.flaw("SG-2026-001")
	r.release("v0.17.3")
	r.release("v0.17.4")
	r.put("release/security.json", list(1, first))
	r.release("v0.18.0")
	retitled := strings.Replace(first, `"title":"T"`, `"title":"Better"`, 1)
	r.put("release/security.json", list(2, retitled))
	r.release("v0.18.1")
	r.passes("notice-rule", "v0.18.1")
	r.flaws = []string{"SG-2026-001 " + r.commit("v0.17.3") + "\n"}
	r.put("release/security.json", list(3, strings.Replace(retitled, `"allows":"A."`, `"allows":"B."`, 1)))
	r.release("v0.18.2")
	r.passes("notice-rule", "v0.18.2")
}

// A maintenance branch that did not get the notice made a release.
func TestNoticeRuleWarnsOfAReleaseWithoutList(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.flaw("SG-2026-001")
	r.release("v0.17.3")
	r.release("v0.17.4")
	r.release("v0.18.0")
	r.put("release/security.json", list(1, first))
	r.release("v0.19.0")
	r.passes("notice-rule", "v0.19.0")
	r.branch("release/v0.18", "v0.18.0")
	r.release("v0.18.1")
	r.checkout("main")
	r.release("v0.19.1")
	r.warns("notice-rule", "v0.19.1", "v0.18.1 has no security notice, and was made after v0.19.0")
}

func TestNoticeRuleWarnsOfSize(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	origins := ""
	for i := range noticeWarnFixes + 1 {
		if i == 1 {
			continue
		}
		origins += fmt.Sprintf("SG-2026-%03d HEAD\n", i)
	}
	r.flaw("SG-2026-001")
	origins = strings.ReplaceAll(origins, "HEAD", r.commit("HEAD"))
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
	r.origins = origins
	r.put("release/security.json", list(1, many...))
	gitIn(t, r.dir, "tag", "-d", "v0.19.0")
	r.release("v0.19.0")
	r.warns("notice-rule", "v0.19.0", "500 fixes")
}

func TestBranchRule(t *testing.T) { // from v1.0 on, where an older minor gets patches
	t.Parallel()
	r := newTestRepo(t)
	r.release("v1.18.0")
	r.push("main")
	r.passes("branch-rule", "v1.18.0")
	r.release("v1.18.3")
	r.release("v1.18.4")
	r.refuses("branch-rule", "v1.18.4", "main") // not pushed there
	r.push("main")
	r.passes("branch-rule", "v1.18.4")
	r.release("v1.19.0")
	r.release("v1.19.1")
	r.push("main")
	r.passes("branch-rule", "v1.19.0")
	r.passes("branch-rule", "v1.19.1")

	// The fix for the older minor, before and after its branch is pushed.
	r.branch("release/v1.18", "v1.18.4")
	r.release("v1.18.5")
	r.refuses("branch-rule", "v1.18.5", "release/v1.18")
	r.push("other")
	r.push("release/v1.17")
	r.refuses("branch-rule", "v1.18.5", "release/v1.18")
	r.push("release/v1.18")
	r.passes("branch-rule", "v1.18.5")

	// Without the release before it.
	r.branch("short", "v1.18.3")
	r.release("v1.18.6")
	r.push("release/v1.18")
	r.refuses("branch-rule", "v1.18.6", "v1.18.5")

	// The newest minor is released from main only.
	r.branch("release/v1.19", "v1.19.1")
	r.release("v1.19.2")
	r.push("release/v1.19")
	r.refuses("branch-rule", "v1.19.2", "main")

	// A maintenance branch that took in main holds a newer release.
	r.checkout("release/v1.18")
	gitIn(t, r.dir, "merge", "-q", "-X", "ours", "-m", "merge", "main")
	r.release("v1.18.7")
	r.push("release/v1.18")
	r.refuses("branch-rule", "v1.18.7", "v1.19.")

	r.refuses("branch-rule", "v1.18", "not a release tag")
	r.refuses("branch-rule", "v1.18.9", "v1.18.9") // no such tag
}

// From v1.0 on, SECURITY.md promises fixes for two minors, the older one for
// 30 days. More is allowed, but whoever approves the release is told.
func TestBranchRuleWarnsPastThePromise(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v1.18.0")
	r.release("v1.19.0")
	r.push("main")
	r.branch("release/v1.18", "v1.18.0")
	r.release("v1.18.1")
	r.push("release/v1.18")
	for days, want := range map[int]int{29: 0, 31: 1} {
		w, err := branchRule(r.dir, "v1.18.1", time.Now().AddDate(0, 0, days))
		if err != nil || len(w) != want {
			t.Errorf("after %d days: %v, %v; want %d warnings", days, w, err, want)
		}
	}
	r.checkout("main")
	r.release("v1.20.0")
	r.push("main")
	r.warns("branch-rule", "v1.18.1", "v1.20")
}

// Before v1.0, SECURITY.md promises fixes for the newest minor alone: a patch
// of an older one is told at once, whatever the days.
func TestBranchRuleBeforeOneTellsOfAnOlderMinor(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	r.release("v0.18.0")
	r.release("v0.19.0")
	r.push("main")
	r.branch("release/v0.18", "v0.18.0")
	r.release("v0.18.1")
	r.push("release/v0.18")
	for _, days := range []int{0, 29, 31} {
		w, err := branchRule(r.dir, "v0.18.1", time.Now().AddDate(0, 0, days))
		if err != nil || len(w) != 1 || !strings.Contains(w[0], "v1.0") {
			t.Errorf("after %d days: %v, %v; want one warning naming v1.0", days, w, err)
		}
	}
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
		"affected":[`+span("v0.18.0", "v0.18.1")+","+span("v0.19.0", "v0.19.0")+`],"fixed":["v0.18.2","v0.19.1"],"fixed_from":"v0.19.1","limited":["v0.18.1"]}`))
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

// TestNoticeRuleWarnsOfAnOpenMinor: a supported minor without a fix, and the
// entry neither names a release that limits the problem there nor says
// anything to who runs it. The release notes name the problem all the same.
func TestNoticeRuleWarnsOfAnOpenMinor(t *testing.T) {
	t.Parallel()
	r := newTestRepo(t)
	open := func(serial int, to18, to19, fixed, limited, do string) {
		r.put("release/security.json", list(serial, fmt.Sprintf(`{"id":"SG-2026-002","severity":"high","title":"T","allows":"A.","do":%q,`+
			`"affected":[%s,%s],"fixed":[%s],"fixed_from":%q,"limited":[%s]}`, do, span("v0.18.0", to18), span("v0.19.0", to19), quoted(fixed), fixed, limited)))
	}
	r.release("v0.17.0")
	r.flaw("SG-2026-002")
	r.release("v0.18.0")
	r.release("v0.19.0")

	// v0.19.1 fixes nothing and limits nothing.
	open(1, "v0.18.0", "v0.19.1", "", "", "Wait.")
	r.release("v0.19.1")
	r.warns("notice-rule", "v0.19.1", "v0.19.1 still has SG-2026-002")
	r.warns("notice-rule", "v0.19.1", "v0.18.0 still has SG-2026-002")
	notes := tool(t, "notice-notes", "--dir", r.dir, "--tag", "v0.19.1")
	for _, want := range []string{"## Security", "SG-2026-002", "v0.19.1 does not fix this problem and is still affected.", "No release fixes it yet"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes lack %q:\n%s", want, notes)
		}
	}

	// v0.19.2 limits it; the other minor is told in words.
	open(2, "v0.18.0", "v0.19.2", "", `"v0.19.2"`, "Upgrade to v0.19.2. There is no limit for v0.18 yet.")
	r.release("v0.19.2")
	r.passes("notice-rule", "v0.19.2")
	if notes := tool(t, "notice-notes", "--dir", r.dir, "--tag", "v0.19.2"); !strings.Contains(notes, "v0.19.2 limits this problem and is still affected.") || strings.Contains(notes, "does not fix") {
		t.Errorf("notes of a limiting release:\n%s", notes)
	}

	// The release after it has the limit too, and must say so. A word about
	// v0.1 is none about v0.18 or v0.19.
	open(3, "v0.18.0", "v0.19.3", "", `"v0.19.2"`, "Upgrade from v0.1 and v0.18.")
	r.release("v0.19.3")
	r.warns("notice-rule", "v0.19.3", "v0.19.3 still has SG-2026-002")
	if sum, _ := r.rule("notice-rule", "v0.19.3"); strings.Contains(sum, "v0.18.0 still has") {
		t.Errorf("v0.18 is named in the entry: %s", sum)
	}

	// The fix needs a migration, so it comes in v0.20.0. v0.19 keeps the limit.
	open(4, "v0.18.0", "v0.19.3", "v0.20.0", `"v0.19.2","v0.19.3"`, "Upgrade to v0.20.0.")
	r.put("docs/releasing.md", row("v0.20.0", "Fixes SG-2026-002."))
	r.release("v0.20.0")
	r.passes("notice-rule", "v0.20.0")
}

func quoted(v string) string {
	if v == "" {
		return ""
	}
	return strconv.Quote(v)
}

// The origins file begins with what it is, and the form of a harmless copy
// right after the sentence that introduces it.
func TestOriginsHeaderReadsInOrder(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "release", "security-origins.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var head []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "#") {
			break
		}
		head = append(head, l)
	}
	if len(head) == 0 || !strings.HasPrefix(head[0], "# The commit that brought each flaw") {
		t.Fatalf("the file begins %q", head)
	}
	for i, l := range head {
		if strings.HasPrefix(l, "#   <id> <copy> harmless") && (i == 0 || !strings.HasSuffix(head[i-1], "A copy that did no harm:")) {
			t.Errorf("the form of a harmless copy is line %d, not right after the sentence that introduces it: %q", i+1, head)
		}
	}
}
