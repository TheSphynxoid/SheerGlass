package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// The flaw the advisory tests are about, with ranges in two minors.
const (
	flawID   = "SG-2026-002"
	flawGHSA = "GHSA-aaaa-bbbb-cccc"
)

func flawEntry(change ...string) string {
	e := `{"id":"SG-2026-002","advisory":"GHSA-aaaa-bbbb-cccc","severity":"high","title":"A title","allows":"Read *all*.","do":"Upgrade now.",` +
		`"affected":[` + span("v0.13.1", "v0.18.4") + "," + span("v0.19.0", "v0.19.0") + `],"fixed":["v0.18.5","v0.19.1"],"fixed_from":"v0.19.1"}`
	return strings.NewReplacer(change...).Replace(e)
}

// tool runs releasesign and returns what it printed.
func tool(t *testing.T, args ...string) string {
	t.Helper()
	out, _, err := runTool(t, nil, args...)
	if err != nil {
		t.Fatalf("%s: %v", args[0], err)
	}
	return out
}

func getAdvisory(t *testing.T, dir string) advisory {
	t.Helper()
	var a advisory
	if err := json.Unmarshal([]byte(tool(t, "advisory", "--dir", dir, "--id", flawID)), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// TestOneSource: the release notes and the advisory both say what the entry
// says, and a change of the entry changes both.
func TestOneSource(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, old, new, notes, text string }{
		{"title", `"A title"`, `"Another title"`, "Another title", ""},
		{"severity", `"high"`, `"critical"`, "(critical)", ""},
		{"what it allows", "Read *all*.", "Write *all*.", `Write \*all\*.`, `Write \*all\*.`},
		{"what to do", "Upgrade now.", "Upgrade, then redeploy.", "What to do: Upgrade, then redeploy.", "What to do: Upgrade, then redeploy."},
		{"range", `"v0.13.1"`, `"v0.14.0"`, "Affected: v0.14.0 to v0.18.4, v0.19.0", "Affected: v0.14.0 to v0.18.4, v0.19.0"},
		{"fixed", `"fixed":["v0.18.5","v0.19.1"]`, `"fixed":["v0.18.5","v0.19.1","v0.19.2"]`, "Fixed in: v0.18.5, v0.19.1, v0.19.2", "Fixed in: v0.18.5, v0.19.1, v0.19.2"},
		{"limited", `"fixed_from"`, `"limited":["v0.18.4"],"fixed_from"`, "still affected: v0.18.4", "still affected: v0.18.4"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newTestRepo(t)
			r.put(noticeFile, list(2, flawEntry()))
			r.release("v0.18.5")
			notes, adv := tool(t, "notice-notes", "--dir", r.dir, "--tag", "v0.18.5"), getAdvisory(t, r.dir)
			if strings.Contains(notes, c.notes) || c.text != "" && strings.Contains(adv.Description, c.text) {
				t.Fatalf("%q is there before the change", c.notes)
			}
			r.put(noticeFile, list(3, flawEntry(c.old, c.new)))
			r.release("v0.19.1")
			if got := tool(t, "notice-notes", "--dir", r.dir, "--tag", "v0.19.1"); !strings.Contains(got, c.notes) {
				t.Errorf("the notes lack %q:\n%s", c.notes, got)
			}
			now := getAdvisory(t, r.dir)
			if !strings.Contains(now.Description, c.text) {
				t.Errorf("the advisory's text lacks %q:\n%s", c.text, now.Description)
			}
			if reflect.DeepEqual(now, adv) {
				t.Error("the advisory did not change")
			}
			switch c.name {
			case "title":
				if now.Summary != "Another title" {
					t.Errorf("title %q", now.Summary)
				}
			case "severity":
				if now.Severity != "critical" {
					t.Errorf("severity %q", now.Severity)
				}
			}
			// What is shown before it is sent holds every value.
			shown := tool(t, "advisory", "--dir", r.dir, "--id", flawID, "--print", "text")
			want := []string{now.Summary, now.Severity, strings.TrimSpace(now.Description)}
			for _, v := range now.Vulnerabilities {
				want = append(want, v.Package.Name, v.Range, v.Patched)
			}
			for _, w := range want {
				if !strings.Contains(shown, w) {
					t.Errorf("what is shown lacks %q:\n%s", w, shown)
				}
			}
		})
	}
}

// TestAdvisoryRanges: inclusive ranges in the form GitHub uses, each with
// the first fix after it.
func TestAdvisoryRanges(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, affected, rest string
		want                 []string
	}{
		{"one", span("v0.13.1", "v0.17.3"), `"fixed":["v0.17.4"],"fixed_from":"v0.17.4"`, []string{">= 0.13.1, <= 0.17.3 -> 0.17.4"}},
		{"two minors", span("v0.13.1", "v0.18.4") + "," + span("v0.19.0", "v0.19.0"), `"fixed":["v0.19.1","v0.18.5"],"fixed_from":"v0.19.1"`,
			[]string{">= 0.13.1, <= 0.18.4 -> 0.18.5", "= 0.19.0 -> 0.19.1"}},
		{"one minor without its fix", span("v0.13.1", "v0.18.4") + "," + span("v0.19.0", "v0.19.2"), `"fixed":["v0.18.5"],"fixed_from":""`,
			[]string{">= 0.13.1, <= 0.18.4 -> 0.18.5", ">= 0.19.0, <= 0.19.2 -> "}},
		{"numbers, not letters", span("v0.9.0", "v0.9.9"), `"fixed":["v0.10.0","v0.9.10"],"fixed_from":"v0.10.0"`, []string{">= 0.9.0, <= 0.9.9 -> 0.9.10"}},
		{"no fix", span("v0.13.1", "v0.18.4"), `"fixed":[],"fixed_from":""`, []string{">= 0.13.1, <= 0.18.4 -> "}},
	} {
		dir := t.TempDir()
		r := &testRepo{t: t, dir: dir}
		r.put(noticeFile, list(2, `{"id":"SG-2026-002","severity":"low","title":"T","allows":"A.","do":"D.","affected":[`+c.affected+`],`+c.rest+`}`))
		var got []string
		for _, v := range getAdvisory(t, dir).Vulnerabilities {
			if v.Package.Ecosystem != "go" || v.Package.Name != "github.com/TheSphynxoid/sheerglass" {
				t.Errorf("%s: package %+v", c.name, v.Package)
			}
			got = append(got, v.Range+" -> "+v.Patched)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestSecurityPolicyAgrees: SECURITY.md promises what branch-rule enforces.
func TestSecurityPolicyAgrees(t *testing.T) {
	b, err := os.ReadFile("../../SECURITY.md")
	if err != nil {
		t.Fatal(err)
	}
	_, s, _ := strings.Cut(string(b), "## Which versions get fixes\n")
	s, _, ok := strings.Cut(s, "\n## ")
	s = strings.Join(strings.Fields(s), " ")
	// branch-rule tells of any patch of an older minor before v1.0, and from
	// v1.0 on of one more than supportDays after the next minor.
	if !ok || !strings.HasPrefix(s, "Before v1.0, one: the newest minor version") || !strings.Contains(s, "From v1.0 on, two: the newest minor") {
		t.Errorf("SECURITY.md does not name one minor before v1.0 and two from it: %q", s)
	}
	if days := regexp.MustCompile(`(\d+) days`).FindAllStringSubmatch(s, -1); len(days) != 1 || days[0][1] != fmt.Sprint(supportDays) {
		t.Errorf("SECURITY.md promises %v, branch-rule %d days", days, supportDays)
	}
}

// TestReleaseNotesHoldTheSecuritySection runs the part of release.sh that
// writes the notes.
func TestReleaseNotesHoldTheSecuritySection(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../scripts/release.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, part, ok := strings.Cut(string(b), "\n# Release notes:")
	part, _, ok2 := strings.Cut(part, "\necho \"release.sh:")
	if !ok || !ok2 {
		t.Fatal("release.sh has no part that writes the notes")
	}
	for _, c := range []struct{ name, tool, want string }{
		{"with a fix", `printf '## Security\n\n### SG\n'`, "The row.\n\n## Security\n\n### SG\n"},
		{"without", ":", "The row.\n"},
		{"the tool fails", "return 1", ""},
	} {
		dir := t.TempDir()
		r := &testRepo{t: t, dir: dir}
		r.put("docs/releasing.md", row("v0.18.5", "The row."))
		r.put("notes.sh", "set -eu\ntag=v0.18.5\nsign=faketool\nfaketool() {\n\t[ \"$*\" = 'notice-notes --tag v0.18.5' ] || exit 9\n\t"+c.tool+"\n}\n#"+part+"\n")
		cmd := exec.Command(findSh(t), "notes.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		got, _ := os.ReadFile(filepath.Join(dir, "release-notes.md"))
		if (err == nil) != (c.want != "") || string(got) != c.want {
			t.Errorf("%s: %v %s\nnotes %q, want %q", c.name, err, out, got, c.want)
		}
	}
}

func findSh(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("no sh here")
		}
		t.Fatal(err)
	}
	return sh
}

// fakeGitHub is a checkout with a notice, and a gh that answers from files
// and writes down what it is asked. The real gh is never reached: the script
// finds this one first, and its go is one that runs the tool built here.
type fakeGitHub struct {
	*testRepo
	bin, hub string
	releases map[string]any // releases.json, by tag
}

// The answers are in $HUB: advisories.json, releases.json, <GHSA>.json, new
// (the id of a new draft, if it isn't a good one), releases/<tag>.json
// and releases/<tag>/security-notice.json. A missing one is a 404.
const fakeGH = `#!/bin/sh
printf '%s\n' "$*" >>"$HUB/calls"
[ -z "${GH_DEBUG:-}${DEBUG:-}" ] || echo "Authorization: token $GH_TOKEN" >&2
answer() { if [ -f "$1" ]; then cat "$1"; else echo '{"message":"Not Found"}'; echo 'gh: Not Found (HTTP 404)' >&2; exit 1; fi; }
method=GET input= path= dir= what=$1
shift
if [ "$what" = release ]; then
	tag=$2
	while [ $# -gt 0 ]; do [ "$1" = --dir ] && dir=$2; shift; done
	mkdir -p "$dir"
	answer "$HUB/releases/$tag/security-notice.json" >"$dir/security-notice.json"
	exit
fi
[ "$what" = api ] || exit 9
while [ $# -gt 0 ]; do
	case "$1" in
	--method) method=$2; shift ;;
	--input) input=$2; shift ;;
	--hostname | -H | --jq) shift ;;
	repos/*) path=$1 ;;
	esac
	shift
done
case "$method $path" in
"GET "*/security-advisories\?*) answer "$HUB/advisories.json" ;;
"GET "*/security-advisories/*) answer "$HUB/${path##*/}.json" ;;
"GET "*/releases\?*) answer "$HUB/releases.json" ;;
"GET "*/releases/tags/*) answer "$HUB/releases/${path##*/}.json" ;;
"POST "*/security-advisories) cp "$input" "$HUB/sent"; [ ! -f "$HUB/fail" ] || exit 1; if [ -f "$HUB/new" ]; then cat "$HUB/new"; else echo GHSA-aaaa-bbbb-cccc; fi ;;
"PATCH "*/security-advisories/*) cp "$input" "$HUB/sent"; [ ! -f "$HUB/fail" ] || exit 1; echo '{}' ;;
*) echo "unexpected: $method $path" >&2; exit 9 ;;
esac
`

const fakeGo = `#!/bin/sh
[ "$1 $2" = "run ./tools/releasesign" ] || exit 9
shift 2
exec "$TOOL" "$@"
`

func newFakeGitHub(t *testing.T) *fakeGitHub {
	findSh(t)
	g := &fakeGitHub{&testRepo{t: t, dir: t.TempDir()}, t.TempDir(), t.TempDir(), map[string]any{}}
	g.answer("releases.json", "[]")
	b, err := os.ReadFile("../../scripts/advisory.sh")
	if err != nil {
		t.Fatal(err)
	}
	g.put("scripts/advisory.sh", string(b))
	for name, s := range map[string]string{"gh": fakeGH, "go": fakeGo} {
		if err := os.WriteFile(filepath.Join(g.bin, name), []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("go", "build", "-o", filepath.Join(g.bin, "releasesign.exe"), ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return g
}

func (g *fakeGitHub) answer(name string, v any) {
	g.t.Helper()
	b, ok := v.(string)
	if !ok {
		j, err := json.Marshal(v)
		if err != nil {
			g.t.Fatal(err)
		}
		b = string(j)
	}
	(&testRepo{t: g.t, dir: g.hub}).put(name, b)
}

// published makes tag a release with the notice, and the notes made from it.
func (g *fakeGitHub) published(tag, notice string, change ...string) {
	g.t.Helper()
	n, err := release.ParseNotice([]byte(notice))
	if err != nil {
		g.t.Fatal(err)
	}
	body := strings.NewReplacer(change...).Replace("The row.\n\n" + notesOf(n, tag))
	rel := map[string]any{"tag_name": tag, "draft": false, "prerelease": false,
		"body": strings.ReplaceAll(body, "\n", "\r\n"), "assets": []map[string]any{{"name": "security-notice.json"}}}
	g.answer("releases/"+tag+".json", rel)
	g.listed(tag, rel)
	g.answer("releases/"+tag+"/security-notice.json", notice)
}

// listed puts tag in GitHub's list of releases.
func (g *fakeGitHub) listed(tag string, rel map[string]any) {
	g.t.Helper()
	g.releases[tag] = rel
	list := []any{}
	for _, r := range g.releases {
		list = append(list, r)
	}
	g.answer("releases.json", list)
}

// hubAdvisory is the entry's advisory as GitHub holds it.
func (g *fakeGitHub) hubAdvisory(state string, change ...string) {
	g.t.Helper()
	a := getAdvisory(g.t, g.dir)
	a.GHSA, a.State = flawGHSA, state
	b, err := json.Marshal(a)
	if err != nil {
		g.t.Fatal(err)
	}
	g.answer(flawGHSA+".json", strings.NewReplacer(change...).Replace(string(b)))
}

const secretToken = "gho_madeUpTokenForThisTest"

// run runs the script with stdin, and returns its output and what it sent.
func (g *fakeGitHub) run(stdin string, args ...string) (out string, sent *advisory, err error) {
	g.t.Helper()
	os.Remove(filepath.Join(g.hub, "sent"))
	os.Remove(filepath.Join(g.hub, "calls"))
	cmd := exec.Command(findSh(g.t), append([]string{"scripts/advisory.sh"}, args...)...)
	cmd.Dir = g.dir
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), "PATH="+g.bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HUB="+filepath.ToSlash(g.hub),
		"TOOL="+filepath.ToSlash(filepath.Join(g.bin, "releasesign.exe")), "GH_TOKEN="+secretToken, "GH_DEBUG=api")
	b, err := cmd.CombinedOutput()
	out = string(b)
	if strings.Contains(out, secretToken) {
		g.t.Errorf("%v printed the token:\n%s", args, out)
	}
	s, rerr := os.ReadFile(filepath.Join(g.hub, "sent"))
	if rerr != nil {
		return out, nil, err
	}
	sent = &advisory{}
	if err := json.Unmarshal(s, sent); err != nil {
		g.t.Fatal(err)
	}
	// Whatever was sent was shown first.
	if i := strings.Index(out, "Type "); i < 0 || !strings.Contains(out[:i], strings.TrimSpace(sent.Description)) || !strings.Contains(out[:i], sent.Summary) {
		g.t.Errorf("%v sent something it did not show first:\n%s", args, out)
	}
	return out, sent, err
}

// refuses: the script fails, says want, and sends nothing.
func (g *fakeGitHub) refuses(name, want, stdin string, args ...string) {
	g.t.Helper()
	out, sent, err := g.run(stdin, args...)
	if err == nil || sent != nil || !strings.Contains(out, want) {
		g.t.Errorf("%s: err %v, sent %v; want a refusal with %q:\n%s", name, err, sent != nil, want, out)
	}
}

func TestAdvisoryDraft(t *testing.T) {
	t.Parallel()
	g := newFakeGitHub(t)
	g.put(noticeFile, list(2, flawEntry(`"advisory":"GHSA-aaaa-bbbb-cccc",`, "")))
	g.answer("advisories.json", "[]\n[]")

	g.refuses("no answer", "nothing was sent", "", "draft", flawID)
	g.refuses("another answer", "nothing was sent", "yes\n", "draft", flawID)
	out, sent, err := g.run("draft\n", "draft", flawID)
	if err != nil || sent == nil || sent.State != "" || sent.Summary != "A title" {
		t.Fatalf("%v, sent %+v\n%s", err, sent, out)
	}
	if !strings.Contains(out, `"advisory": "GHSA-aaaa-bbbb-cccc"`) {
		t.Errorf("the output does not say what to put in the entry:\n%s", out)
	}
	if calls := readFile(t, filepath.Join(g.hub, "calls")); strings.Contains(calls, "PATCH") || strings.Count(calls, "POST") != 1 {
		t.Errorf("calls:\n%s", calls)
	}

	// Not an id: whether there is a draft is not known.
	for _, odd := range []string{"null", "", "<html>", "GHSA-aaaa-bbbb-cccc-dddd", "a\nGHSA-aaaa-bbbb-cccc"} {
		g.answer("new", odd+"\n")
		if out, _, err := g.run("draft\n", "draft", flawID); err == nil || !strings.Contains(out, "Run this again") || strings.Contains(out, "Put this in") {
			t.Errorf("the answer %q: %v\n%s", odd, err, out)
		}
	}
	os.Remove(filepath.Join(g.hub, "new"))

	// GitHub has one already, on its second page: perhaps the answer to the
	// first try was lost.
	g.answer("advisories.json", `[{"ghsa_id":"GHSA-xxxx-xxxx-xxxx","description":"SG-2026-0021"}][{"ghsa_id":"GHSA-aaaa-bbbb-cccc","description":"as SG-2026-002."}]`)
	g.refuses("a second draft", "GHSA-aaaa-bbbb-cccc", "draft\n", "draft", flawID)
	os.Remove(filepath.Join(g.hub, "advisories.json"))
	g.refuses("no list", "404", "draft\n", "draft", flawID)

	// With the id in the entry, the draft gets the new text. One made from a
	// report on GitHub does not name the entry yet.
	g.put(noticeFile, list(2, flawEntry()))
	// What it replaces stands right before the question.
	g.hubAdvisory("draft", "SG-2026-002", "a report by somebody", "A title", "Their title")
	if out, sent, err := g.run("draft\n", "draft", flawID); err != nil || sent == nil || sent.State != "" {
		t.Errorf("%v, sent %+v\n%s", err, sent, out)
	} else if i, j, q := strings.Index(out, "Their title"), strings.Index(out, "a report by somebody"), strings.Index(out, "Type draft"); i < strings.Index(out, "Fixed in:") || j < i || q < j {
		t.Errorf("the old title and text are not right before the question:\n%s", out)
	}
	g.hubAdvisory("draft")
	if out, sent, err := g.run("", "draft", flawID); err != nil || sent != nil {
		t.Errorf("nothing to change: %v, sent %+v\n%s", err, sent, out)
	}
	g.hubAdvisory("draft", "SG-2026-002", "SG-2026-003")
	g.refuses("another flaw's draft", "SG-2026-003", "draft\n", "draft", flawID)
	g.hubAdvisory("published", "A title", "Old")
	g.refuses("published", "not a draft", "draft\n", "draft", flawID)

	for _, args := range [][]string{{"draft"}, {"draft", "SG-2"}, {"draft", "SG-2026-009"}, {"delete", flawID}, {}, {"draft", flawID, "x"}} {
		if out, sent, err := g.run("draft\n", args...); err == nil || sent != nil {
			t.Errorf("%q passed:\n%s", args, out)
		}
	}
}

func TestAdvisoryPublish(t *testing.T) {
	t.Parallel()
	g := newFakeGitHub(t)
	now := list(2, first, flawEntry())
	g.put(noticeFile, now)
	g.hubAdvisory("draft")
	publish := func(name, want string) {
		t.Helper()
		g.refuses(name, want, "publish\n", "publish", flawID)
	}

	publish("no release", "v0.18.5")
	g.published("v0.18.5", now)
	publish("one of two", "v0.19.1")
	g.published("v0.19.1", now)
	for _, what := range []string{"draft", "prerelease"} {
		rel := map[string]any{"tag_name": "v0.19.1", "draft": false, "prerelease": false, "body": ""}
		rel[what] = true
		g.answer("releases/v0.19.1.json", rel)
		publish(what, "v0.19.1 is not published")
	}
	g.answer("releases/v0.19.1.json", `{"tag_name":"v0.19.1"}`)
	publish("an answer that does not say", "v0.19.1")
	g.published("v0.19.1", list(2, first, flawEntry("Upgrade now.", "Wait.")))
	publish("another entry", "the notice of v0.19.1")
	g.published("v0.18.5", list(1, first))
	g.published("v0.19.1", list(1, first))
	publish("no release has the entry", "no published release has the entry")

	// Notes changed by hand hold nothing back; check names them.
	g.published("v0.18.5", now, "Upgrade now.", "Changed.")
	g.published("v0.19.1", now)
	g.refuses("no answer", "nothing was sent", "", "publish", flawID)
	if out, sent, err := g.run("publish\n", "publish", flawID); err != nil || sent == nil || sent.State != "published" {
		t.Errorf("%v, sent %+v\n%s", err, sent, out)
	}
	g.answer("fail", "")
	if out, sent, err := g.run("publish\n", "publish", flawID); err == nil || sent == nil || !strings.Contains(out, "again") {
		t.Errorf("a failed request: %v\n%s", err, out)
	}
	os.Remove(filepath.Join(g.hub, "fail"))

	// Again, after it is published: only what changed is sent.
	g.hubAdvisory("published")
	if out, sent, err := g.run("", "publish", flawID); err != nil || sent != nil {
		t.Errorf("nothing to change: %v, sent %+v\n%s", err, sent, out)
	}
	g.hubAdvisory("published", "A title", "Old")
	if out, sent, err := g.run("publish\n", "publish", flawID); err != nil || sent == nil || sent.State != "" {
		t.Errorf("a new text: %v, sent %+v\n%s", err, sent, out)
	}

	// Nothing is said while the newest version has the fix; if it has none,
	// that stands right before the question.
	g.hubAdvisory("draft")
	if out, _, _ := g.run("", "publish", flawID); strings.Contains(out, "has no fix yet") {
		t.Errorf("the newest version has the fix:\n%s", out)
	}
	open := list(3, first, flawEntry(`"v0.18.5","v0.19.1"`, `"v0.18.5"`, `"fixed_from":"v0.19.1"`, `"fixed_from":""`))
	g.put(noticeFile, open)
	g.published("v0.18.5", open)
	g.published("v0.19.1", list(1, first))
	g.hubAdvisory("draft")
	if out, sent, err := g.run("publish\n", "publish", flawID); err != nil || sent == nil ||
		strings.Index(out, "v0.19.1, the newest version, has no fix yet") < strings.Index(out, "Fixed in:") {
		t.Errorf("the newest version has no fix: %v\n%s", err, out)
	}
	g.put(noticeFile, now)
	g.published("v0.18.5", now)
	g.published("v0.19.1", now)

	g.hubAdvisory("closed")
	publish("closed", "neither a draft")
	g.hubAdvisory("draft", "SG-2026-002", "SG-2026-003")
	publish("another flaw's advisory", "does not name SG-2026-002")
	g.hubAdvisory("draft", flawGHSA, "GHSA-xxxx-xxxx-xxxx")
	publish("another id", "GHSA-xxxx-xxxx-xxxx")
	g.hubAdvisory("draft")
	g.put(noticeFile, list(2, flawEntry(`"advisory":"GHSA-aaaa-bbbb-cccc",`, "")))
	publish("no id", "draft")
	g.put(noticeFile, list(2, flawEntry(`["v0.18.5","v0.19.1"]`, "[]", `"fixed_from":"v0.19.1"`, `"fixed_from":""`)))
	publish("no fix", "no release fixes it yet")
}

func TestAdvisoryCheck(t *testing.T) {
	t.Parallel()
	g := newFakeGitHub(t)
	now := list(2, flawEntry())
	g.put(noticeFile, now)
	good := func() {
		g.hubAdvisory("published")
		g.published("v0.18.5", now)
		g.published("v0.19.1", now)
	}
	passes := func(name, want string) {
		t.Helper()
		if out, sent, err := g.run("", "check", flawID); err != nil || sent != nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	good()
	passes("all agree", "agree")
	for _, c := range []struct {
		name, want string
		change     func()
	}{
		{"still a draft", "not published", func() { g.hubAdvisory("draft") }},
		{"title", "advisory's title", func() { g.hubAdvisory("published", "A title", "B") }},
		{"severity", "advisory's severity", func() { g.hubAdvisory("published", `"high"`, `"low"`) }},
		{"range", "advisory's list of versions", func() { g.hubAdvisory("published", "0.18.4\"", "0.18.3\"") }},
		{"text", "advisory's text", func() { g.hubAdvisory("published", "Upgrade now.", "Wait.") }},
		{"notes", "the notes of v0.19.1", func() { g.published("v0.19.1", now, "Upgrade now.", "Wait.") }},
		{"notice", "the notice of v0.18.5", func() { g.published("v0.18.5", list(2, flawEntry("Upgrade now.", "Wait."))) }},
		{"newer notice", "serial 3", func() { g.published("v0.18.5", list(3, flawEntry("Upgrade now.", "Wait."))) }},
		{"broken notice", "the notice of v0.18.5", func() { g.answer("releases/v0.18.5/security-notice.json", "{}") }},
		{"no notice", "v0.18.5", func() { os.Remove(filepath.Join(g.hub, "releases", "v0.18.5", "security-notice.json")) }},
	} {
		good()
		c.change()
		g.refuses(c.name, c.want, "", "check", flawID)
	}
	// v0.18.5 came first, with a list that could not name v0.19.1.
	good()
	g.published("v0.18.5", list(1, flawEntry(`["v0.18.5","v0.19.1"]`, `["v0.18.5"]`, `"fixed_from":"v0.19.1"`, `"fixed_from":""`)))
	passes("an older list", "v0.18.5 has an older list")
}

// TestAdvisoryAfterACorrection: the entry was corrected in a release after
// those that fix the problem. Their signed lists can't change.
func TestAdvisoryAfterACorrection(t *testing.T) {
	t.Parallel()
	g := newFakeGitHub(t)
	was, now := list(2, flawEntry()), list(3, flawEntry("Upgrade now.", "Upgrade, then redeploy."))
	g.put(noticeFile, was)
	g.hubAdvisory("published")
	g.published("v0.18.5", was)
	g.published("v0.19.1", was)
	g.put(noticeFile, now)
	g.refuses("not released", "no published release has the entry", "publish\n", "publish", flawID)

	// Neither a draft nor a release without a list counts.
	g.listed("v0.20.0", map[string]any{"tag_name": "v0.20.0", "draft": true, "prerelease": false, "assets": []map[string]any{{"name": "security-notice.json"}}})
	g.listed("v0.19.9", map[string]any{"tag_name": "v0.19.9", "draft": false, "prerelease": false, "assets": []any{}})
	g.refuses("only a draft has it", "no published release has the entry", "publish\n", "publish", flawID)
	delete(g.releases, "v0.20.0")
	delete(g.releases, "v0.19.9")

	for _, tag := range []string{"v0.19.10", "v0.18.6"} { // of either minor
		g.put(noticeFile, was)
		g.hubAdvisory("published")
		g.put(noticeFile, now)
		g.published("v0.19.2", was)
		g.published(tag, now)
		g.refuses(tag+": check", "advisory's text", "", "check", flawID)
		if out, sent, err := g.run("publish\n", "publish", flawID); err != nil || sent == nil || !strings.Contains(sent.Description, "redeploy") {
			t.Errorf("%s: %v, sent %+v\n%s", tag, err, sent, out)
		}
		g.hubAdvisory("published")
		if out, _, err := g.run("", "check", flawID); err != nil || !strings.Contains(out, "agree") {
			t.Errorf("%s: %v\n%s", tag, err, out)
		}
		if tag == "v0.19.10" {
			// Every fixed version must still be there.
			gone := filepath.Join(g.hub, "releases", "v0.18.5.json")
			b := readFile(t, gone)
			os.Remove(gone)
			g.refuses("a fixed version is gone", "v0.18.5", "publish\n", "publish", flawID)
			g.answer("releases/v0.18.5.json", b)
			// A checkout older than the newest list.
			g.put(noticeFile, was)
			g.refuses("an old checkout", "the notice of v0.19.10", "publish\n", "publish", flawID)
		}
		delete(g.releases, tag)
	}
}

// TestRangesInAnyOrder: GitHub may give the ranges back in another order.
func TestRangesInAnyOrder(t *testing.T) {
	t.Parallel()
	r := &testRepo{t: t, dir: t.TempDir()}
	r.put(noticeFile, list(2, flawEntry()))
	want, got := getAdvisory(t, r.dir), getAdvisory(t, r.dir)
	slices.Reverse(got.Vulnerabilities)
	first := got.Vulnerabilities[0]
	if d := got.differences(want); len(d) > 0 {
		t.Errorf("the same ranges differ: %q", d)
	}
	if got.Vulnerabilities[0] != first {
		t.Error("the comparison reordered what it was given")
	}
	got.Vulnerabilities[0].Patched = "0.19.2"
	if d := got.differences(want); len(d) != 1 {
		t.Errorf("another fixed version: %q", d)
	}
}

// TestAdvisoryNeverGoesBack: a checkout whose entry went back to an older
// text, under a serial no release has yet, agrees with an older list only.
// The newest list published so far is what counts.
func TestAdvisoryNeverGoesBack(t *testing.T) {
	t.Parallel()
	g := newFakeGitHub(t)
	old, corrected := flawEntry(), flawEntry("Upgrade now.", "Upgrade, then redeploy.")
	const want = "no published release has the entry"
	g.published("v0.18.5", list(2, old))
	g.published("v0.19.1", list(2, old))
	g.published("v0.18.6", list(4, corrected))
	g.published("v0.19.2", list(3, old))

	g.put(noticeFile, list(5, old))
	g.hubAdvisory("draft")
	g.refuses("publish", want, "publish\n", "publish", flawID)
	// GitHub has the old text too, so nothing else differs.
	g.hubAdvisory("published")
	g.refuses("check", want, "", "check", flawID)

	// The newest list's text passes, also under a serial not released yet.
	g.put(noticeFile, list(5, corrected))
	g.hubAdvisory("published")
	if out, _, err := g.run("", "check", flawID); err != nil || !strings.Contains(out, "agree") {
		t.Errorf("the newest text: %v\n%s", err, out)
	}
	// Two newest lists that contradict each other vouch for neither.
	g.published("v0.19.2", list(4, old))
	g.refuses("two newest lists", want, "", "check", flawID)
}
