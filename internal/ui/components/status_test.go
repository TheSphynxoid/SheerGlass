package components

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// plainWords are the badges' words that are no state, with their kind.
var plainWords = map[string]BadgeKind{
	"Operator": BadgeAccent, "Update": BadgeWarn, "To do": BadgeNeutral, "Refused": BadgeErr,
	"Set": BadgeOK, "Not set": BadgeNeutral, "set-only": BadgeNeutral, "Yes": BadgeOK, "No": BadgeNeutral,
	"Saved": BadgeOK, "Not applied": BadgeWarn, "Not seen by the token": BadgeWarn,
	"0 restarting": BadgeNeutral, "0 failed": BadgeNeutral,
	// The running version's security (security.go): "Not known" is a
	// warning, never "safe".
	"Security": BadgeErr, "Affected": BadgeErr, "No known problem": BadgeOK, "Not known": BadgeWarn,
	// The box's last release check (updates.go).
	"Checking": BadgeAccent, "Finished": BadgeOK, "Not started": BadgeErr,
	// The encryption at rest (platform_encryption.go), and an audit entry
	// whose encrypted part doesn't open (audit.templ).
	"Under way": BadgeAccent, "Choice": BadgeNeutral, "Option": BadgeAccent, "Intact": BadgeOK, "Broken": BadgeErr, "Can’t be checked": BadgeWarn, "Can’t be opened": BadgeErr,
}

// computedBadges are the badges whose word is not written where they stand,
// by file and arguments, with where the word comes from.
var computedBadges = map[string]string{
	"components/badge.templ: s.Kind, s.Word":                                               "StatusBadge",
	"components/banner.templ: BadgeErr, word":                                              "a label its caller writes",
	"components/banner.templ: BadgeWarn, word":                                             "a label its caller writes",
	"pages/apps.templ: a.StatusKind, a.Status":                                             "appStatus",
	"pages/overview.templ: a.StatusKind, a.Status":                                         "appStatus",
	"pages/app_overview.templ: p.StatusKind, p.Status":                                     "appStatus",
	"pages/app_overview.templ: p.Deployments[0].Kind, p.Deployments[0].Word":               "deploymentRows",
	"pages/app.templ: d.Kind, d.Word":                                                      "deploymentRows",
	"pages/app.templ: b.Kind, b.Word":                                                      "backupBadge",
	"pages/app_more.templ: res.Kind, res.Word":                                             "backupBadge",
	"pages/backups.templ: b.Kind, b.Word":                                                  "backupBadge",
	"pages/backups.templ: p.Self.Kind, p.Self.Word":                                        "selfBadge",
	"pages/app_runs.templ: j.LastKind, j.LastWord":                                         "runBadge",
	"pages/app_runs.templ: p.Run.Kind, p.Run.Word":                                         "runBadge",
	"pages/app_runs.templ: r.Kind, r.Word":                                                 "runBadge",
	"pages/dns.templ: r.Kind, r.State":                                                     "dns.go",
	"pages/updates.templ: v.Kind, v.Word":                                                  "updateState",
	"pages/audit.templ: p.ChainKind, p.ChainWord":                                          "audit.go",
	"pages/platform_audit.templ: c.Kind, c.Word":                                           "auditBadge in audit.go",
	"pages/platform_encryption.templ: f.Badge, f.Word":                                     "platform_encryption.go",
	"pages/settings.templ: components.BadgeNeutral, z.Status":                              "Cloudflare's own word for a zone that is not active",
	`pages/overview.templ: components.BadgeWarn, strconv.Itoa(c.Restarting)+" restarting"`: "a count",
	`pages/overview.templ: components.BadgeErr, strconv.Itoa(c.Failed)+" failed"`:          "a count",
}

// handBadges are the files that write the class badge themselves, with how
// many times and why.
var handBadges = map[string]struct {
	times int
	why   string
}{
	"components/badge.templ":  {5, "Badge itself"},
	"components/topbar.templ": {1, "the live badge, whose word app.js changes"},
	"pages/inbox.templ":       {1, "an organisation's name"},
}

const badgeHelp = `
A badge shows a word of one list, so that a state reads the same on every page.
 - A state that components/status.go has already: use that Status (@StatusBadge(StatusX), or StatusX.Badge() in Go).
 - A new state: add a Status there, to Statuses too. Its word must be new, and true where it shows.
 - No state, only a label: write Badge(kind, "word") and add the word to plainWords in components/status_test.go.
 - A word that comes from a variable: let a function choose a Status for each value, StatusUnknown for any other,
   and add the badge to computedBadges there, under its file.`

var (
	commentLine = regexp.MustCompile(`(?m)^[ \t]*//.*$|[ \t]// [^"\n]*$`)
	badgeCall   = regexp.MustCompile(`\bBadge\(`)
	writtenArgs = regexp.MustCompile(`^(?:components\.)?Badge(OK|Warn|Err|Accent|Neutral), "([^"]*)"$`)
	// badgeKindUse is a kind outside a Badge call; badgePair one with its
	// word: return BadgeOK, "x" or Kind: BadgeOK, Word: "x".
	badgeKindUse = regexp.MustCompile(`\b(?:components\.)?Badge(?:OK|Warn|Err|Accent|Neutral)\b`)
	badgePair    = regexp.MustCompile(`^(?:components\.)?Badge(OK|Warn|Err|Accent|Neutral),\s*(?:\w+:\s*)?"([^"]*)"`)
	statusMade   = regexp.MustCompile(`\bcomponents\.Status\{`)
	statusMadeIn = regexp.MustCompile(`(?:^|[^.\w])Status\{`)
	wordSet      = regexp.MustCompile(`\.(?:Word|LastWord|ChainWord)\s*=\s*"([^"]*)"`)
	badgeClass   = regexp.MustCompile("[\"'` ]badge[\"'` ]")
	spaces       = regexp.MustCompile(`\s+`)
)

var kindNames = map[string]BadgeKind{"OK": BadgeOK, "Warn": BadgeWarn, "Err": BadgeErr, "Accent": BadgeAccent, "Neutral": BadgeNeutral}

// badgeArgs is what stands between the bracket that opens at src[open] and
// the one that closes it, its white space joined, and where that one is.
func badgeArgs(src string, open int) (string, int) {
	depth, quote := 0, byte(0)
	for i := open; i < len(src); i++ {
		switch c := src[i]; {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return strings.TrimSpace(spaces.ReplaceAllString(src[open+1:i], " ")), i
			}
		}
	}
	return "a call that does not end", len(src)
}

// badgeFaults is what is wrong with the badges of the source src of file. It
// fails closed: every Badge call and every kind must be one it can read. used
// gets the plain words and computed badges it met.
func badgeFaults(file, src string, listed map[string]BadgeKind, used map[string]bool) []string {
	var faults []string
	src = commentLine.ReplaceAllString(src, "")
	word := func(kind, w string) {
		used[w] = true
		if want, ok := listed[w]; !ok {
			faults = append(faults, fmt.Sprintf("the badge word %q is in no list", w))
		} else if want != kindNames[kind] {
			faults = append(faults, fmt.Sprintf("the badge %q is of kind Badge%s, and of another in the list", w, kind))
		}
	}
	rest, from := "", 0
	for _, at := range badgeCall.FindAllStringIndex(src, -1) {
		if at[0] < from || strings.HasSuffix(src[:at[0]], "templ ") {
			continue // within a call already read, or Badge's own declaration
		}
		args, end := badgeArgs(src, at[1]-1)
		rest += src[from:at[0]]
		from = min(end+1, len(src))
		if args == "" && strings.HasSuffix(src[:at[0]], ".") {
			continue // a Status's method
		}
		if m := writtenArgs.FindStringSubmatch(args); m != nil {
			word(m[1], m[2])
			continue
		}
		used[file+": "+args] = true
		if computedBadges[file+": "+args] == "" {
			faults = append(faults, fmt.Sprintf("the word of the badge (%s) is computed, and nothing says from where", args))
		}
	}
	rest += src[from:]
	if file != "components/badge.templ" {
		for _, at := range badgeKindUse.FindAllStringIndex(rest, -1) {
			if m := badgePair.FindStringSubmatch(rest[at[0]:]); m != nil {
				word(m[1], m[2])
				continue
			}
			line, _, _ := strings.Cut(rest[at[0]:], "\n")
			faults = append(faults, fmt.Sprintf("a badge kind without a written word: %s", line))
		}
	}
	if statusMade.MatchString(rest) || strings.HasPrefix(file, "components/") && statusMadeIn.MatchString(rest) {
		faults = append(faults, "a Status is made outside components/status.go")
	}
	for _, m := range wordSet.FindAllStringSubmatch(rest, -1) {
		if _, ok := listed[m[1]]; !ok {
			faults = append(faults, fmt.Sprintf("the word %q, set without a kind, is in no list", m[1]))
		}
	}
	if n := len(badgeClass.FindAllString(src, -1)); n != handBadges[file].times {
		faults = append(faults, fmt.Sprintf("the class badge is written %d times by hand, want %d: use Badge", n, handBadges[file].times))
	}
	return faults
}

// listedWords are the words of Statuses and plainWords.
func listedWords(t *testing.T) map[string]BadgeKind {
	t.Helper()
	listed := map[string]BadgeKind{}
	for _, s := range Statuses {
		if _, twice := listed[s.Word]; twice {
			t.Errorf("Statuses has %q twice", s.Word)
		}
		if s.Word == "" || strings.ToUpper(s.Word[:1]) != s.Word[:1] {
			t.Errorf("the status %q does not start with a capital", s.Word)
		}
		listed[s.Word] = s.Kind
	}
	for w, k := range plainWords {
		if _, twice := listed[w]; twice {
			t.Errorf("%q is in Statuses and in plainWords", w)
		}
		listed[w] = k
	}
	return listed
}

// TestBadgeWordsAreListed keeps every badge's word in one list with one kind.
func TestBadgeWordsAreListed(t *testing.T) {
	listed, used, helped := listedWords(t), map[string]bool{}, false
	root := filepath.Join("..", "..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && strings.HasPrefix(name, ".") || name == "node_modules" || name == "bin" || name == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		file := strings.TrimPrefix(filepath.ToSlash(rel), "internal/ui/")
		if ext := filepath.Ext(name); ext != ".templ" && ext != ".go" && file != "assets/app.js" ||
			strings.HasSuffix(name, "_templ.go") || strings.HasSuffix(name, "_test.go") || file == "components/status.go" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, f := range badgeFaults(file, strings.ReplaceAll(string(b), "\r\n", "\n"), listed, used) {
			t.Errorf("%s: %s", file, f)
			if !helped {
				helped = true
				t.Log(badgeHelp)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for w := range plainWords {
		if !used[w] {
			t.Errorf("plainWords has %q, which no badge shows", w)
		}
	}
	for c := range computedBadges {
		if !used[c] {
			t.Errorf("computedBadges has (%s), which is nowhere", c)
		}
	}
}

// TestBadgeFaults keeps TestBadgeWordsAreListed seeing a badge however it is
// made.
func TestBadgeFaults(t *testing.T) {
	listed := listedWords(t)
	for name, src := range map[string]string{
		"a new word":                      `@components.Badge(components.BadgeOK, "Splendid")`,
		"another colour":                  `@components.Badge(components.BadgeOK, "Failed")`,
		"a variable":                      `@components.Badge(components.BadgeWarn, x.State)`,
		"a Status made elsewhere":         `s := components.Status{components.BadgeOK, "Splendid"}`,
		"a listed Status made elsewhere":  `s := components.Status{components.BadgeErr, "Failed"}`,
		"a call on two lines":             "@components.Badge(components.BadgeOK,\n\t\"Splendid\")",
		"a pair on two lines":             "return components.BadgeOK,\n\t\"Splendid\"",
		"a second badge on the line":      `<p>@components.Badge(components.BadgeErr, "Failed") @components.Badge(components.BadgeOK, "Splendid")</p>`,
		"a computed badge, text after it": `@components.Badge(k, w) since today`,
		"a Status with its word first":    `s := components.Status{Word: "Splendid", Kind: components.BadgeOK}`,
		"a Status with a raw word":        `s := components.Status{Kind: components.BadgeOK, Word: x.State}`,
		"a Status without a kind":         `s := components.Status{Word: x.State}`,
		"a badge by hand":                 `<span class="badge badge-ok">Splendid</span>`,
		"a badge by hand, alone":          `<span class="badge">Splendid</span>`,
		"another page's computed badge":   `@components.Badge(r.Kind, r.Word)`,
		"a word without its kind":         `row.Word = "Splendid"`,
		"a kind without its word":         `row.Kind = components.BadgeOK`,
	} {
		if got := badgeFaults("pages/new.templ", src, listed, map[string]bool{}); len(got) == 0 {
			t.Errorf("%s is not seen: %s", name, src)
		}
	}
	for _, src := range []string{
		`@components.Badge(components.BadgeErr, "Failed")`, `@components.StatusBadge(components.StatusDone)`,
		`row.Kind, row.Word = components.StatusDone.Badge()`, `// a comment on Badge(x, y) and BadgeOK`, `p.badge-like("badges")`,
	} {
		if got := badgeFaults("pages/new.templ", src, listed, map[string]bool{}); len(got) > 0 {
			t.Errorf("%s: %v", src, got)
		}
	}
	if got := badgeFaults("components/new.go", `var s = Status{BadgeErr, "Failed"}`, listed, map[string]bool{}); len(got) == 0 {
		t.Error("a Status made in components, but not in status.go, is not seen")
	}
}

// TestStatusesIsComplete keeps every Status variable in Statuses.
func TestStatusesIsComplete(t *testing.T) {
	b, err := os.ReadFile("status.go")
	if err != nil {
		t.Fatal(err)
	}
	vars, list, ok := strings.Cut(string(b), "var Statuses = ")
	if !ok {
		t.Fatal("no Statuses")
	}
	ms := regexp.MustCompile(`(?m)^\t(Status\w+)\s*= Status\{`).FindAllStringSubmatch(vars, -1)
	if len(ms) != len(Statuses) {
		t.Errorf("%d variables, %d in Statuses", len(ms), len(Statuses))
	}
	for _, m := range ms {
		if !regexp.MustCompile(`\b` + m[1] + `,`).MatchString(list) {
			t.Errorf("%s is not in Statuses", m[1])
		}
	}
}
