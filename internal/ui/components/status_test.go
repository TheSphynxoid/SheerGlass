package components

import (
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
	"Chain verified": BadgeOK, "Chain broken at #": BadgeErr,
}

// computedBadges are the badges whose word is not written where they stand,
// with where it comes from.
var computedBadges = map[string]string{
	"kind, word":                                   "Badge and Banner themselves",
	"BadgeErr, word":                               "Banner: a label its caller writes",
	"BadgeWarn, word":                              "Banner: a label its caller writes",
	"a.StatusKind, a.Status":                       "appStatus",
	"p.StatusKind, p.Status":                       "appStatus",
	"b.Kind, b.Word":                               "backupBadge",
	"res.Kind, res.Word":                           "backupBadge",
	"p.Self.Kind, p.Self.Word":                     "selfBadge",
	"d.Kind, d.Word":                               "deploymentRows",
	"j.LastKind, j.LastWord":                       "runBadge",
	"p.Run.Kind, p.Run.Word":                       "runBadge",
	"r.Kind, r.Word":                               "runBadge",
	"r.Kind, r.State":                              "dns.go",
	"v.Kind, v.Word":                               "updateState",
	"p.ChainKind, p.ChainWord":                     "audit.go",
	"s.Kind, s.Word":                               "StatusBadge",
	"p.Deployments[0].Kind, p.Deployments[0].Word": "deploymentRows",
	"components.BadgeNeutral, z.Status":            "Cloudflare's own word for a zone that is not active",
	`components.BadgeWarn, strconv.Itoa(c.Restarting)+" restarting"`: "a count",
	`components.BadgeErr, strconv.Itoa(c.Failed)+" failed"`:          "a count",
}

var (
	// badgeCall is a badge in a template, badgePair a kind and its word
	// anywhere: Badge(BadgeOK, "x"), return BadgeOK, "x", Kind: BadgeOK, Word: "x".
	badgeCall = regexp.MustCompile(`@(?:components\.)?Badge\((.*)\)\s*(?:</\w+>)?\s*$`)
	badgePair = regexp.MustCompile(`(?:components\.)?\bBadge(OK|Warn|Err|Accent|Neutral), ?(?:\w+: ?)?("[^"]*"|[^\s"][^\n]*)`)
)

const badgeHelp = `
A badge shows a word of one list, so that a state reads the same on every page.
 - A state that components/status.go has already: use that Status (@StatusBadge(StatusX), or StatusX.Badge() in Go).
 - A new state: add a Status there, to Statuses too. Its word must be new, and true where it shows.
 - No state, only a label: add it to plainWords in components/status_test.go.
 - A word that comes from a variable: let a function choose a Status for each value, StatusUnknown for any other,
   and add the badge to computedBadges there.`

// TestBadgeWordsAreListed keeps every badge's word in one list with one kind.
func TestBadgeWordsAreListed(t *testing.T) {
	kinds := map[string]BadgeKind{"OK": BadgeOK, "Warn": BadgeWarn, "Err": BadgeErr, "Accent": BadgeAccent, "Neutral": BadgeNeutral}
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

	used, helped := map[string]bool{}, false
	fail := func(format string, args ...any) {
		t.Helper()
		t.Errorf(format, args...)
		if !helped {
			helped = true
			t.Log(badgeHelp)
		}
	}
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
			if path != root && strings.HasPrefix(name, ".") || name == "node_modules" || name == "bin" {
				return fs.SkipDir
			}
			return nil
		}
		templ := strings.HasSuffix(name, ".templ")
		if !templ && !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_templ.go") || strings.HasSuffix(name, "_test.go") ||
			name == "status.go" && filepath.Base(filepath.Dir(path)) == "components" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if i := strings.Index(line, "//"); i >= 0 && strings.TrimSpace(line[:i]) == "" {
				continue
			}
			m := badgePair.FindStringSubmatch(line)
			if m != nil && strings.HasPrefix(m[2], `"`) {
				word, kind := strings.Trim(m[2], `"`), kinds[m[1]]
				used[word] = true
				if want, ok := listed[word]; !ok {
					fail("%s: the badge word %q is in no list", path, word)
				} else if want != kind {
					fail("%s: the badge %q is of kind Badge%s, and of another in the list", path, word, m[1])
				}
				continue
			}
			args := ""
			if c := badgeCall.FindStringSubmatch(line); c != nil {
				args = c[1]
			} else if m != nil && !templ {
				args = strings.TrimSpace(m[0])
			}
			if args == "" {
				continue
			}
			used[args] = true
			if computedBadges[args] == "" {
				fail("%s: the word of the badge (%s) is computed, and nothing says from where", path, args)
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
		if !used[c] && c != "kind, word" {
			t.Errorf("computedBadges has (%s), which is nowhere", c)
		}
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
