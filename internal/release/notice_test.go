package release

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	sheerglass "github.com/TheSphynxoid/sheerglass"
)

const goodFix = `{"id":"SG-2026-001","severity":"high","title":"T","allows":"A","do":"D","affected":[{"from":"v0.13.1","to":"v0.17.3"}],"fixed":["v0.17.4"],"fixed_from":"v0.17.4"}`

func noticeOf(fixes ...string) string {
	return `{"format":1,"serial":1,"issued":"2026-12-15","fixes":[` + strings.Join(fixes, ",") + `]}`
}

// swap replaces old, which must be there once, so that a case cannot
// silently test the unchanged text.
func swap(t *testing.T, s, old, new string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q is in the text %d times, want once", old, strings.Count(s, old))
	}
	return strings.Replace(s, old, new, 1)
}

func mustParse(t *testing.T, s string) *Notice {
	t.Helper()
	n, err := ParseNotice([]byte(s))
	if err != nil {
		t.Fatalf("refused: %v\n%s", err, s)
	}
	return n
}

func fixWith(t *testing.T, affected, fixed, from string) string {
	t.Helper()
	f := swap(t, goodFix, `[{"from":"v0.13.1","to":"v0.17.3"}]`, affected)
	return swap(t, f, `["v0.17.4"],"fixed_from":"v0.17.4"`, fixed+`,"fixed_from":"`+from+`"`)
}

func parseFix(t *testing.T, affected, fixed, from string) *Notice {
	t.Helper()
	return mustParse(t, noticeOf(fixWith(t, affected, fixed, from)))
}

// wantAnswers takes lines of "version state, the ids or the reason".
func wantAnswers(t *testing.T, name string, n *Notice, lines ...string) {
	t.Helper()
	for _, line := range lines {
		version, want, _ := strings.Cut(line, " ")
		a := n.Check(version)
		got := a.State.String()
		for _, f := range a.Fixes {
			got += " " + f.ID
		}
		if a.Reason != "" {
			got += " " + string(a.Reason)
		}
		if got != want {
			t.Errorf("%s: Check(%q) = %s; want %s", name, version, got, want)
		}
		// Of a list with one flaw, the flaw alone says the same.
		if len(n.Fixes) == 1 && n.Fixes[0].Check(version) != a.State {
			t.Errorf("%s: the flaw alone: Check(%q) = %s; want %s", name, version, n.Fixes[0].Check(version), a.State)
		}
	}
}

func TestCheck(t *testing.T) {
	twoMinors := fixWith(t, `[{"from":"v0.13.1","to":"v0.18.9"},{"from":"v0.19.0","to":"v0.19.0"}]`, `["v0.18.10","v0.19.1"]`, "v0.19.1")
	twoMinors = swap(t, twoMinors, "SG-2026-001", "SG-2026-002")
	wantAnswers(t, "two fixes", mustParse(t, noticeOf(goodFix, twoMinors)),
		"v0.12.0 not_affected",
		"v0.13.0 not_affected",
		"v0.13.1 affected SG-2026-001 SG-2026-002",
		"v0.17.3 affected SG-2026-001 SG-2026-002",
		"v0.17.4 affected SG-2026-002",
		"v0.18.2 affected SG-2026-002",
		"v0.18.9 affected SG-2026-002",
		"v0.18.10 not_affected",
		"v0.19.0 affected SG-2026-002",
		"v0.19.1 not_affected",
		"v1.0.0 not_affected",
		// A build counts as the release it was made after, but never as safe.
		"v0.17.3+3.gabc1234 affected SG-2026-001 SG-2026-002",
		"v0.18.10+1.gabc1234.dirty unknown development_build",
		"v0.0.0+gabc1234 unknown development_build",
	)
	n := mustParse(t, noticeOf(goodFix))
	wantAnswers(t, "one fix", n, "v0.17.3+3.gabc1234 affected SG-2026-001", "v0.17.4 not_affected", "v0.17.4+1.gabc1234 unknown development_build")
	for _, v := range []string{"", "dev", "0.17.3", "V0.17.3", "v0.17", "v0.17.03", "v0.17.3-rc1", "v0.17.3-rc1+1.gabc", "v0.17.3+", "v0.17.3+a b", "v0.17.3\n"} {
		if a := n.Check(v); !reflect.DeepEqual(a, Answer{Reason: ReasonNoVersion}) {
			t.Errorf("Check(%q) = %+v", v, a)
		}
	}
}

// What no range covers is safe only for a reason the list gives.
func TestUncoveredIsNotSafe(t *testing.T) {
	// The next release of any kind must not end the alert.
	wantAnswers(t, "no fix yet", parseFix(t, `[{"from":"v0.19.0","to":"v0.19.2"}]`, `[],"limited":["v0.19.2"]`, ""),
		"v0.18.9 not_affected", "v0.19.2 affected SG-2026-001", "v0.19.3 affected SG-2026-001", "v0.20.0 affected SG-2026-001",
		"v0.20.0+1.gabc affected SG-2026-001")
	wantAnswers(t, "one minor without a fix", parseFix(t, `[{"from":"v0.13.1","to":"v0.18.4"},{"from":"v0.19.0","to":"v0.19.0"}]`, `["v0.19.1"]`, "v0.19.1"),
		"v0.18.4 affected SG-2026-001", "v0.18.5 unknown not_covered", "v0.19.0 affected SG-2026-001", "v0.19.1 not_affected")
	wantAnswers(t, "a gap before a new minor", parseFix(t, `[{"from":"v0.13.1","to":"v0.17.2"}]`, `["v0.18.0"]`, "v0.18.0"),
		"v0.17.2 affected SG-2026-001", "v0.17.3 unknown not_covered", "v0.18.0 not_affected")
	cameBack := `[{"from":"v0.18.4","to":"v0.18.4"},{"from":"v0.13.1","to":"v0.17.3"}]`
	wantAnswers(t, "the flaw came back", parseFix(t, cameBack, `["v0.17.4","v0.18.0"]`, ""),
		"v0.17.4 not_affected", "v0.17.9 not_affected", "v0.18.0 not_affected", "v0.18.3 not_affected",
		"v0.18.4 affected SG-2026-001", "v0.18.5 unknown not_covered", "v0.19.0 unknown not_covered")
	wantAnswers(t, "the flaw came back, in part", parseFix(t, cameBack, `["v0.17.4"]`, ""),
		"v0.17.4 not_affected", "v0.18.0 unknown not_covered", "v0.18.4 affected SG-2026-001", "v0.18.5 unknown not_covered")

	// A fix vouches for its own minor alone: a newer minor can be older than
	// it. Only fixed_from vouches for them all.
	wantAnswers(t, "the newer minor is forgotten", parseFix(t, `[{"from":"v0.13.1","to":"v0.18.4"}]`, `["v0.18.5"]`, ""),
		"v0.18.4 affected SG-2026-001", "v0.18.5 not_affected", "v0.18.6 not_affected",
		"v0.19.0 unknown not_covered", "v0.19.1 unknown not_covered", "v0.20.0 unknown not_covered")
	wantAnswers(t, "its range starts late", parseFix(t, `[{"from":"v0.13.1","to":"v0.18.4"},{"from":"v0.19.1","to":"v0.19.1"}]`, `["v0.18.5","v0.19.2"]`, "v0.19.2"),
		"v0.18.5 not_affected", "v0.19.0 unknown not_covered", "v0.19.1 affected SG-2026-001", "v0.19.2 not_affected", "v0.20.0 not_affected")
	wantAnswers(t, "a minor between is forgotten", parseFix(t, `[{"from":"v0.13.1","to":"v0.17.3"},{"from":"v0.19.0","to":"v0.19.0"}]`, `["v0.17.4","v0.19.1"]`, "v0.19.1"),
		"v0.17.4 not_affected", "v0.18.4 unknown not_covered", "v0.19.0 affected SG-2026-001", "v0.19.1 not_affected")

	// A flaw that is certain outweighs one that is not.
	unclear := swap(t, fixWith(t, `[{"from":"v0.13.1","to":"v0.15.0"}]`, `["v0.18.0"]`, "v0.18.0"), "SG-2026-001", "SG-2026-002")
	wantAnswers(t, "both", mustParse(t, noticeOf(unclear, goodFix)),
		"v0.17.3 affected SG-2026-001", "v0.17.4 unknown not_covered", "v0.18.0 not_affected")
}

// For lists made at random: a version at or after the start of a range is
// safe exactly when fixed_from is at or before it, or a fix of its own minor
// lies after that range and at or before it.
func TestSafeNeedsAFix(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	version := func(i int) string { return fmt.Sprintf("v0.%d.%d", 8+i/4, 8+i%4) } // v0.8.8 to v0.11.11
	zero := func(i int) string { return fmt.Sprintf("v0.%d.%d", 9+i/3, i%3) }
	parsed, safe, unknown := 0, 0, 0
	for range 15000 {
		name, perMinor := version, 4
		if rnd.IntN(2) == 0 {
			name, perMinor = zero, 3
		}
		type span struct{ from, to int }
		var spans []span
		var ranges, fixed []string
		for range 1 + rnd.IntN(3) {
			from := rnd.IntN(12)
			to := min(11, from+rnd.IntN(4))
			spans = append(spans, span{from, to})
			ranges = append(ranges, fmt.Sprintf(`{"from":%q,"to":%q}`, name(from), name(to)))
		}
		var fixes []int
		for range rnd.IntN(4) {
			i := rnd.IntN(12)
			fixes = append(fixes, i)
			fixed = append(fixed, fmt.Sprintf("%q", name(i)))
		}
		all, from := 12, "" // all: fixed_from, as a number
		if len(fixes) > 0 && rnd.IntN(2) == 0 {
			all = slices.Max(fixes)
			from = name(all)
		}
		f := fixWith(t, "["+strings.Join(ranges, ",")+"]", "["+strings.Join(fixed, ",")+"]", from)
		n, err := ParseNotice([]byte(noticeOf(f)))
		if err != nil {
			continue
		}
		parsed++
		for v := range 12 {
			started, covered, want := false, false, true
			for _, s := range spans {
				if s.from > v {
					continue
				}
				started = true
				covered = covered || v <= s.to
				want = want && (s.to < all && all <= v ||
					slices.ContainsFunc(fixes, func(i int) bool { return s.to < i && i <= v && i/perMinor == v/perMinor }))
			}
			a := n.Check(name(v))
			if (a.State == NotAffected) != want || (covered || started && len(fixes) == 0) != (a.State == Affected) {
				t.Fatalf("Check(%s) = %+v for %s", name(v), a, f)
			}
			if started && want {
				safe++
			}
			if a.State == Unknown {
				unknown++
			}
		}
	}
	if parsed < 1000 || safe < 300 || unknown < 300 {
		t.Errorf("too few cases tell anything: %d lists, %d safe, %d unknown", parsed, safe, unknown)
	}
}

// tag is a release in a made-up history; num orders tags as their versions.
type tag struct {
	minor, patch int
	has          bool // the flaw
}

func (g tag) String() string { return fmt.Sprintf("v0.%d.%d", g.minor, g.patch) }
func (g tag) num() int       { return g.minor*100 + g.patch }

// history makes releases, in order of time, of which the two newest minors
// get patches. A new minor starts from the newest one. The flaw comes into
// the newest minor at some point, and each supported minor is fixed at some
// point or never; main, the newest, is not always the first.
func history(rnd *rand.Rand) (tags []tag, fixedFrom func(upTo int) string) {
	newest, older := tag{minor: 9}, tag{minor: -1}
	tags = append(tags, newest)
	come, mainFix, olderFix := 1+rnd.IntN(5), 5+rnd.IntN(12), 5+rnd.IntN(12)
	fixedAt, from := -1, ""
	for i := 1; i < 18; i++ {
		switch k := rnd.IntN(5); {
		case k == 0:
			older = newest
			newest = tag{newest.minor + 1, 0, newest.has}
		case k < 3 && older.minor >= 0:
			older.patch++
			if i >= olderFix {
				older.has = false
			}
			tags = append(tags, older)
			continue
		default:
			newest.patch++
		}
		if i >= mainFix {
			if newest.has {
				fixedAt, from = i, newest.String()
			}
			newest.has = false
		} else if i >= come {
			newest.has = true
		}
		tags = append(tags, newest)
	}
	return tags, func(upTo int) string {
		if fixedAt >= 0 && fixedAt < upTo {
			return from
		}
		return ""
	}
}

// truth writes what an author who knows every tag would: the affected tags
// as ranges, the first fixed one after them in each minor, and fixed_from
// (a new minor can be fixed from its first tag, after one that is fixed too).
func truth(tags []tag, from string) (ranges [][2]tag, fixed []tag) {
	tags = slices.SortedFunc(slices.Values(tags), func(a, b tag) int { return a.num() - b.num() })
	for i, g := range tags {
		before := i > 0 && tags[i-1].has
		switch {
		case g.has && before:
			ranges[len(ranges)-1][1] = g
		case g.has:
			ranges = append(ranges, [2]tag{g, g})
		case before || g.String() == from:
			fixed = append(fixed, g)
		}
	}
	return ranges, fixed
}

// For histories made at random: a truthful list is right about every release
// there is, and no list calls a release safe that has the flaw, also one
// made after it, and also when the author forgot a part.
//
// It leaves out what no list can show (see the package comment): a first
// range that is missing or starts too late, a flaw that comes back after its
// fix, and a version said to have the fix that doesn't, "fixed_from"
// included. notice-rule in tools/releasesign looks for those.
func TestForgettingIsNeverSafe(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	truthful, forgot, unknown, refused := 0, 0, 0, 0
	for range 4000 {
		tags, fixedFrom := history(rnd)
		upTo := 6 + rnd.IntN(len(tags)-5) // the list is written then
		from := fixedFrom(upTo)
		ranges, fixed := truth(tags[:upTo], from)
		if len(ranges) == 0 {
			continue
		}
		parse := func() (*Notice, string, error) {
			var rs, fs []string
			for _, r := range ranges {
				rs = append(rs, fmt.Sprintf(`{"from":"%s","to":"%s"}`, r[0], r[1]))
			}
			for _, g := range fixed {
				fs = append(fs, fmt.Sprintf("%q", g))
			}
			f := fixWith(t, "["+strings.Join(rs, ",")+"]", "["+strings.Join(fs, ",")+"]", from)
			n, err := ParseNotice([]byte(noticeOf(f)))
			return n, f, err
		}
		neverSafe := func(n *Notice, f string) {
			for _, g := range tags {
				a := n.Check(g.String())
				if g.has && a.State == NotAffected {
					t.Fatalf("%s has the flaw and is called safe\nhistory %v\nlist %s", g, tags, f)
				}
				if a.State == Unknown {
					unknown++
				}
			}
		}

		n, f, err := parse()
		if err != nil {
			t.Fatalf("a truthful list is refused: %v\nhistory %v\nlist %s", err, tags[:upTo], f)
		}
		truthful++
		for _, g := range tags[:upTo] {
			if a := n.Check(g.String()); a.State == Unknown || (a.State == Affected) != g.has {
				t.Fatalf("%s is called %v\nhistory %v\nlist %s", g, a.State, tags[:upTo], f)
			}
		}
		neverSafe(n, f)

		// Forget one thing or more.
		for changed := false; !changed; {
			if i := rnd.IntN(len(ranges)); i > 0 && rnd.IntN(2) == 0 {
				changed = true
				if rnd.IntN(2) == 0 {
					ranges = slices.Delete(ranges, i, i+1)
				} else {
					ranges[i][0] = ranges[i][1] // starts late
				}
			}
			if i := rnd.IntN(len(ranges)); rnd.IntN(3) == 0 {
				changed = true
				ranges[i][1] = ranges[i][0] // ends early
			}
			if len(fixed) > 0 && rnd.IntN(2) == 0 {
				changed = true
				i := rnd.IntN(len(fixed))
				if fixed[i].String() == from && rnd.IntN(2) == 0 {
					from = ""
				}
				fixed = slices.Delete(fixed, i, i+1)
			}
			if rnd.IntN(3) == 0 {
				changed = true
				from = ""
			}
		}
		if n, f, err := parse(); err != nil {
			refused++
		} else {
			forgot++
			neverSafe(n, f)
		}
	}
	if truthful < 2000 || forgot < 500 || refused < 200 || unknown < 500 {
		t.Errorf("too few cases tell anything: %d truthful lists, %d with a part forgotten, %d refused, %d unknown", truthful, forgot, refused, unknown)
	}
}

// What a caller does to an answer does not reach the list, and a flaw
// without ranges says nothing.
func TestAnswerIsACopy(t *testing.T) {
	n := parseFix(t, `[{"from":"v0.19.0","to":"v0.19.2"}]`, `["v0.19.3"],"limited":["v0.19.2"]`, "v0.19.3")
	f := n.Check("v0.19.1").Fixes[0]
	if !reflect.DeepEqual(f, n.Fixes[0]) {
		t.Fatalf("the answer has %+v", f)
	}
	f.Affected[0] = Range{"v0.1.0", "v0.1.0"}
	f.Fixed[0], f.Limited[0] = "v0.1.1", "v0.1.0"
	if want := (Range{"v0.19.0", "v0.19.2"}); n.Fixes[0].Affected[0] != want || n.Fixes[0].Fixed[0] != "v0.19.3" || n.Fixes[0].Limited[0] != "v0.19.2" {
		t.Errorf("the list was changed: %+v", n.Fixes[0])
	}
	n.Fixes[0].Affected = nil
	wantAnswers(t, "no ranges", n, "v0.18.0 unknown not_covered", "v0.19.1 unknown not_covered", "v0.19.3 unknown not_covered")
}

// No list is no answer, and nor is one that another parser read.
func TestOnlyAParsedNoticeAnswers(t *testing.T) {
	if (Answer{}).State != Unknown {
		t.Error("an empty answer is not unknown")
	}
	emptied := mustParse(t, noticeOf(goodFix))
	emptied.Fixes = nil
	byHand := *mustParse(t, noticeOf(goodFix))
	for name, n := range map[string]*Notice{
		"nil": nil, "empty": {}, "only a format": {Format: 1}, "emptied": emptied,
		"made by hand": {Format: byHand.Format, Serial: byHand.Serial, Issued: byHand.Issued, Fixes: byHand.Fixes},
	} {
		for _, v := range []string{"v0.17.4", "v0.17.3", "v0.12.0", "dev"} {
			if a := n.Check(v); !reflect.DeepEqual(a, Answer{Reason: ReasonNoNotice}) {
				t.Errorf("%s: Check(%s) = %+v", name, v, a)
			}
		}
	}
}

// encoding/json would take the last of two keys, in any case, and so drop
// every fix. It is sent through ParseNotice.
func TestUnmarshalIsParseNotice(t *testing.T) {
	good := noticeOf(goodFix)
	var n Notice
	if err := json.Unmarshal([]byte(good), &n); err != nil || !reflect.DeepEqual(&n, mustParse(t, good)) {
		t.Fatalf("%+v, %v", n, err)
	}
	var file struct{ Notice *Notice }
	if err := json.Unmarshal([]byte(`{"notice":`+good+`}`), &file); err != nil || file.Notice.Check("v0.17.3").State != Affected {
		t.Fatalf("inside a file: %v", err)
	}
	// A refused list also clears what was there before.
	for _, bad := range []string{swap(t, good, `}]}`, `}],"Fixes":[]}`), swap(t, good, `"high"`, `"x"`), `null`} {
		n := *mustParse(t, good)
		if err := json.Unmarshal([]byte(bad), &n); err == nil || !reflect.DeepEqual(n, Notice{}) {
			t.Errorf("%s: %v, %+v", bad, err, n)
		}
	}
	if err := json.Unmarshal([]byte(`{"format":2}`), &n); !errors.Is(err, ErrNoticeFormat) {
		t.Errorf("a newer format: %v", err)
	}
}

func TestNoticeRefuses(t *testing.T) {
	good := noticeOf(goodFix)
	mustParse(t, good)
	title := func(s string) string { return swap(t, good, `"title":"T"`, `"title":"`+s+`"`) }
	affected := func(s string) string { return swap(t, good, `[{"from":"v0.13.1","to":"v0.17.3"}]`, s) }
	fixed := func(s string) string {
		return swap(t, good, `["v0.17.4"],"fixed_from":"v0.17.4"`, s+`,"fixed_from":""`)
	}
	from := func(s string) string { return swap(t, good, `"fixed_from":"v0.17.4"`, s) }
	many := make([]string, 501)
	for i := range many {
		many[i] = swap(t, goodFix, "SG-2026-001", fmt.Sprintf("SG-2026-%03d", i+1))
	}
	mustParse(t, noticeOf(many[:500]...))

	for name, bad := range map[string]string{
		"empty":                "",
		"null":                 "null",
		"an array":             "[" + good + "]",
		"not JSON":             "garbage",
		"cut short":            good[:len(good)-1],
		"trailing data":        good + "{}",
		"trailing text":        good + " x",
		"a second list":        good + "\n" + good,
		"too large":            good + strings.Repeat(" ", 256<<10),
		"too deep":             swap(t, good, `"serial":1`, `"serial":1,"new":`+strings.Repeat("[", 200)+strings.Repeat("]", 200)),
		"invalid UTF-8":        title("a\xffb"),
		"a broken escape":      title(`a\ud800b`),
		"a repeated key":       swap(t, good, `"serial":1`, `"serial":1,"serial":1`),
		"an escaped repeat":    swap(t, good, `"serial":1`, `"serial":1,"\u0073erial":2`),
		"repeated in a fix":    swap(t, good, `"severity":"high"`, `"severity":"high","severity":"low"`),
		"repeated in a range":  affected(`[{"from":"v0.13.1","to":"v0.17.3","to":"v0.13.1"}]`),
		"repeated, other case": swap(t, good, `"fixes":[`, `"Fixes":[],"fixes":[`),
		"repeated and unknown": swap(t, good, `"serial":1`, `"serial":1,"new":{"a":[{"k":1,"K":2}]}`),
		"another case":         swap(t, good, `"serial"`, `"Serial"`),
		"optional, other case": swap(t, good, `"fixed"`, `"Limited":["v0.17.3"],"fixed"`),
		"a folding letter":     swap(t, good, `"severity"`, `"advi\u017fory":"GHSA-aaaa-bbbb-cccc","severity"`),
		"range in other case":  affected(`[{"from":"v0.13.1","TO":"v0.17.3"}]`),

		"no format":         swap(t, good, `"format":1,`, ``),
		"format 0":          swap(t, good, `"format":1`, `"format":0`),
		"format as text":    swap(t, good, `"format":1`, `"format":"1"`),
		"format not whole":  swap(t, good, `"format":1`, `"format":1.5`),
		"no serial":         swap(t, good, `"serial":1,`, ``),
		"serial 0":          swap(t, good, `"serial":1`, `"serial":0`),
		"serial too big":    swap(t, good, `"serial":1`, `"serial":9223372036854775808`),
		"no date":           swap(t, good, `"issued":"2026-12-15",`, ``),
		"a bad date":        swap(t, good, `2026-12-15`, `2026-02-30`),
		"a date and a time": swap(t, good, `2026-12-15`, `2026-12-15T00:00:00Z`),
		"no fixes key":      `{"format":1,"serial":1,"issued":"2026-12-15"}`,
		"null fixes":        `{"format":1,"serial":1,"issued":"2026-12-15","fixes":null}`,
		"an empty list":     noticeOf(),
		"501 fixes":         noticeOf(many...),
		"a fix not object":  noticeOf(goodFix, "null"),
		"one bad of two":    noticeOf(goodFix, `{"id":"SG-2026-002"}`),
		"a repeated id":     noticeOf(goodFix, goodFix),

		"a bad id":          swap(t, good, "SG-2026-001", "SG-1"),
		"a bad advisory":    swap(t, good, `"severity"`, `"advisory":"GHSA-1","severity"`),
		"an empty advisory": swap(t, good, `"severity"`, `"advisory":"","severity"`),
		"a null advisory":   swap(t, good, `"severity"`, `"advisory":null,"severity"`),
		"a bad severity":    swap(t, good, `"high"`, `"High"`),
		"no severity":       swap(t, good, `"severity":"high",`, ``),

		"no affected":           swap(t, good, `"affected":[{"from":"v0.13.1","to":"v0.17.3"}],`, ``),
		"affected nothing":      affected(`[]`),
		"half a range":          affected(`[{"from":"v0.13.1"}]`),
		"a bad version":         affected(`[{"from":"v0.13","to":"v0.17.3"}]`),
		"a build in a range":    affected(`[{"from":"v0.13.1","to":"v0.17.3+1.gabc"}]`),
		"the wrong way round":   affected(`[{"from":"v0.17.3","to":"v0.13.1"}]`),
		"wrong way, by number":  affected(`[{"from":"v0.9.10","to":"v0.9.9"}]`),
		"no fixed":              swap(t, good, `,"fixed":["v0.17.4"]`, ``),
		"null fixed":            fixed(`null`),
		"a bad fixed version":   fixed(`["0.17.4"]`),
		"fixed not text":        fixed(`[17]`),
		"fixed inside a range":  fixed(`["v0.17.4","v0.15.0"]`),
		"fixed at a range end":  fixed(`["v0.17.3"]`),
		"a bad limited version": swap(t, good, `"fixed"`, `"limited":["x"],"fixed"`),
		// It would be told it is not affected, though it is.
		"limited outside every range": swap(t, good, `"fixed"`, `"limited":["v0.17.4"],"fixed"`),

		// A version between a range and the fix would be in neither.
		"a gap before the fix":    affected(`[{"from":"v0.13.1","to":"v0.17.2"}]`),
		"a minor forgotten":       fixed(`["v0.17.4","v0.18.1"]`),
		"fixed before the flaw":   fixed(`["v0.1.0"]`),
		"fixed before, and after": fixed(`["v0.17.4","v0.1.0"]`),
		"a fixed number too long": fixed(`["v0.17.99999999999999999999999"]`),

		// Forgotten, it would have to mean something.
		"no fixed_from":                 swap(t, good, `,"fixed_from":"v0.17.4"`, ``),
		"fixed_from null":               from(`"fixed_from":null`),
		"fixed_from a list":             from(`"fixed_from":["v0.17.4"]`),
		"fixed_from not a version":      from(`"fixed_from":"0.17.4"`),
		"fixed_from blank":              from(`"fixed_from":" "`),
		"fixed_from, other case":        from(`"Fixed_From":"v0.17.4"`),
		"fixed_from repeated":           from(`"fixed_from":"v0.17.4","fixed_from":""`),
		"fixed_from not a fixed one":    from(`"fixed_from":"v0.17.5"`),
		"fixed_from with no fix":        swap(t, good, `["v0.17.4"]`, `[]`),
		"fixed_from with a range above": noticeOf(fixWith(t, `[{"from":"v0.13.1","to":"v0.18.4"},{"from":"v0.19.0","to":"v0.19.0"}]`, `["v0.18.5","v0.19.1"]`, "v0.18.5")),

		"no title":             swap(t, good, `"title":"T",`, ``),
		"an empty title":       title(""),
		"a blank title":        title("  "),
		"a title too long":     title(strings.Repeat("é", 121)),
		"allows too long":      swap(t, good, `"allows":"A"`, `"allows":"`+strings.Repeat("a", 501)+`"`),
		"do too long":          swap(t, good, `"do":"D"`, `"do":"`+strings.Repeat("a", 501)+`"`),
		"a line break":         title(`a\nb`),
		"a line separator":     title(`a\u2028b`),
		"an escape character":  title(`a\u001b[31mb`),
		"a C1 control":         title(`a\u009bb`),
		"a direction mark":     title(`a\u202eb`),
		"a direction isolate":  title(`a\u2066b`),
		"a zero width space":   title(`a\u200bb`),
		"a blank letter":       title(`a\u3164b`),
		"a blank Braille cell": title(`\u2800`),
		"a joiner":             title(`a\u034fb`),
		"a variation mark":     title(`a\ufe0fb`),
		"a combining mark":     title(`e\u0301`),
		"a no-break space":     title(`a\u00a0b`),
		"a soft hyphen":        title(`a\u00adb`),
		"a look-alike":         title(`\u0430gent`),
		"a newer letter":       title(`a\ua7dcb`),
		"a mention":            title(`@everyone`),
		"a Slack mention":      title(`<!channel>`),
		"a markdown link":      title(`[Upgrade](x)`),
		"a link, no scheme":    title(`see //example.net/x`),
		"a mail link":          title(`see MailTo:x`),
		"a link":               title(`see https://example.net`),
		"http alone":           title(`see http`),
		"a link in capitals":   title(`see HTTPS://example.net`),
		"a www address":        title(`see WWW.example.net`),
		"a link in allows":     swap(t, good, `"allows":"A"`, `"allows":"http://x"`),
		"a link in do":         swap(t, good, `"do":"D"`, `"do":"http://x"`),
	} {
		n, err := ParseNotice([]byte(bad))
		if err == nil || n != nil {
			t.Errorf("%s: accepted", name)
		} else if errors.Is(err, ErrNoticeFormat) {
			t.Errorf("%s: taken for a newer format", name)
		}
	}

	// The limits count characters, and the protocol's name is not a link.
	mustParse(t, title(strings.Repeat("é", 120)))
	mustParse(t, title("An HTTP header could be forged"))
	mustParse(t, title("Zoë, Łukasz, Đặng & “İpek” – it’s 50 € … [a] (b) <c>"))
	// A fix may be the first of its minor, and may be listed in each release.
	mustParse(t, fixed(`["v0.17.4","v0.17.5","v0.18.0","v0.18.1","v1.0.0"]`))
	mustParse(t, swap(t, good, `"allows":"A"`, `"allows":"`+strings.Repeat("é", 500)+`"`))
}

// An error can reach a log, which may hold a fix's id but none of the text.
func TestNoticeErrorsCarryNoText(t *testing.T) {
	for _, s := range []string{
		swap(t, noticeOf(goodFix), `"title":"T"`, `"title":"MARKER http"`),
		swap(t, noticeOf(goodFix), `"title":"T"`, `"title":"T","MARKER":1,"marker":2`),
		swap(t, noticeOf(goodFix), `"id":"SG-2026-001"`, `"id":"MARKER"`),
		swap(t, noticeOf(goodFix), `["v0.17.4"]`, `["MARKER"]`),
		swap(t, noticeOf(goodFix), `"fixed_from":"v0.17.4"`, `"fixed_from":"MARKER"`),
	} {
		if _, err := ParseNotice([]byte(s)); err == nil || strings.Contains(strings.ToUpper(err.Error()), "MARKER") {
			t.Errorf("error: %v", err)
		}
	}
}

func TestNoticeIgnoresUnknownKeys(t *testing.T) {
	plain := mustParse(t, noticeOf(goodFix))
	s := swap(t, noticeOf(goodFix), `"serial":1`, `"serial":1,"next":{"id":1,"ID2":[null,true,1e99]}`)
	s = swap(t, s, `"severity"`, `"cvss":{"score":8.1,"Title":"x"},"severity"`)
	s = swap(t, s, `"to":"v0.17.3"`, `"to":"v0.17.3","note":"x"`)
	if got := mustParse(t, s); !reflect.DeepEqual(got, plain) {
		t.Errorf("unknown keys changed the list: %+v", got)
	}
}

func TestNewerFormatIsItsOwnError(t *testing.T) {
	for _, s := range []string{
		swap(t, noticeOf(goodFix), `"format":1`, `"format":2`),
		`{"format":2}`,
		`{"format":3,"serial":"x","fixes":{"a":1}}`,
	} {
		if n, err := ParseNotice([]byte(s)); n != nil || !errors.Is(err, ErrNoticeFormat) {
			t.Errorf("%s: %v, %v", s, n, err)
		}
	}
	// What cannot be read for certain is malformed, whatever format it names.
	for _, s := range []string{`{"format":2,"format":1}`, `{"format":1,"Format":2}`, `{"format":2} {}`, `{"Format":2}`} {
		if _, err := ParseNotice([]byte(s)); err == nil || errors.Is(err, ErrNoticeFormat) {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// testdata/notice_format1.json is never edited: servers that read format 1
// stay in use for years, so each later version must read it the same way.
func TestFormat1StillReads(t *testing.T) {
	b, err := os.ReadFile("testdata/notice_format1.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(b)); sum != "44241beea1a9eb093bcdd04268a474fd1231d976a369a1e911aadb0f92d8379f" {
		t.Fatalf("testdata/notice_format1.json was changed (%s): put it back", sum)
	}
	want := &Notice{parsed: true, Format: 1, Serial: 7, Issued: "2027-02-28", Fixes: []Fix{
		{ID: "SG-2026-001", Severity: "high", Title: "A fix without an advisory",
			Allows: `An agent could do one thing & show another: "a" <b>.`, Do: "Upgrade – at once.",
			Affected: []Range{{"v0.13.1", "v0.17.3"}}, Fixed: []string{"v0.17.4"}, FixedFrom: "v0.17.4"},
		{ID: "SG-2027-001", Advisory: "GHSA-2c4f-9xvw-h7qm", Severity: "critical", Title: "A fix in two minors",
			Allows: "Someone could read a file.", Do: "Upgrade.",
			Affected: []Range{{"v0.13.1", "v0.18.4"}, {"v0.19.0", "v0.19.0"}}, Fixed: []string{"v0.18.5", "v0.19.1"}, FixedFrom: "v0.19.1"},
		{ID: "SG-2027-002", Advisory: "GHSA-3333-4444-5555", Severity: "low", Title: "Limited, not fixed yet",
			Allows: "Someone could slow a page down.", Do: "Turn the page off.",
			Affected: []Range{{"v0.19.0", "v0.19.2"}}, Fixed: []string{}, Limited: []string{"v0.19.2"}},
	}}
	got := mustParse(t, string(b))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	wantAnswers(t, "the kept example", got,
		"v0.13.0 not_affected",
		"v0.13.1 affected SG-2026-001 SG-2027-001",
		"v0.17.4 affected SG-2027-001",
		"v0.18.5 not_affected",
		"v0.19.0 affected SG-2027-001 SG-2027-002",
		"v0.19.2 affected SG-2027-002",
		"v0.20.0 affected SG-2027-002",
		"v0.18.5+2.gabc unknown development_build",
	)
}

func TestFirstEntryWording(t *testing.T) {
	n := mustParse(t, string(sheerglass.SecurityNotice))
	want := Fix{ID: "SG-2026-001", Severity: "high",
		Title:    "Agent approvals could show a different value from the one that ran",
		Allows:   "An agent could word a request so that the approved action ran with a different value from the one shown.",
		Do:       "Upgrade if agents use your organisation.",
		Affected: []Range{{"v0.13.0", "v0.17.3"}}, Fixed: []string{"v0.17.4"}, FixedFrom: "v0.17.4"}
	var first *Fix
	for i := range n.Fixes {
		if n.Fixes[i].ID == want.ID {
			first = &n.Fixes[i]
		}
	}
	if first == nil || !reflect.DeepEqual(*first, want) {
		t.Fatalf("the first entry is %+v", first)
	}
	// v0.13.0 was tagged, not released, with the same flaw. The later
	// entries are in the answers too.
	wantAnswers(t, "the built-in list", mustParse(t, string(sheerglass.SecurityNotice)), "v0.5.0 not_affected",
		"v0.7.0 affected SG-2026-002 SG-2026-007 SG-2026-008 SG-2026-009 SG-2026-010 SG-2026-011 SG-2026-014 SG-2026-025 SG-2026-026 SG-2026-027 SG-2026-028 SG-2026-029 SG-2026-041 SG-2026-044 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-069",
		"v0.12.0 affected SG-2026-002 SG-2026-004 SG-2026-005 SG-2026-007 SG-2026-008 SG-2026-009 SG-2026-010 SG-2026-011 SG-2026-012 SG-2026-013 SG-2026-014 SG-2026-017 SG-2026-018 SG-2026-019 SG-2026-020 SG-2026-022 SG-2026-023 SG-2026-025 SG-2026-026 SG-2026-027 SG-2026-028 SG-2026-029 SG-2026-032 SG-2026-036 SG-2026-039 SG-2026-041 SG-2026-044 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.13.0 affected SG-2026-001 SG-2026-002 SG-2026-004 SG-2026-005 SG-2026-007 SG-2026-008 SG-2026-009 SG-2026-010 SG-2026-011 SG-2026-012 SG-2026-013 SG-2026-014 SG-2026-015 SG-2026-016 SG-2026-017 SG-2026-018 SG-2026-019 SG-2026-020 SG-2026-022 SG-2026-023 SG-2026-025 SG-2026-026 SG-2026-027 SG-2026-028 SG-2026-029 SG-2026-032 SG-2026-036 SG-2026-039 SG-2026-041 SG-2026-044 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.17.3 affected SG-2026-001 SG-2026-002 SG-2026-003 SG-2026-004 SG-2026-005 SG-2026-007 SG-2026-008 SG-2026-009 SG-2026-010 SG-2026-011 SG-2026-012 SG-2026-013 SG-2026-014 SG-2026-015 SG-2026-016 SG-2026-017 SG-2026-018 SG-2026-019 SG-2026-020 SG-2026-021 SG-2026-022 SG-2026-023 SG-2026-025 SG-2026-026 SG-2026-027 SG-2026-028 SG-2026-029 SG-2026-032 SG-2026-034 SG-2026-036 SG-2026-039 SG-2026-040 SG-2026-041 SG-2026-044 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-061 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.17.4 affected SG-2026-002 SG-2026-003 SG-2026-004 SG-2026-005 SG-2026-007 SG-2026-008 SG-2026-009 SG-2026-010 SG-2026-011 SG-2026-012 SG-2026-013 SG-2026-014 SG-2026-015 SG-2026-016 SG-2026-017 SG-2026-018 SG-2026-019 SG-2026-020 SG-2026-021 SG-2026-022 SG-2026-023 SG-2026-025 SG-2026-026 SG-2026-027 SG-2026-028 SG-2026-029 SG-2026-032 SG-2026-034 SG-2026-036 SG-2026-039 SG-2026-040 SG-2026-041 SG-2026-044 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-061 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.18.0 affected SG-2026-002 SG-2026-003 SG-2026-004 SG-2026-005 SG-2026-006 SG-2026-007 SG-2026-008 SG-2026-009 SG-2026-010 SG-2026-011 SG-2026-012 SG-2026-013 SG-2026-014 SG-2026-015 SG-2026-016 SG-2026-017 SG-2026-018 SG-2026-019 SG-2026-020 SG-2026-021 SG-2026-022 SG-2026-023 SG-2026-025 SG-2026-026 SG-2026-027 SG-2026-028 SG-2026-029 SG-2026-032 SG-2026-034 SG-2026-036 SG-2026-038 SG-2026-039 SG-2026-040 SG-2026-041 SG-2026-044 SG-2026-047 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-061 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.20.0 affected SG-2026-028 SG-2026-029 SG-2026-030 SG-2026-031 SG-2026-032 SG-2026-033 SG-2026-034 SG-2026-035 SG-2026-036 SG-2026-037 SG-2026-038 SG-2026-039 SG-2026-040 SG-2026-041 SG-2026-042 SG-2026-043 SG-2026-044 SG-2026-045 SG-2026-046 SG-2026-047 SG-2026-048 SG-2026-049 SG-2026-050 SG-2026-051 SG-2026-052 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-060 SG-2026-061 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.20.2 affected SG-2026-051 SG-2026-052 SG-2026-053 SG-2026-054 SG-2026-055 SG-2026-056 SG-2026-057 SG-2026-058 SG-2026-059 SG-2026-060 SG-2026-061 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.20.3 affected SG-2026-059 SG-2026-061 SG-2026-062 SG-2026-063 SG-2026-064 SG-2026-066 SG-2026-067 SG-2026-068 SG-2026-069",
		"v0.20.4 not_affected",
		"v0.20.5 not_affected")
	doc, err := sheerglass.Docs.ReadFile("docs/releasing.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(doc), "\n") {
		if strings.HasPrefix(line, "| v0.17.4 ") {
			if !strings.Contains(line, first.Allows) {
				t.Error("the v0.17.4 row of docs/releasing.md words the flaw differently")
			}
			return
		}
	}
	t.Error("docs/releasing.md has no v0.17.4 row")
}
