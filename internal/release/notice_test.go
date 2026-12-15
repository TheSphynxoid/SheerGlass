package release

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	sheerglass "github.com/TheSphynxoid/sheerglass"
)

const goodFix = `{"id":"SG-2026-001","severity":"high","title":"T","allows":"A","do":"D","affected":[{"from":"v0.13.1","to":"v0.17.3"}],"fixed":["v0.17.4"]}`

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

func TestAffecting(t *testing.T) {
	twoMinors := swap(t, goodFix, `[{"from":"v0.13.1","to":"v0.17.3"}],"fixed":["v0.17.4"]`,
		`[{"from":"v0.13.1","to":"v0.18.9"},{"from":"v0.19.0","to":"v0.19.0"}],"fixed":["v0.18.10","v0.19.1"]`)
	twoMinors = swap(t, twoMinors, "SG-2026-001", "SG-2026-002")
	n := mustParse(t, noticeOf(goodFix, twoMinors))
	for _, c := range []struct {
		version string
		ids     string
		exact   bool
	}{
		{"v0.13.0", "", true},
		{"v0.13.1", "SG-2026-001 SG-2026-002", true},
		{"v0.17.3", "SG-2026-001 SG-2026-002", true},
		{"v0.17.4", "SG-2026-002", true},
		{"v0.18.2", "SG-2026-002", true},
		{"v0.18.9", "SG-2026-002", true},
		{"v0.18.10", "", true},
		{"v0.19.0", "SG-2026-002", true},
		{"v0.19.1", "", true},
		{"v1.0.0", "", true},
		// A build counts as the release it was made after, and is never exact.
		{"v0.17.3+3.gabc1234", "SG-2026-001 SG-2026-002", false},
		{"v0.18.10+1.gabc1234.dirty", "", false},
		{"v0.0.0+gabc1234", "", false},
	} {
		fixes, exact, err := n.Affecting(c.version)
		var ids []string
		for _, f := range fixes {
			ids = append(ids, f.ID)
		}
		if got := strings.Join(ids, " "); err != nil || got != c.ids || exact != c.exact {
			t.Errorf("Affecting(%s) = %q, %v, %v; want %q, %v", c.version, got, exact, err, c.ids, c.exact)
		}
	}
	for _, v := range []string{"", "dev", "0.17.3", "v0.17", "v0.17.3-rc1", "v0.17.3-rc1+1.gabc", "v0.17.3+", "v0.17.3+a b", "v0.17.3\n"} {
		if fixes, exact, err := n.Affecting(v); err == nil || fixes != nil || exact {
			t.Errorf("Affecting(%q) = %v, %v, %v; want an error alone", v, fixes, exact, err)
		}
	}
	// No list is no answer, never "no fix covers it".
	for name, none := range map[string]*Notice{"nil": nil, "never parsed": {}} {
		if _, exact, err := none.Affecting("v0.17.4"); err == nil || exact {
			t.Errorf("a %s notice answered", name)
		}
	}
}

func TestNoticeRefuses(t *testing.T) {
	good := noticeOf(goodFix)
	mustParse(t, good)
	title := func(s string) string { return swap(t, good, `"title":"T"`, `"title":"`+s+`"`) }
	affected := func(s string) string { return swap(t, good, `[{"from":"v0.13.1","to":"v0.17.3"}]`, s) }
	fixed := func(s string) string { return swap(t, good, `["v0.17.4"]`, s) }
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

		"no title":            swap(t, good, `"title":"T",`, ``),
		"an empty title":      title(""),
		"a blank title":       title("  "),
		"a title too long":    title(strings.Repeat("é", 121)),
		"allows too long":     swap(t, good, `"allows":"A"`, `"allows":"`+strings.Repeat("a", 501)+`"`),
		"do too long":         swap(t, good, `"do":"D"`, `"do":"`+strings.Repeat("a", 501)+`"`),
		"a line break":        title(`a\nb`),
		"a line separator":    title(`a\u2028b`),
		"an escape character": title(`a\u001b[31mb`),
		"a C1 control":        title(`a\u009bb`),
		"a direction mark":    title(`a\u202eb`),
		"a direction isolate": title(`a\u2066b`),
		"a zero width space":  title(`a\u200bb`),
		"a link":              title(`see https://example.net`),
		"http alone":          title(`see http`),
		"a link in capitals":  title(`see HTTPS://example.net`),
		"a www address":       title(`see WWW.example.net`),
		"a link in allows":    swap(t, good, `"allows":"A"`, `"allows":"http://x"`),
		"a link in do":        swap(t, good, `"do":"D"`, `"do":"http://x"`),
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
	mustParse(t, swap(t, good, `"allows":"A"`, `"allows":"`+strings.Repeat("é", 500)+`"`))
}

// An error can reach a log, which may hold a fix's id but none of the text.
func TestNoticeErrorsCarryNoText(t *testing.T) {
	for _, s := range []string{
		swap(t, noticeOf(goodFix), `"title":"T"`, `"title":"MARKER http"`),
		swap(t, noticeOf(goodFix), `"title":"T"`, `"title":"T","MARKER":1,"marker":2`),
		swap(t, noticeOf(goodFix), `"id":"SG-2026-001"`, `"id":"MARKER"`),
		swap(t, noticeOf(goodFix), `"v0.17.4"`, `"MARKER"`),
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
	want := &Notice{Format: 1, Serial: 7, Issued: "2027-02-28", Fixes: []Fix{
		{ID: "SG-2026-001", Severity: "high", Title: "A fix without an advisory",
			Allows: `An agent could do one thing & show another: "a" <b>.`, Do: "Upgrade – at once.",
			Affected: []Range{{"v0.13.1", "v0.17.3"}}, Fixed: []string{"v0.17.4"}},
		{ID: "SG-2027-001", Advisory: "GHSA-2c4f-9xvw-h7qm", Severity: "critical", Title: "A fix in two minors",
			Allows: "Someone could read a file.", Do: "Upgrade.",
			Affected: []Range{{"v0.13.1", "v0.18.4"}, {"v0.19.0", "v0.19.0"}}, Fixed: []string{"v0.18.5", "v0.19.1"}},
		{ID: "SG-2027-002", Advisory: "GHSA-3333-4444-5555", Severity: "low", Title: "Limited, not fixed yet",
			Allows: "Someone could slow a page down.", Do: "Turn the page off.",
			Affected: []Range{{"v0.19.0", "v0.19.2"}}, Fixed: []string{}, Limited: []string{"v0.19.2"}},
	}}
	if got := mustParse(t, string(b)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestFirstEntryWording(t *testing.T) {
	n := mustParse(t, string(sheerglass.SecurityNotice))
	want := Fix{ID: "SG-2026-001", Severity: "high",
		Title:    "Agent approvals could show a different value from the one that ran",
		Allows:   "An agent could word a request so that the approved action ran with a different value from the one shown.",
		Do:       "Upgrade if agents use your organisation.",
		Affected: []Range{{"v0.13.1", "v0.17.3"}}, Fixed: []string{"v0.17.4"}}
	var first *Fix
	for i := range n.Fixes {
		if n.Fixes[i].ID == want.ID {
			first = &n.Fixes[i]
		}
	}
	if first == nil || !reflect.DeepEqual(*first, want) {
		t.Fatalf("the first entry is %+v", first)
	}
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
