package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/semver"
)

// NoticeFormat is the format of the security notice this code reads.
//
// Servers read the lists of releases made years after them, so within one
// format a later version may only add keys, and a key may only add
// information: one that changed whether a version is affected would be
// missed by every server that does not know it. Such a change, or a new
// severity, raises the format, and an older server then answers "unknown".
const NoticeFormat = 1

const (
	maxNotice      = 256 << 10
	maxNoticeFixes = 500
	maxNoticeDepth = 32
)

// ErrNoticeFormat is returned for a notice of a newer format than this
// version reads.
var ErrNoticeFormat = errors.New("security notice: its format is newer than this version reads")

var (
	fixIDRe    = regexp.MustCompile(`^SG-[0-9]{4}-[0-9]{3,6}$`)
	advisoryRe = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)
)

// Notice is the security notice (release/security.json): every security fix
// so far, and the versions each flaw is in.
type Notice struct {
	Format int    `json:"format"`
	Serial int64  `json:"serial"` // rises with every change
	Issued string `json:"issued"` // 2026-12-15
	Fixes  []Fix  `json:"fixes"`
}

// Fix is one flaw.
type Fix struct {
	ID       string   `json:"id"`                 // SG-2026-001
	Advisory string   `json:"advisory,omitempty"` // GHSA-xxxx-xxxx-xxxx
	Severity string   `json:"severity"`           // low, medium, high, critical
	Title    string   `json:"title"`              // at most 120 characters
	Allows   string   `json:"allows"`             // what an attacker could do; at most 500
	Do       string   `json:"do"`                 // what to do about it; at most 500
	Affected []Range  `json:"affected"`
	Fixed    []string `json:"fixed"`             // may be empty: no fix yet
	Limited  []string `json:"limited,omitempty"` // limit the problem, and are still affected
}

// Range is a range of releases, both ends included.
type Range struct {
	From string `json:"from"`
	To   string `json:"to"`
}

func (r Range) covers(version string) bool {
	return semver.Compare(r.From, version) <= 0 && semver.Compare(version, r.To) <= 0
}

func (f Fix) affects(version string) bool {
	for _, r := range f.Affected {
		if r.covers(version) {
			return true
		}
	}
	return false
}

// Affecting returns the fixes whose flaw is in version. A build made after a
// release (v0.18.4+3.gabc1234) counts as that release, and exact is false:
// no fix then means that it is not known, not that the build is safe. An
// error means the same.
func (n *Notice) Affecting(version string) (fixes []Fix, exact bool, err error) {
	if n == nil || n.Format != NoticeFormat {
		return nil, false, errors.New("there is no security notice to compare with")
	}
	base, _, build := strings.Cut(version, "+")
	if !ValidVersion(base) || !semver.IsValid(version) {
		return nil, false, errors.New("this build has no release version")
	}
	for _, f := range n.Fixes {
		if f.affects(base) {
			fixes = append(fixes, f)
		}
	}
	return fixes, !build, nil
}

// ParseNotice parses a security notice. Anything wrong in it refuses the
// whole list, so that a bad entry is never taken for a flaw that is not
// there. Unknown keys are ignored (see NoticeFormat). Errors say where the
// fault is, never what the text says: they may be logged.
func ParseNotice(b []byte) (*Notice, error) {
	if len(b) > maxNotice {
		return nil, fmt.Errorf("security notice: larger than %d KiB", maxNotice>>10)
	}
	top, err := readNoticeJSON(b)
	if err != nil {
		return nil, fmt.Errorf("security notice: %w", err)
	}
	n, err := noticeFrom(top)
	if err != nil && !errors.Is(err, ErrNoticeFormat) {
		err = fmt.Errorf("security notice: %w", err)
	}
	return n, err
}

func noticeFrom(top object) (*Notice, error) {
	// The format comes first: a newer one may change everything else.
	format, err := top.integer("format")
	if err != nil {
		return nil, err
	}
	if format > NoticeFormat {
		return nil, ErrNoticeFormat
	}
	if err := top.spelled("format", "serial", "issued", "fixes"); err != nil {
		return nil, err
	}
	n := &Notice{Format: int(format)}
	if n.Serial, err = top.integer("serial"); err != nil {
		return nil, err
	}
	if n.Issued, err = top.text("issued"); err != nil {
		return nil, err
	}
	if _, err := time.Parse(time.DateOnly, n.Issued); err != nil {
		return nil, errors.New(`"issued" is not a date`)
	}
	fixes, err := top.objects("fixes")
	if err != nil {
		return nil, err
	}
	// The first list had an entry and none is ever taken out, so an empty
	// one is a mistake. It would call every version safe.
	if len(fixes) == 0 || len(fixes) > maxNoticeFixes {
		return nil, fmt.Errorf("it lists %d fixes, want 1 to %d", len(fixes), maxNoticeFixes)
	}
	seen := map[string]bool{}
	for i, o := range fixes {
		f, err := fixFrom(o)
		if err != nil {
			return nil, fmt.Errorf("fix %d: %w", i+1, err)
		}
		if seen[f.ID] {
			return nil, fmt.Errorf("fix %d: %s is listed twice", i+1, f.ID)
		}
		seen[f.ID] = true
		n.Fixes = append(n.Fixes, f)
	}
	return n, nil
}

func fixFrom(o object) (f Fix, err error) {
	if err = o.spelled("id", "advisory", "severity", "title", "allows", "do", "affected", "fixed", "limited"); err != nil {
		return f, err
	}
	if f.ID, err = o.text("id"); err != nil {
		return f, err
	}
	if !fixIDRe.MatchString(f.ID) {
		return f, errors.New(`"id" is not of the form SG-2026-001`)
	}
	if o.has("advisory") {
		if f.Advisory, err = o.text("advisory"); err != nil {
			return f, err
		}
		if !advisoryRe.MatchString(f.Advisory) {
			return f, errors.New(`"advisory" is not of the form GHSA-xxxx-xxxx-xxxx`)
		}
	}
	if f.Severity, err = o.text("severity"); err != nil {
		return f, err
	}
	switch f.Severity {
	case "low", "medium", "high", "critical":
	default:
		return f, errors.New(`"severity" is not low, medium, high or critical`)
	}
	if f.Title, err = o.prose("title", 120); err != nil {
		return f, err
	}
	if f.Allows, err = o.prose("allows", 500); err != nil {
		return f, err
	}
	if f.Do, err = o.prose("do", 500); err != nil {
		return f, err
	}
	ranges, err := o.objects("affected")
	if err != nil {
		return f, err
	}
	if len(ranges) == 0 {
		return f, errors.New(`"affected" is empty`)
	}
	for i, ro := range ranges {
		r, err := rangeFrom(ro)
		if err != nil {
			return f, fmt.Errorf("range %d: %w", i+1, err)
		}
		f.Affected = append(f.Affected, r)
	}
	if f.Fixed, err = o.versions("fixed"); err != nil {
		return f, err
	}
	for _, v := range f.Fixed {
		if f.affects(v) {
			return f, fmt.Errorf("%s is listed as fixed and as affected", v)
		}
	}
	if o.has("limited") {
		if f.Limited, err = o.versions("limited"); err != nil {
			return f, err
		}
	}
	for _, v := range f.Limited {
		if !f.affects(v) {
			return f, fmt.Errorf("%s only limits the problem, so a range must cover it", v)
		}
	}
	return f, nil
}

func rangeFrom(o object) (r Range, err error) {
	if err = o.spelled("from", "to"); err != nil {
		return r, err
	}
	if r.From, err = o.text("from"); err != nil {
		return r, err
	}
	if r.To, err = o.text("to"); err != nil {
		return r, err
	}
	if !ValidVersion(r.From) || !ValidVersion(r.To) {
		return r, errors.New("an end is not a release version")
	}
	if semver.Compare(r.From, r.To) > 0 {
		return r, errors.New("it ends before it starts")
	}
	return r, nil
}

// object is a JSON object read by readNoticeJSON. Its keys are looked up
// exactly as written.
type object map[string]any

// spelled refuses a key that is a known one but for its case. It would
// otherwise be ignored as unknown, and an optional one silently lost.
func (o object) spelled(known ...string) error {
	for k := range o {
		for _, want := range known {
			if k != want && strings.EqualFold(k, want) {
				return fmt.Errorf("%q is written in another case", want)
			}
		}
	}
	return nil
}

func (o object) has(key string) bool { _, ok := o[key]; return ok }

// integer returns a whole number above 0.
func (o object) integer(key string) (int64, error) {
	num, _ := o[key].(json.Number)
	i, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil || i < 1 {
		return 0, fmt.Errorf("%q is missing or not a whole number above 0", key)
	}
	return i, nil
}

func (o object) text(key string) (string, error) {
	s, ok := o[key].(string)
	if !ok {
		return "", fmt.Errorf("%q is missing or not text", key)
	}
	return s, nil
}

// prose returns a text people are shown. It is signed, yet treated as text
// from outside: one line of printable characters (so no direction marks or
// invisible ones) with no link.
func (o object) prose(key string, limit int) (string, error) {
	s, err := o.text(key)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("%q is empty", key)
	}
	if utf8.RuneCountInString(s) > limit {
		return "", fmt.Errorf("%q is longer than %d characters", key, limit)
	}
	for _, r := range s {
		// The decoder turns a broken escape into RuneError.
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return "", fmt.Errorf("%q has a character that is not printable", key)
		}
	}
	// "HTTP" is a word; "http" begins a link.
	low := strings.ToLower(s)
	if strings.Contains(s, "http") || strings.Contains(low, "://") || strings.Contains(low, "www.") {
		return "", fmt.Errorf("%q has a link", key)
	}
	return s, nil
}

func (o object) objects(key string) ([]object, error) {
	list, ok := o[key].([]any)
	if !ok {
		return nil, fmt.Errorf("%q is missing or not a list", key)
	}
	out := make([]object, len(list))
	for i, v := range list {
		if out[i], ok = v.(object); !ok {
			return nil, fmt.Errorf("%q: item %d is not an object", key, i+1)
		}
	}
	return out, nil
}

func (o object) versions(key string) ([]string, error) {
	list, ok := o[key].([]any)
	if !ok {
		return nil, fmt.Errorf("%q is missing or not a list", key)
	}
	out := make([]string, len(list))
	for i, v := range list {
		s, _ := v.(string)
		if !ValidVersion(s) {
			return nil, fmt.Errorf("%q: item %d is not a release version", key, i+1)
		}
		out[i] = s
	}
	return out, nil
}

// readNoticeJSON reads b, one JSON object and nothing after it, once. The
// values checked are the ones used: encoding/json's own decoding into a
// struct takes a key in any case and lets the last of a repeated one win,
// so a check beside it could read another value than it does.
func readNoticeJSON(b []byte) (object, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := readValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("there is data after the list")
	}
	top, ok := v.(object)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return top, nil
}

func readValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxNoticeDepth {
		return nil, errors.New("nested too deeply")
	}
	// The decoder's errors can quote the text, so they are not passed on.
	bad := func() error { return fmt.Errorf("not valid JSON near byte %d", dec.InputOffset()) }
	t, err := dec.Token()
	if err != nil {
		return nil, bad()
	}
	switch t {
	case json.Delim('{'):
		o, seen := object{}, map[string]bool{}
		for dec.More() {
			t, err := dec.Token()
			k, ok := t.(string)
			if err != nil || !ok {
				return nil, bad()
			}
			folded := foldKey(k)
			if seen[folded] {
				return nil, fmt.Errorf("a key is there twice, or again in another case, near byte %d", dec.InputOffset())
			}
			seen[folded] = true
			if o[k], err = readValue(dec, depth+1); err != nil {
				return nil, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, bad()
		}
		return o, nil
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			v, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, bad()
		}
		return list, nil
	}
	return t, nil
}

// foldKey maps all keys that strings.EqualFold (and so encoding/json) takes
// for equal to one text: each letter becomes the smallest it folds to.
func foldKey(k string) string {
	return strings.Map(func(r rune) rune {
		low := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			low = min(low, f)
		}
		return low
	}, k)
}
