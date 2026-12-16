package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/semver"
)

// NoticeFormat is the format of the security notice this code reads. See the
// package comment for what may change within it.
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

	parsed bool // set by ParseNotice alone; Check needs it
}

// UnmarshalJSON is ParseNotice, so that no other parser can fill a Notice.
// After an error n is empty.
func (n *Notice) UnmarshalJSON(b []byte) error {
	*n = Notice{}
	p, err := ParseNotice(b)
	if err != nil {
		return err
	}
	*n = *p
	return nil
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
	Fixed    []string `json:"fixed"` // may be empty: no fix yet
	// FixedFrom is the fixed version from which on every version, of every
	// minor, has the fix. It is empty while that can't be said.
	FixedFrom string   `json:"fixed_from"`
	Limited   []string `json:"limited,omitempty"` // limit the problem, and are still affected
}

// Range is a range of releases, both ends included.
type Range struct {
	From string `json:"from"`
	To   string `json:"to"`
}

func (r Range) covers(version string) bool {
	return semver.Compare(r.From, version) <= 0 && semver.Compare(version, r.To) <= 0
}

func (f Fix) covers(version string) bool {
	for _, r := range f.Affected {
		if r.covers(version) {
			return true
		}
	}
	return false
}

// State says whether a version has a known flaw.
type State int

const (
	// Unknown is the zero value: nothing is safe until the list says why.
	Unknown State = iota
	Affected
	NotAffected
)

func (s State) String() string {
	switch s {
	case Affected:
		return "affected"
	case NotAffected:
		return "not_affected"
	}
	return "unknown"
}

// Reason says why Check answered Unknown.
type Reason string

const (
	ReasonNoNotice   Reason = "no_notice"         // no list that ParseNotice accepted
	ReasonNoVersion  Reason = "no_version"        // the version is not a release's, nor a build's after one
	ReasonBuild      Reason = "development_build" // made after a release not known to be affected
	ReasonNotCovered Reason = "not_covered"       // the list does not say whether a flaw is in it
)

// Answer is what a notice says about one version.
type Answer struct {
	State  State
	Fixes  []Fix  // the flaws in the version; only with Affected
	Reason Reason // only with Unknown
}

// Check says whether version has a flaw the notice lists. A build made after
// a release (v0.18.4+3.gabc1234) is affected if that release is, and
// otherwise unknown.
func (n *Notice) Check(version string) Answer {
	if n == nil || !n.parsed || len(n.Fixes) == 0 {
		return Answer{Reason: ReasonNoNotice}
	}
	base, _, build := strings.Cut(version, "+")
	if !ValidVersion(base) || !semver.IsValid(version) {
		return Answer{Reason: ReasonNoVersion}
	}
	var in []Fix
	unclear := false
	for _, f := range n.Fixes {
		switch f.state(base) {
		case Affected:
			in = append(in, f.clone())
		case Unknown:
			unclear = true
		}
	}
	switch {
	case len(in) > 0:
		return Answer{State: Affected, Fixes: in}
	case build:
		return Answer{Reason: ReasonBuild}
	case unclear:
		return Answer{Reason: ReasonNotCovered}
	}
	return Answer{State: NotAffected}
}

func (f Fix) clone() Fix {
	f.Affected, f.Fixed, f.Limited = slices.Clone(f.Affected), slices.Clone(f.Fixed), slices.Clone(f.Limited)
	return f
}

// Check is Notice.Check for this one flaw.
func (f Fix) Check(version string) State {
	base, _, build := strings.Cut(version, "+")
	if !ValidVersion(base) || !semver.IsValid(version) {
		return Unknown
	}
	if st := f.state(base); st == Affected || !build {
		return st
	}
	return Unknown
}

// state compares a release with one flaw. That no range covers it is not
// enough to call it safe: it must come before the flaw, at or after
// FixedFrom, or at or after a fix in its own minor that came after the last
// affected release before it. A fix in another minor says nothing about it:
// v0.19.0 can be older than v0.18.5, and lack its fix.
func (f Fix) state(version string) State {
	if len(f.Affected) == 0 {
		return Unknown // not a fix ParseNotice made
	}
	if f.covers(version) {
		return Affected
	}
	end := "" // the highest end of a range below version
	for _, r := range f.Affected {
		if semver.Compare(r.To, version) < 0 && (end == "" || semver.Compare(r.To, end) > 0) {
			end = r.To
		}
	}
	if end == "" {
		return NotAffected
	}
	if len(f.Fixed) == 0 {
		return Affected // no release has a fix yet, so this one has none
	}
	if f.FixedFrom != "" && semver.Compare(f.FixedFrom, version) <= 0 {
		return NotAffected
	}
	for _, v := range f.Fixed {
		if semver.MajorMinor(v) == semver.MajorMinor(version) && semver.Compare(end, v) < 0 && semver.Compare(v, version) <= 0 {
			return NotAffected
		}
	}
	return Unknown
}

// checkFixed refuses a fixed version that the ranges do not lead up to. The
// release before it must be affected, or be listed as fixed too: otherwise
// that release is in neither list, or a range was forgotten. The first
// release of a minor has no such neighbour; a range must end below it.
func (f Fix) checkFixed(version string) error {
	if f.covers(version) {
		return fmt.Errorf("%s is listed as fixed and as affected", version)
	}
	dot := strings.LastIndexByte(version, '.')
	patch, err := strconv.ParseUint(version[dot+1:], 10, 63)
	if err != nil {
		return errors.New("the patch number of a fixed version is too large")
	}
	if patch > 0 {
		before := fmt.Sprintf("%s.%d", version[:dot], patch-1)
		if !f.covers(before) && !slices.Contains(f.Fixed, before) {
			return fmt.Errorf("%s is fixed, but %s is neither affected nor fixed", version, before)
		}
		return nil
	}
	for _, r := range f.Affected {
		if semver.Compare(r.To, version) < 0 {
			return nil
		}
	}
	return fmt.Errorf("%s is fixed, but no affected version comes before it", version)
}

// checkFixedFrom refuses a FixedFrom that the rest of the fix contradicts.
func (f Fix) checkFixedFrom() error {
	if f.FixedFrom == "" {
		return nil
	}
	if !slices.Contains(f.Fixed, f.FixedFrom) {
		return errors.New(`"fixed_from" is not one of the fixed versions`)
	}
	for _, r := range f.Affected {
		if semver.Compare(r.To, f.FixedFrom) >= 0 {
			return fmt.Errorf("%s and all later versions are said to be fixed, but %s is affected", f.FixedFrom, r.To)
		}
	}
	return nil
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
	n := &Notice{Format: int(format), parsed: true}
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
	if err = o.spelled("id", "advisory", "severity", "title", "allows", "do", "affected", "fixed", "fixed_from", "limited"); err != nil {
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
		if err := f.checkFixed(v); err != nil {
			return f, err
		}
	}
	if f.FixedFrom, err = o.text("fixed_from"); err != nil {
		return f, err
	}
	if err = f.checkFixedFrom(); err != nil {
		return f, err
	}
	if o.has("limited") {
		if f.Limited, err = o.versions("limited"); err != nil {
			return f, err
		}
	}
	for _, v := range f.Limited {
		if !f.covers(v) {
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
// from outside: one line of plain characters, without the common forms of a
// link or a mention. That does not make it safe to show as it is: markup
// ("<b>"), a bare domain and "javascript:" pass, so whoever shows it escapes
// it for the place it is shown in.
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
		if !plain(r) {
			return "", fmt.Errorf("%q has a character that is not allowed", key)
		}
	}
	low := strings.ToLower(s)
	active := strings.Contains(s, "http") // begins a link; "HTTP" is a word
	for _, part := range []string{"//", "www.", "mailto:", "](", "<!", "@"} {
		active = active || strings.Contains(low, part)
	}
	if active {
		return "", fmt.Errorf("%q has a link or a mention", key)
	}
	return s, nil
}

// plain reports whether a text may hold r: ASCII, the Latin letters with
// accents as single characters, and some punctuation. The list is fixed, not
// Unicode's tables: those change with the Go version, and an older server
// would refuse a text that a newer one accepts. None of these is invisible.
func plain(r rune) bool {
	return r >= ' ' && r <= '~' ||
		r >= 0x00C0 && r <= 0x024F || // Latin-1 letters, Latin Extended-A and -B
		r >= 0x1E00 && r <= 0x1EFF || // Latin Extended Additional
		strings.ContainsRune("–—‘’“”…·→§°€£", r)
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
