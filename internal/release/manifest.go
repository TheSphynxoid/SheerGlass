package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

var (
	versionRe = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	commitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	hexRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidVersion reports whether v is vMAJOR.MINOR.PATCH, nothing else.
func ValidVersion(v string) bool { return versionRe.MatchString(v) }

// ValidName reports whether name is allowed in SHA256SUMS.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Sums maps a file name to its lowercase hex sha256.
type Sums map[string]string

// ParseSums parses SHA256SUMS: lines "<64 lowercase hex>  <name>". Order is
// not enforced on input; names must match the name pattern and be unique.
func ParseSums(b []byte) (Sums, error) {
	if len(b) == 0 {
		return nil, errors.New("SHA256SUMS is empty")
	}
	s := Sums{}
	if !bytes.HasSuffix(b, []byte("\n")) {
		return nil, errors.New("SHA256SUMS does not end in a newline")
	}
	text := strings.TrimSuffix(string(b), "\n")
	for i, line := range strings.Split(text, "\n") {
		if len(line) < 67 || line[64:66] != "  " {
			return nil, fmt.Errorf("SHA256SUMS line %d is malformed", i+1)
		}
		sum, name := line[:64], line[66:]
		if !hexRe.MatchString(sum) {
			return nil, fmt.Errorf("SHA256SUMS line %d has a bad hash", i+1)
		}
		if !ValidName(name) {
			return nil, fmt.Errorf("SHA256SUMS line %d has a bad name", i+1)
		}
		if _, dup := s[name]; dup {
			return nil, fmt.Errorf("SHA256SUMS lists %s twice", name)
		}
		s[name] = sum
	}
	return s, nil
}

// check reports whether the sums list name with this hash.
func (s Sums) check(name, sum string) error {
	want, ok := s[name]
	if !ok {
		return fmt.Errorf("%s is not listed in SHA256SUMS", name)
	}
	if sum != want {
		return fmt.Errorf("%s does not match SHA256SUMS", name)
	}
	return nil
}

// Bytes renders the sums sorted by name, one line each.
func (s Sums) Bytes() []byte {
	names := make([]string, 0, len(s))
	for n := range s {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	for _, n := range names {
		buf.WriteString(s[n] + "  " + n + "\n")
	}
	return buf.Bytes()
}

// Manifest is release.json.
type Manifest struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Schema  int    `json:"schema"`
}

// ParseManifest parses release.json strictly.
func ParseManifest(b []byte) (*Manifest, error) {
	if err := strictObjectKeys(b, "version", "commit", "schema"); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("release.json: trailing data")
	}
	if !ValidVersion(m.Version) {
		return nil, errors.New("release.json: invalid version")
	}
	if !commitRe.MatchString(m.Commit) {
		return nil, errors.New("release.json: commit must be 40 lowercase hex")
	}
	if m.Schema < 1 {
		return nil, errors.New("release.json: invalid schema")
	}
	return &m, nil
}

// StrictObjectKeys checks that b is one JSON object whose keys are all
// among allowed (case-sensitive), none repeated, with nothing after it. Use
// it before json.Unmarshal on input that is not trusted.
func StrictObjectKeys(b []byte, allowed ...string) error { return strictObjectKeys(b, allowed...) }

// strictObjectKeys checks that b is one JSON object whose keys are exactly
// among allowed (case-sensitive) with no key repeated, and nothing after it.
// encoding/json alone matches keys case-insensitively and lets the last
// duplicate win.
func strictObjectKeys(b []byte, allowed ...string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		ok := false
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok {
			return fmt.Errorf("unknown field %q", k)
		}
		if seen[k] {
			return fmt.Errorf("duplicate field %q", k)
		}
		seen[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
