package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// What was wrong with the last check of the security notice
// (SecurityFile.Problem).
const (
	SecurityUnreachable = "unreachable" // GitHub gave no usable answer
	SecuritySignature   = "signature"   // a release is not what its keys signed, or its list was taken out
	SecurityMalformed   = "malformed"   // a signed list breaks the list's own rules
	SecurityFormat      = "format"      // a signed list of a newer format than this version reads
	SecurityOlder       = "older"       // every list found is older than the one kept or built in
)

var securityProblems = map[string]bool{"": true, SecurityUnreachable: true, SecuritySignature: true,
	SecurityMalformed: true, SecurityFormat: true, SecurityOlder: true}

// maxSecurityFile bounds security.json; a notice is at most 256 KiB.
const maxSecurityFile = 512 << 10

// SecurityFile is what the release check knows of the security notice, in
// /var/lib/sheerglass-update/security.json. Written by root, read by
// sheerglassd.
//
// OKAt is the last check that found everything in order and a list at least
// as new as the one kept. While it is zero or old, a version that no entry
// covers is not known to be safe, also when Problem is empty: an empty
// Problem with CheckedAt after OKAt means that no release has a list yet.
type SecurityFile struct {
	CheckedAt time.Time `json:"checked_at"` // the last check, whatever came of it
	OKAt      time.Time `json:"ok_at"`
	Problem   string    `json:"problem,omitempty"` // one of the Security words, or ""
	Versions  []string  `json:"versions"`          // the published releases, newest first; not signed
	// Notice is the last good list, in the bytes that were verified but for
	// white space around them. Only release.ParseNotice reads it.
	Notice json.RawMessage `json:"notice,omitempty"`
}

func (f *SecurityFile) check() error {
	if !securityProblems[f.Problem] {
		return errors.New("unknown problem")
	}
	if len(f.Versions) > release.MaxVersions {
		return errors.New("too many versions")
	}
	for _, v := range f.Versions {
		if !release.ValidVersion(v) {
			return errors.New("invalid version")
		}
	}
	// Otherwise a list that was lost would leave "checked, and no entry".
	if !f.OKAt.IsZero() && len(f.Notice) == 0 {
		return errors.New("a successful check without its list")
	}
	return nil
}

// ReadSecurity reads security.json: only a regular file of at most 512 KiB,
// never through a symbolic link. It does not parse the notice. Keys it does
// not know are ignored, so that a release rolled back to this one can still
// read the file of a later one.
func ReadSecurity(path string) (*SecurityFile, error) {
	b, err := readSmallFile(path, maxSecurityFile)
	if err != nil {
		return nil, err
	}
	f, err := parseSecurity(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

func parseSecurity(b []byte) (*SecurityFile, error) {
	var f SecurityFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, errors.New("not valid JSON, or a value of the wrong type")
	}
	if err := f.check(); err != nil {
		return nil, err
	}
	return &f, nil
}

// WriteSecurity writes f to path atomically, mode 0644. It refuses a notice
// that release.ParseNotice refuses.
func WriteSecurity(path string, f SecurityFile) error {
	b, err := securityBytes(f)
	if err != nil {
		return fmt.Errorf("security.json: %w", err)
	}
	return writeAtomic(path, b, 0o644)
}

// securityBytes puts the notice into the file as it is: encoding/json would
// indent it anew and escape some characters.
func securityBytes(f SecurityFile) ([]byte, error) {
	notice := bytes.Trim(f.Notice, " \t\r\n")
	f.Notice = notice
	if err := f.check(); err != nil {
		return nil, err
	}
	if f.Versions == nil {
		f.Versions = []string{}
	}
	f.Notice = nil
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(notice) > 0 {
		// One JSON object and nothing after it, so it can't end the file.
		if _, err := release.ParseNotice(notice); err != nil {
			return nil, err
		}
		b = append(bytes.TrimSuffix(b, []byte("\n}")), ",\n  \"notice\": "...)
		b = append(append(b, notice...), "\n}"...)
	}
	b = append(b, '\n')
	if len(b) > maxSecurityFile {
		return nil, errors.New("too large")
	}
	back, err := parseSecurity(b)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(back.Notice, notice) {
		return nil, errors.New("the notice would not be read back as it was verified")
	}
	return b, nil
}
