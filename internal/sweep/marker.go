// Package sweep looks for a made-up secret, a marker, in every form it could
// take, in raw bytes: a database file with its free pages, its WAL, a state
// folder, a log, an answer. The marked-secret sweep (sweep_test.go) sends one
// marker through every feature and finds it nowhere but in the places that
// must hold it; Task 23's trial with real programs runs Search after a real
// upgrade and a real rollback.
package sweep

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/redact"
)

// Marker is a made-up secret, unique to a run, and the texts it was put in
// whose old-style hashes (an unkeyed SHA-256 of a spec, a command or a
// repository's URL) would give it away too.
type Marker struct {
	Value    string
	contexts [][]byte
}

// New is a fresh marker: letters and digits only, so that it can go in an
// env value, a URL, a command and a name alike.
func New() *Marker {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return &Marker{Value: "sgmark" + hex.EncodeToString(b)}
}

// Of is a marker of a given value (tests of the sweep itself).
func Of(value string) *Marker { return &Marker{Value: value} }

// Contain records a text the marker was put in: its plain SHA-256 is one of
// the marker's forms, as is the first half of it (repository names, before
// v0.20.0, were "repo:" and 8 bytes of one).
func (m *Marker) Contain(text []byte) { m.contexts = append(m.contexts, slices.Clone(text)) }

// Form is one way the marker could be written.
type Form struct {
	Name  string
	Bytes []byte
}

// Forms is every form of the marker: those a tool may write it in
// (redact.Forms, which the agent and the server take out of such text); its
// plain SHA-256 in hex and base64; and the plain SHA-256 of each text it was
// put in, whole and its first 8 bytes in hex. Forms equal to one before are
// left out.
func (m *Marker) Forms() []Form {
	v := []byte(m.Value)
	var out []Form
	add := func(name string, b []byte) {
		if len(b) < 8 || slices.ContainsFunc(out, func(f Form) bool { return bytes.Equal(f.Bytes, b) }) {
			return
		}
		out = append(out, Form{name, b})
	}
	for _, f := range redact.Forms(m.Value) {
		add(f.Name, []byte(f.Text))
	}
	sum := sha256.Sum256(v)
	add("SHA-256, hex", []byte(hex.EncodeToString(sum[:])))
	add("SHA-256, base64", []byte(base64.StdEncoding.EncodeToString(sum[:])))
	for i, c := range m.contexts {
		s := sha256.Sum256(c)
		add(fmt.Sprintf("SHA-256 of text %d, hex", i), []byte(hex.EncodeToString(s[:])))
		add(fmt.Sprintf("SHA-256 of text %d, first 8 bytes", i), []byte(hex.EncodeToString(s[:8])))
		add(fmt.Sprintf("SHA-256 of text %d, base64", i), []byte(base64.StdEncoding.EncodeToString(s[:])))
	}
	return out
}

// Finding is one form found in one place.
type Finding struct {
	Place  string // a file's path, or a name the caller gave
	Form   string
	Offset int
}

func (f Finding) String() string { return fmt.Sprintf("%s: %s at byte %d", f.Place, f.Form, f.Offset) }

// Find looks for every form of m in data, named place.
func (m *Marker) Find(place string, data []byte) []Finding {
	var out []Finding
	for _, f := range m.Forms() {
		if i := bytes.Index(data, f.Bytes); i >= 0 {
			out = append(out, Finding{Place: place, Form: f.Name, Offset: i})
		}
	}
	return out
}

// Search looks for every form of m in the raw bytes of each path: a file, or
// every file under a folder. A database file is read as it lies on the disk,
// free pages and all, and so are its -wal and -shm. A link is not followed.
// A path that isn't there is no error: the caller names what must exist.
func (m *Marker) Search(paths ...string) ([]Finding, error) {
	var out []Finding
	for _, root := range paths {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out = append(out, m.Find(p, b)...)
			return nil
		})
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
