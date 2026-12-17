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
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/redact"
	_ "modernc.org/sqlite" // SearchDB reads through SQL
)

// Marker is a made-up secret, unique to a run, and the texts it was put in
// whose old-style hashes (an unkeyed SHA-256 of a spec, a command or a
// repository's URL) would give it away too.
type Marker struct {
	Value    string
	contexts []within
}

// within is a text the marker was put in, named for its forms.
type within struct {
	name string
	text []byte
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

// Contain records a text the marker was put in, named name ("the spec"): its
// plain SHA-256 is one of the marker's forms, as is the first half of it
// (repository names, before v0.20.0, were "repo:" and 8 bytes of one).
func (m *Marker) Contain(name string, text []byte) {
	m.contexts = append(m.contexts, within{name, slices.Clone(text)})
}

// Form is one way the marker could be written.
type Form struct {
	Name  string
	Bytes []byte
}

// Forms is every form of the marker: those a tool may write it in
// (redact.Forms, which the agent and the server take out of such text); its
// plain SHA-256 in hex and base64; and the plain SHA-256 of each text it was
// put in, whole and its first 8 bytes in hex ("SHA-256 of the spec, hex").
// Forms equal to one before are left out.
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
	for _, c := range m.contexts {
		s := sha256.Sum256(c.text)
		add(fmt.Sprintf("SHA-256 of %s, hex", c.name), []byte(hex.EncodeToString(s[:])))
		add(fmt.Sprintf("SHA-256 of %s, first 8 bytes", c.name), []byte(hex.EncodeToString(s[:8])))
		add(fmt.Sprintf("SHA-256 of %s, base64", c.name), []byte(base64.StdEncoding.EncodeToString(s[:])))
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

// SearchDB looks for every form of m in every value of every column of every
// table of the SQLite database at path, read through SQL (read-only): a
// value longer than a page goes on in overflow pages, each with a pointer
// before its bytes, so a form that straddles two of them is not in the raw
// file as one run of bytes. Search still reads the raw file, for its free
// pages. The place is "path: table.column".
func (m *Marker) SearchDB(path string) ([]Finding, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tables, err := strings1(db, `SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, t := range tables {
		cols, err := strings1(db, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, t)
		if err != nil {
			return out, err
		}
		for _, c := range cols {
			rows, err := db.Query(`SELECT CAST(` + quoteIdent(c) + ` AS BLOB) FROM ` + quoteIdent(t) + ` WHERE ` + quoteIdent(c) + ` IS NOT NULL`)
			if err != nil {
				return out, fmt.Errorf("%s.%s: %w", t, c, err)
			}
			for rows.Next() {
				var v []byte
				if err := rows.Scan(&v); err != nil {
					rows.Close()
					return out, err
				}
				out = append(out, m.Find(path+": "+t+"."+c, v)...)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// strings1 is the first column of every row of q.
func strings1(db *sql.DB, q string, args ...any) ([]string, error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// quoteIdent quotes a table's or a column's name for SQL.
func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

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
