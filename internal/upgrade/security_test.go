package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	sheerglass "github.com/TheSphynxoid/sheerglass"
	"github.com/TheSphynxoid/sheerglass/internal/release"
)

func securityFile() SecurityFile {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	return SecurityFile{CheckedAt: at, OKAt: at.Add(-time.Hour), Problem: SecurityOlder,
		Versions: []string{"v0.19.1", "v0.18.5"}, Notice: bytes.TrimSpace(sheerglass.SecurityNotice)}
}

// The list is kept byte for byte: encoding/json would indent it anew and
// escape "<", and what is parsed later would not be what was verified.
func TestSecurityKeepsTheBytes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "security.json")
	f := securityFile()
	f.Notice = bytes.Replace(f.Notice, []byte(`"format": 1,`), []byte("\"format\":\t1,\r\n  \"note\" : \"<b>&\u2028\\u003c\","), 1)
	for _, around := range []string{"", "\n", " \r\n\t"} {
		in := f
		in.Notice = []byte(around + string(f.Notice) + around)
		if err := WriteSecurity(p, in); err != nil {
			t.Fatal(err)
		}
		got, err := ReadSecurity(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Notice, f.Notice) {
			t.Fatalf("the list changed:\n%s\n---\n%s", f.Notice, got.Notice)
		}
		if !got.CheckedAt.Equal(f.CheckedAt) || !got.OKAt.Equal(f.OKAt) || got.Problem != f.Problem || strings.Join(got.Versions, " ") != "v0.19.1 v0.18.5" {
			t.Fatalf("got %+v", got)
		}
		if _, err := release.ParseNotice(got.Notice); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if !json.Valid(b) {
		t.Fatal("not JSON")
	}
	if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestSecurityWithoutAList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "security.json")
	if _, err := ReadSecurity(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := WriteSecurity(p, SecurityFile{CheckedAt: time.Now(), Problem: SecurityUnreachable}); err != nil {
		t.Fatal(err)
	}
	f, err := ReadSecurity(p)
	if err != nil || f.Notice != nil || !f.OKAt.IsZero() || f.Versions == nil {
		t.Fatalf("got %+v %v", f, err)
	}
}

// A refused write leaves the file as it was.
func TestWriteSecurityRefuses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "security.json")
	if err := WriteSecurity(p, securityFile()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p)
	long := make([]string, release.MaxVersions+1)
	for i := range long {
		long[i] = "v0.1.0"
	}
	for name, spoil := range map[string]func(*SecurityFile){
		"a problem that is no known word": func(f *SecurityFile) { f.Problem = "all good" },
		"a bad version":                   func(f *SecurityFile) { f.Versions = []string{"v0.19"} },
		"too many versions":               func(f *SecurityFile) { f.Versions = long },
		"a list that does not parse":      func(f *SecurityFile) { f.Notice = []byte(`{}`) },
		"a list that ends the file early": func(f *SecurityFile) { f.Notice = append(bytes.Clone(f.Notice), `, "problem": ""`...) },
		"a success without its list":      func(f *SecurityFile) { f.Notice = nil },
	} {
		f := securityFile()
		spoil(&f)
		if err := WriteSecurity(p, f); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("a refused write changed the file")
	}
	if es, _ := os.ReadDir(filepath.Dir(p)); len(es) != 1 {
		t.Fatalf("files left: %v", es)
	}
}

func TestReadSecurityRefuses(t *testing.T) {
	good := `{"checked_at":"2026-12-15T12:00:00Z","ok_at":"0001-01-01T00:00:00Z","versions":["v0.19.1"]}`
	write := func(t *testing.T, body string) string {
		p := filepath.Join(t.TempDir(), "security.json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := ReadSecurity(write(t, good)); err != nil {
		t.Fatal(err)
	}
	// A later release may add a key, and be rolled back.
	if _, err := ReadSecurity(write(t, strings.Replace(good, "{", `{"later":1,`, 1))); err != nil {
		t.Fatalf("an unknown key: %v", err)
	}
	// Also a new word, which is still a problem.
	if f, err := ReadSecurity(write(t, strings.Replace(good, "{", `{"problem":"expired",`, 1))); err != nil || f.Problem != "expired" {
		t.Fatalf("an unknown problem: %+v %v", f, err)
	}
	for name, body := range map[string]string{
		"empty":                "",
		"cut short":            good[:40],
		"data after it":        good + "{}",
		"a bad version":        strings.Replace(good, "v0.19.1", "../x", 1),
		"success without list": strings.Replace(good, "0001-01-01", "2026-12-15", 1),
		"too large":            good + strings.Repeat(" ", maxSecurityFile),
	} {
		if f, err := ReadSecurity(write(t, body)); err == nil || f != nil {
			t.Errorf("%s: got %+v %v", name, f, err)
		}
	}
	if _, err := ReadSecurity(t.TempDir()); err == nil {
		t.Error("read a directory")
	}
	target := write(t, good)
	link := filepath.Join(t.TempDir(), "security.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if _, err := ReadSecurity(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("link: %v", err)
	}
	// Writing replaces the link, never what it points to.
	if err := WriteSecurity(link, securityFile()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != good {
		t.Fatal("wrote through the link")
	}
	if _, err := ReadSecurity(link); err != nil {
		t.Fatal(err)
	}
}
