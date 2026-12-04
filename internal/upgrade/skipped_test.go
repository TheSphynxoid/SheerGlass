package upgrade

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSkippedListRoundTripAndBounds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "skipped.json")
	if es, err := ReadSkipped(p); err != nil || len(es) != 0 {
		t.Fatalf("missing: %v, %v", es, err)
	}
	now := time.Now()
	if _, err := AddSkipped(p, "v0.4.2", SkipFailed, now); err != nil {
		t.Fatal(err)
	}
	if _, err := AddSkipped(p, "v0.4.2", SkipRolledBack, now); err != nil { // replaces
		t.Fatal(err)
	}
	es, err := ReadSkipped(p)
	if err != nil || len(es) != 1 || es[0].Reason != SkipRolledBack {
		t.Fatalf("entries = %+v, %v", es, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 && os.PathSeparator == '/' {
		t.Errorf("mode %v", fi.Mode())
	}
	for i := 0; i < MaxSkipped+10; i++ {
		if _, err := AddSkipped(p, fmt.Sprintf("v1.0.%d", i), SkipFailed, now); err != nil {
			t.Fatal(err)
		}
	}
	es, _ = ReadSkipped(p)
	set, _ := SkippedSet(p)
	if len(es) != MaxSkipped || !set[fmt.Sprintf("v1.0.%d", MaxSkipped+9)] || set["v0.4.2"] {
		t.Fatalf("%d entries, newest kept: %v", len(es), set["v1.0.59"])
	}
	if _, err := AddSkipped(p, "v1.0", SkipFailed, now); err == nil {
		t.Error("bad version accepted")
	}
	if _, err := AddSkipped(p, "v1.0.0", "because", now); err == nil {
		t.Error("bad reason accepted")
	}
}

func TestReadSkippedIsStrict(t *testing.T) {
	dir := t.TempDir()
	for i, body := range []string{`{`, `{"versions":[],"x":1}`, `{"versions":[{"version":"v1.0.0","reason":"failed","at":"2026-01-01T00:00:00Z","x":1}]}`,
		`{"versions":[{"version":"../x","reason":"failed","at":"2026-01-01T00:00:00Z"}]}`,
		`{"versions":[{"version":"v1.0.0","reason":"nope","at":"2026-01-01T00:00:00Z"}]}`, `{"versions":[],"versions":[]}`} {
		p := filepath.Join(dir, fmt.Sprint(i))
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := ReadSkipped(p); err == nil {
			t.Errorf("%s accepted", body)
		}
	}
}

func TestSkippedSetDistinguishesMissingFromUnreadable(t *testing.T) {
	dir := t.TempDir()
	if set, err := SkippedSet(filepath.Join(dir, "none")); err != nil || len(set) != 0 {
		t.Fatalf("missing: %v, %v", set, err)
	}
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("{garbage"), 0o644)
	if _, err := SkippedSet(bad); err == nil {
		t.Fatal("corrupt list read as empty")
	}
	big := filepath.Join(dir, "big")
	os.WriteFile(big, []byte(strings.Repeat(" ", maxStateFile+1)), 0o644)
	if _, err := SkippedSet(big); err == nil {
		t.Fatal("oversized list read")
	}
	if _, err := SkippedSet(dir); err == nil { // a directory is not a regular file
		t.Fatal("a directory was read")
	}
}

func TestAddSkippedReportsWhatAnUnreadableFileLost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "skipped.json")
	os.WriteFile(p, []byte("{garbage"), 0o644)
	lost, err := AddSkipped(p, "v0.4.2", SkipFailed, time.Now())
	if err != nil || lost == nil {
		t.Fatalf("lost = %v, err = %v", lost, err)
	}
	if set, err := SkippedSet(p); err != nil || !set["v0.4.2"] {
		t.Fatalf("set = %v, %v", set, err)
	}
}

func TestReadSkippedRefusesASymlinkAndNamesIt(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	if err := os.WriteFile(target, []byte(`{"versions":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "skipped.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	_, err := ReadSkipped(link)
	if err == nil || !strings.Contains(err.Error(), "skipped.json is a symbolic link") || strings.Contains(err.Error(), "request") {
		t.Fatalf("err = %v", err)
	}
}
