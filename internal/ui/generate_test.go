package ui

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestTemplGeneratedFresh regenerates every *.templ into a temp dir and
// compares the output byte for byte with the committed *_templ.go files.
func TestTemplGeneratedFresh(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go tool templ; skipped with -short")
	}
	tmp := t.TempDir()
	committed := map[string][]byte{}
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch {
		case strings.HasSuffix(p, "_templ.go"):
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			committed[filepath.ToSlash(p)] = b
		case strings.HasSuffix(p, ".templ"):
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			dst := filepath.Join(tmp, p)
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, b, 0o644)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "tool", "templ", "generate", "-path", tmp)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go tool templ generate: %v\n%s", err, out)
	}
	fresh := map[string][]byte{}
	err = filepath.WalkDir(tmp, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, "_templ.go") {
			return err
		}
		rel, err := filepath.Rel(tmp, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		fresh[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) == 0 {
		t.Fatal("templ generated nothing; no *.templ found under internal/ui")
	}
	for name, want := range fresh {
		got, ok := committed[name]
		if !ok {
			t.Errorf("%s is not committed; run sh build.sh gen", name)
		} else if !bytes.Equal(got, want) {
			t.Errorf("%s is stale; run sh build.sh gen", name)
		}
	}
	for name := range committed {
		if _, ok := fresh[name]; !ok {
			t.Errorf("%s has no .templ source; delete it", name)
		}
	}
}

// cssInputs lists, relative to internal/ui and sorted, the files whose
// contents determine app.css. build.sh gen hashes the same list.
func cssInputs(t *testing.T) []string {
	t.Helper()
	files := []string{"assets/app.js", "styles/input.css", "tools/tailwind.version"}
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".templ") {
			files = append(files, filepath.ToSlash(p))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	return files
}

// inputsHash mirrors build.sh: for each file, "== <path>\n" then its bytes.
func inputsHash(t *testing.T) string {
	t.Helper()
	h := sha256.New()
	for _, f := range cssInputs(t) {
		b, err := os.ReadFile(filepath.FromSlash(f))
		if err != nil {
			t.Fatal(err)
		}
		h.Write([]byte("== " + f + "\n"))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readStamp(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile("assets/app.css.inputs")
	if err != nil {
		t.Fatalf("%v; run sh build.sh gen", err)
	}
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// TestCSSFresh fails when an input of app.css changed since the last
// `build.sh gen`, or when app.css is not the file that run produced.
func TestCSSFresh(t *testing.T) {
	stamp := readStamp(t)
	if got, want := stamp["inputs"], inputsHash(t); got != want {
		t.Errorf("app.css inputs changed (stamp %q, now %q): run sh build.sh gen", got, want)
	}
	css, err := os.ReadFile("assets/app.css")
	if err != nil {
		t.Fatalf("%v; run sh build.sh gen", err)
	}
	sum := sha256.Sum256(css)
	if got, want := stamp["app.css"], hex.EncodeToString(sum[:]); got != want {
		t.Errorf("app.css differs from the one build.sh gen produced (stamp %q, file %q): run sh build.sh gen", got, want)
	}
}

var vendoredRow = regexp.MustCompile("^\\|\\s*`?([^|`]+?)`?\\s*\\|[^|]*\\|[^|]*\\|\\s*`?([0-9a-f]{64})`?\\s*\\|[^|]*\\|\\s*$")

// TestVendoredChecksums checks every file under vendor/ and fonts/ against
// its VENDORED.md row, and that no row names a missing file.
func TestVendoredChecksums(t *testing.T) {
	f, err := os.Open("assets/VENDORED.md")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m := vendoredRow.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil {
			rows[m[1]] = m[2]
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, dir := range []string{"vendor", "fonts"} {
		err := filepath.WalkDir(filepath.Join("assets", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel("assets", p)
			rel = filepath.ToSlash(rel)
			seen[rel] = true
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			want, ok := rows[rel]
			if !ok {
				t.Errorf("%s has no row in VENDORED.md", rel)
			} else if got := hex.EncodeToString(sum[:]); got != want {
				t.Errorf("%s: sha256 %s, VENDORED.md says %s", rel, got, want)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) == 0 {
		t.Fatal("no vendored files found")
	}
	for name := range rows {
		if !seen[name] {
			t.Errorf("VENDORED.md row %s names no file", name)
		}
	}
}

// Comments are stripped before looking for a node command, so prose like
// "each node" in a comment does not trip the check; npm, npx and
// package.json are refused anywhere.
var (
	nodeTokens  = regexp.MustCompile(`\bnpm\b|\bnpx\b|package\.json`)
	nodeCommand = regexp.MustCompile(`\bnode\b`)
	lineComment = regexp.MustCompile(`(?m)(^|\s)(#|//).*$`)
)

func TestNoNodeToolchain(t *testing.T) {
	for _, name := range []string{"build.sh", "Makefile", "go.mod"} {
		b, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		if m := nodeTokens.Find(b); m != nil {
			t.Errorf("%s mentions %q: the UI toolchain must not use Node.js", name, m)
		}
		if m := nodeCommand.Find(lineComment.ReplaceAll(b, nil)); m != nil {
			t.Errorf("%s runs %q: the UI toolchain must not use Node.js", name, m)
		}
	}
}

func TestNoNodeToolchainPatterns(t *testing.T) {
	for _, s := range []string{"npm ci", "npx tailwindcss", "cat package.json", "node build.js", "x && node"} {
		if !nodeTokens.MatchString(s) && !nodeCommand.Match(lineComment.ReplaceAll([]byte(s), nil)) {
			t.Errorf("%q not caught", s)
		}
	}
	for _, s := range []string{"build nodes", "sheerglass-agent", "# each node joins", "go 1.26 // node pool"} {
		if nodeTokens.MatchString(s) || nodeCommand.Match(lineComment.ReplaceAll([]byte(s), nil)) {
			t.Errorf("%q wrongly caught", s)
		}
	}
}
