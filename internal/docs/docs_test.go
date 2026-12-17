package docs

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// linkRe finds the target of a markdown link: [text](target).
var linkRe = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// TestEveryLinkResolves: every relative link in the shipped docs names a
// shipped file (or a directory of them), so the served docs and
// `sheerglass docs` never point at something missing.
func TestEveryLinkResolves(t *testing.T) {
	err := fs.WalkDir(FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".md") || strings.HasSuffix(p, ".txt")) {
			return err
		}
		b, err := fs.ReadFile(FS(), p)
		if err != nil {
			return err
		}
		for _, m := range linkRe.FindAllStringSubmatch(string(b), -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "#") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			target, _, _ = strings.Cut(target, "#")
			full := path.Join(path.Dir(p), target)
			info, err := fs.Stat(FS(), full)
			if err != nil {
				t.Errorf("%s links to %s, which is not shipped", p, m[1])
				continue
			}
			if strings.HasSuffix(target, "/") != info.IsDir() {
				t.Errorf("%s links to %s: directory/file mismatch", p, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHandlerServesTheDocs(t *testing.T) {
	hs := httptest.NewServer(Handler("v1.2.3", nil))
	defer hs.Close()
	get := func(method, p string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, hs.URL+p, nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	cases := []struct {
		path, ctype, want string
	}{
		{"/llms.txt", "text/plain; charset=utf-8", "# SheerGlass"},
		{"/docs/agents.md", "text/markdown; charset=utf-8", "Operating SheerGlass"},
		{"/README.md", "text/markdown; charset=utf-8", "SheerGlass"},
		{"/internal/spec/testdata/galerie.yaml", "text/yaml; charset=utf-8", "services"},
		{"/docs/runbooks/", "text/markdown; charset=utf-8", "(galerie-takeover.md)"},
	}
	for _, c := range cases {
		res, body := get(http.MethodGet, c.path)
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != c.ctype || !strings.Contains(body, c.want) {
			t.Errorf("GET %s: %d %q, body has %q: %v", c.path, res.StatusCode, res.Header.Get("Content-Type"), c.want, strings.Contains(body, c.want))
		}
		if res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s: no nosniff", c.path)
		}
	}
	for _, p := range []string{"/docs/nope.md", "/docs/superpowers/plans/x.md", "/docs/", "/../go.mod"} {
		if res, _ := get(http.MethodGet, p); res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", p, res.StatusCode)
		}
	}
	if res, _ := get(http.MethodPost, "/llms.txt"); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /llms.txt: %d, want 405", res.StatusCode)
	}
	if res, body := get(http.MethodHead, "/llms.txt"); res.StatusCode != http.StatusOK || body != "" {
		t.Errorf("HEAD /llms.txt: %d, body %q", res.StatusCode, body)
	}
}

// TestBrowsersGetPlainText: a browser (Accept: text/html) is sent markdown
// as text/plain so it shows the page instead of downloading it.
func TestBrowsersGetPlainText(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/docs/agents.md", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	rec := httptest.NewRecorder()
	Handler("v1.2.3", nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("browser GET: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestEveryMountServesSomething(t *testing.T) {
	h := Handler("v1.2.3", nil)
	for _, m := range Mounts {
		p := m
		if strings.HasSuffix(p, "/") {
			p += "agents.md"
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("mount %s: GET %s = %d", m, p, rec.Code)
		}
	}
}

func TestTopics(t *testing.T) {
	seen := map[string]bool{}
	for _, tp := range Topics() {
		if seen[tp.Name] {
			t.Errorf("topic %s listed twice", tp.Name)
		}
		seen[tp.Name] = true
		if _, b, ok := Topic(tp.Name); !ok || len(b) == 0 {
			t.Errorf("topic %s: not readable", tp.Name)
		}
	}
	for _, want := range []string{"llms", "agents", "install", "releasing", "follow-ups", "galerie-takeover"} {
		if !seen[want] {
			t.Errorf("no topic %s", want)
		}
	}
	if _, _, ok := Topic("nope"); ok {
		t.Error("Topic(nope) found")
	}
}

// TestInstallDocMentionsBothModes: the tunnel-or-direct table keeps its six
// comparison rows, so a reword cannot drop one silently.
func TestInstallDocMentionsBothModes(t *testing.T) {
	b, err := fs.ReadFile(FS(), "docs/install.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	if !strings.Contains(doc, "### Choosing tunnel or direct") {
		t.Fatal("docs/install.md lacks the section \"Choosing tunnel or direct\"")
	}
	for _, row := range []string{"| Open ports |", "| The box's address |", "| Abuse and DDoS |",
		"| Who can read traffic |", "| Certificates |", "| Behind NAT or a home connection |"} {
		if !strings.Contains(doc, row) {
			t.Errorf("the tunnel-or-direct table lost its row %q", row)
		}
	}
}

// citeRe finds a section a message or page cites by its title:
// "<title>" in docs/<file>.md, its quotes escaped or not, and in a page
// the title may be a link (`"<title>"</a> in docs/<file>.md`).
var citeRe = regexp.MustCompile(`\\?"([A-Z][^"\\]{3,80})\\?"(?:</a>)? in (docs/[a-z-]+\.md)`)

// TestCitedSectionsExist: every section the code points a reader at by
// its title ("Restoring a backup from before a move" in docs/install.md,
// in a refusal, the CLI or a page) is a heading or a bold paragraph title
// of the shipped doc it names.
func TestCitedSectionsExist(t *testing.T) {
	root := filepath.Join("..", "..")
	found := 0
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if !strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, ".templ") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range citeRe.FindAllStringSubmatch(string(b), -1) {
				title, file := m[1], m[2]
				doc, err := fs.ReadFile(FS(), file)
				if err != nil {
					t.Errorf("%s cites %s, which is not shipped", p, file)
					continue
				}
				found++
				heading := regexp.MustCompile(`(?m)^#+ ` + regexp.QuoteMeta(title) + `$`)
				if !heading.Match(doc) && !strings.Contains(string(doc), "**"+title+".**") {
					t.Errorf("%s cites %q in %s, which has no such section", p, title, file)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found == 0 {
		t.Fatal("no cited section found: the pattern no longer matches the code")
	}
}

// The README's status line names the newest release in docs/releasing.md,
// so the version it gives cannot fall behind.
func TestReadmeStatusIsNewestRelease(t *testing.T) {
	readme, err := fs.ReadFile(FS(), "README.md")
	if err != nil {
		t.Fatal(err)
	}
	releasing, err := fs.ReadFile(FS(), "docs/releasing.md")
	if err != nil {
		t.Fatal(err)
	}
	status := regexp.MustCompile(`\*\*Status:\*\* (v\d+\.\d+\.\d+)`).FindSubmatch(readme)
	if status == nil {
		t.Fatal("README.md has no **Status:** vX.Y.Z line")
	}
	rows := regexp.MustCompile(`(?m)^\| (v\d+\.\d+\.\d+) +\|`).FindAllSubmatch(releasing, -1)
	if len(rows) == 0 {
		t.Fatal("docs/releasing.md lists no release")
	}
	if newest := rows[len(rows)-1][1]; string(status[1]) != string(newest) {
		t.Errorf("README.md says %s; the newest release in docs/releasing.md is %s", status[1], newest)
	}
}

// A cache on the way keeps the answers apart by everything they depend on.
func TestHandlerVary(t *testing.T) {
	for name, tc := range map[string]struct {
		tell func(*http.Request) bool
		want string
	}{
		"private": {nil, "Accept"},
		"public":  {func(r *http.Request) bool { return r.Header.Get("Authorization") != "" }, "Accept, Authorization, Cookie"},
	} {
		for _, p := range []string{"/llms.txt", "/docs/agents.md", "/" + ChangesPath, "/docs/openapi.json"} {
			for _, token := range []string{"", "Bearer x"} {
				req := httptest.NewRequest(http.MethodGet, p, nil)
				req.Header.Set("Authorization", token)
				rec := httptest.NewRecorder()
				Handler("v1.2.3", tc.tell).ServeHTTP(rec, req)
				if got := rec.Header().Get("Vary"); got != tc.want {
					t.Errorf("%s, GET %s, %q: Vary %q, want %q", name, p, token, got, tc.want)
				}
			}
		}
	}
}

// No section of a shipped doc is there twice: a copy left behind by an edit
// goes stale and contradicts the other. A heading is told by the headings
// above it, so one title may stand under two parents.
func TestNoSectionTwice(t *testing.T) {
	err := fs.WalkDir(FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		b, err := fs.ReadFile(FS(), p)
		if err != nil {
			return err
		}
		var chain []string
		seen := map[string]int{}
		fence := false
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "```") {
				fence = !fence
				continue
			}
			if fence || !strings.HasPrefix(line, "#") {
				continue
			}
			level := len(line) - len(strings.TrimLeft(line, "#"))
			if level >= len(line) || line[level] != ' ' {
				continue
			}
			if len(chain) >= level {
				chain = chain[:level-1]
			}
			for len(chain) < level-1 {
				chain = append(chain, "")
			}
			chain = append(chain, strings.TrimSpace(line[level:]))
			key := strings.Join(chain, " › ")
			if at, ok := seen[key]; ok {
				t.Errorf("%s: %q is at lines %d and %d", p, key, at, i+1)
			}
			seen[key] = i + 1
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
