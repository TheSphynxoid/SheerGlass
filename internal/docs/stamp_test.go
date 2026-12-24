package docs

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/mod/semver"
)

func TestStampReadsBack(t *testing.T) {
	for _, v := range []string{"v0.19.0", "v10.20.30", "dev", "v0.18.0+4.gabc1234.dirty", ""} {
		s := Stamp(v)
		version, print, ok := ReadStamp([]byte(s + "# Title"))
		if !ok || version != v || print != Fingerprint() {
			t.Errorf("%q reads back as %q, %q, %v", s, version, print, ok)
		}
		if !strings.HasSuffix(s, "\n\n") || strings.Count(s, "\n") != 2 {
			t.Errorf("%q is not one line and an empty one", s)
		}
	}
	for _, s := range []string{"", "# SheerGlass\n", "> For SheerGlass v1.2.3.", "x" + Stamp("v1.2.3"), "<html>"} {
		if _, _, ok := ReadStamp([]byte(s)); ok {
			t.Errorf("%q has no stamp", s)
		}
	}
}

// The documents themselves name no release at the top: it is put in when
// they are served or printed.
func TestNoStampByHand(t *testing.T) {
	for _, p := range stamped {
		b, err := fs.ReadFile(FS(), p)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := ReadStamp(b); ok {
			t.Errorf("%s holds a stamp", p)
		}
	}
}

// The fingerprint changes with any operating document, and with nothing else:
// a file it leaves out could otherwise tell a stranger something through it.
func TestFingerprintCoversTheOperatingDocs(t *testing.T) {
	files := func() fstest.MapFS {
		m := fstest.MapFS{}
		err := fs.WalkDir(FS(), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := fs.ReadFile(FS(), p)
			m[p] = &fstest.MapFile{Data: b}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if got := fingerprint(files()); got != Fingerprint() || len(got) != 12 {
		t.Fatalf("the same files give %s and %s", got, Fingerprint())
	}
	covered := 0
	for p := range files() {
		m := files()
		m[p] = &fstest.MapFile{Data: append(slices.Clone(m[p].Data), ' ')}
		changed := fingerprint(m) != Fingerprint()
		if changed == slices.Contains(unprinted, p) {
			t.Errorf("a change to %s changes the fingerprint: %v", p, changed)
		}
		if changed {
			covered++
		}
	}
	if covered < 6 {
		t.Errorf("the fingerprint covers %d files", covered)
	}
	for _, p := range unprinted {
		if _, ok := files()[p]; !ok {
			t.Errorf("%s is not shipped", p)
		}
	}
}

func TestHandlerStampsAndGates(t *testing.T) {
	tell := false
	h := Handler("v1.2.3", func(*http.Request) bool { return tell })
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	for _, told := range []bool{false, true} {
		tell = told
		want := ""
		if told {
			want = "v1.2.3"
		}
		for _, p := range stamped {
			w := get("/" + p)
			if p == ChangesPath && !told {
				if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "v0.") {
					t.Errorf("the list of changes, to a stranger: %d %.80q", w.Code, w.Body)
				}
				continue
			}
			if v, _, ok := ReadStamp(w.Body.Bytes()); !ok || v != want || w.Code != http.StatusOK {
				t.Errorf("%s, told %v: %d, stamp %v %q", p, told, w.Code, ok, v)
			}
		}
		// Machines read these: nothing may stand before them. A stranger
		// reads no release's name in them.
		for _, p := range []string{"docs/openapi.json", "docs/sheerglass.schema.json", "internal/spec/testdata/galerie.yaml", "docs/install.md"} {
			b, _ := fs.ReadFile(FS(), p)
			if !told {
				b = Unreleased(b)
			}
			if w := get("/" + p); w.Body.String() != string(b) {
				t.Errorf("%s is not served as it is", p)
			}
		}
	}
}

// A stranger reads no release's name in any document: the newest one named
// would be the server's. Who may know the version reads them as they are.
func TestStrangersReadNoReleaseName(t *testing.T) {
	tell := false
	h := Handler("v1.2.3", func(*http.Request) bool { return tell })
	err := fs.WalkDir(FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		for _, told := range []bool{false, true} {
			tell = told
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/"+p, nil))
			named := releaseName.FindString(w.Body.String())
			if !told && named != "" {
				t.Errorf("%s names %s to a stranger", p, named)
			}
			if told && w.Code == http.StatusOK && p == ReleasesPath && named == "" {
				t.Errorf("%s names no release to who may know it", p)
			}
			if !told && p == ReleasesPath && w.Code != http.StatusUnauthorized {
				t.Errorf("%s, to a stranger: %d", p, w.Code)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(Unreleased([]byte("v0.19.1, v0.20.0-rc.6, the v0.19 line, /v1/apps, v1.0."))); got != "vX.Y.Z, vX.Y.Z, the vX.Y.Z line, /v1/apps, vX.Y.Z." {
		t.Errorf("Unreleased: %q", got)
	}
}

// rowsToCome are the releases with an entry whose row another branch brings to
// docs/releasing.md. Take one out once its row is there.
var rowsToCome = []string{}

// Every release from v0.15.0 on has its entry, newest first, and the list is
// at most one release ahead of the table in docs/releasing.md.
func TestEveryReleaseHasItsChanges(t *testing.T) {
	read := func(p string) []byte {
		b, err := fs.ReadFile(FS(), p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	list := Changes(read(ChangesPath))
	var have []string
	for _, r := range list {
		have = append(have, r.Version)
		if !strings.HasPrefix(r.Changes, "- ") {
			t.Errorf("%s says nothing: %q", r.Version, r.Changes)
		}
	}
	if n := strings.Count(string(read(ChangesPath)), "\n## "); n != len(list) {
		t.Errorf("%d headings, %d releases read", n, len(list))
	}
	var released []string
	for _, m := range regexp.MustCompile(`(?m)^\| (v\d+\.\d+\.\d+) +\|`).FindAllSubmatch(read("docs/releasing.md"), -1) {
		if v := string(m[1]); semver.Compare(v, "v0.15.0") >= 0 {
			released = append(released, v)
		}
	}
	for _, v := range rowsToCome {
		if !slices.Contains(released, v) {
			released = append(released, v)
		}
	}
	semver.Sort(released)
	slices.Reverse(released)
	if len(have) > 0 && len(released) > 0 && semver.Compare(have[0], released[0]) > 0 {
		have = have[1:] // the coming release
	}
	if len(released) < 10 || !slices.Equal(have, released) {
		t.Errorf("docs/changes.md has %v, docs/releasing.md %v", have, released)
	}
}

// What an agent that knows an older release would do wrong is in the entry of
// the release that changed it: no other test can see that it is missing.
func TestChangesTellWhatGoesWrong(t *testing.T) {
	b, err := fs.ReadFile(FS(), ChangesPath)
	if err != nil {
		t.Fatal(err)
	}
	entry := map[string]string{}
	for _, r := range Changes(b) {
		entry[r.Version] = strings.Join(strings.Fields(r.Changes), " ")
	}
	for v, wants := range map[string][]string{
		"v0.17.0": {"change `name:` in the project's `sheerglass.yaml` before the next deploy", "a wildcard (`*.example.com`) or a `{placeholder}` is refused", "moves at most once"},
		"v0.18.0": {"Upgrade every node's agent"},
		"v0.18.1": {"former name", "`sheerglass deploy --new-app`", "Docker 25 or newer", "Upgrade every node's agent"},
		"v0.19.0": {"Tell your person at once when `status` has a `security-problem` warning"},
	} {
		for _, w := range wants {
			if !strings.Contains(entry[v], w) {
				t.Errorf("the entry %s lacks %q", v, w)
			}
		}
	}
}

// Where a box serves the documents is said as it is: on both addresses
// (TestDocsTellStrangersNoVersion in cmd/sheerglassd checks that it does).
func TestDocsSayWhereTheyAre(t *testing.T) {
	for _, p := range []string{"llms.txt", "docs/agents.md"} {
		b, err := fs.ReadFile(FS(), p)
		if err != nil {
			t.Fatal(err)
		}
		s := strings.Join(strings.Fields(string(b)), " ")
		for _, wrong := range []string{"tailnet only", "listens only on its private address"} {
			if strings.Contains(s, wrong) {
				t.Errorf("%s says %q", p, wrong)
			}
		}
		if want := "on its private address and, if it has one, its public address, without a sign-in"; !strings.Contains(s, want) {
			t.Errorf("%s does not say %q", p, want)
		}
	}
}
