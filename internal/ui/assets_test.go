package ui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, h http.Handler, path string) *http.Response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Result()
}

func TestAssetsHashedAndCached(t *testing.T) {
	a, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	h := a.Handler()

	p := a.Path("app.css")
	if !regexp.MustCompile(`^/assets/app\.[0-9a-f]{10}\.css$`).MatchString(p) {
		t.Fatalf("Path(app.css) = %q", p)
	}
	res := get(t, h, p)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", p, res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("Content-Type %q", ct)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Errorf("Cache-Control %q", cc)
	}

	wrong := strings.Replace(p, p[len("/assets/app."):len("/assets/app.")+10], "0000000000", 1)
	for _, bad := range []string{"/assets/app.css", wrong, "/assets/VENDORED.md", "/assets/app.css.inputs", "/assets/"} {
		if res := get(t, h, bad); res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", bad, res.StatusCode)
		}
	}
}

func TestAssetsContentTypes(t *testing.T) {
	a, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"app.js":                         "text/javascript",
		"vendor/htmx.min.js":             "text/javascript",
		"vendor/sse.js":                  "text/javascript",
		"vendor/uPlot.iife.min.js":       "text/javascript",
		"vendor/uPlot.min.css":           "text/css",
		"fonts/InterVariable.woff2":      "font/woff2",
		"fonts/GeistMono-Variable.woff2": "font/woff2",
	} {
		p := a.Path(name)
		if !regexp.MustCompile(`\.[0-9a-f]{10}\.[a-z0-9]+$`).MatchString(p) {
			t.Errorf("Path(%s) = %q, not hashed", name, p)
		}
		res := get(t, a.Handler(), p)
		if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), want) {
			t.Errorf("GET %s: %d %q, want 200 %s", p, res.StatusCode, res.Header.Get("Content-Type"), want)
		}
	}
}

// The stylesheet names fonts by their plain path; the served copy must
// point at the hashed names, or the browser would get a 404.
func TestAssetsCSSReferencesHashedFonts(t *testing.T) {
	a, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(get(t, a.Handler(), a.Path("app.css")).Body)
	css := string(b)
	for _, f := range []string{"fonts/InterVariable.woff2", "fonts/GeistMono-Variable.woff2"} {
		if !strings.Contains(css, a.Path(f)) {
			t.Errorf("app.css does not reference %s", a.Path(f))
		}
		if strings.Contains(css, "/assets/"+f) {
			t.Errorf("app.css still references unhashed /assets/%s", f)
		}
	}
}

// The stylesheet carries the approved reference's tokens and the
// accessibility media queries (design §8).
func TestCSSHasTokens(t *testing.T) {
	b, err := os.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := strings.ToLower(string(b))
	for _, s := range []string{
		"#000", "#0b0b0b", "#171717", "#262626", "#404040", "#fff", "#a3a3a3", "#525252",
		"#4ade80", "#facc15", "#ff3d6e", "#ff8a3d", "#c2571b", "#4a2108",
		"prefers-reduced-transparency", "prefers-reduced-motion",
	} {
		if !strings.Contains(css, s) {
			t.Errorf("app.css lacks %s", s)
		}
	}
}
