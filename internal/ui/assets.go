// Package ui is the server-rendered web UI.
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"
)

// The embedded assets. VENDORED.md and the app.css stamp stay out: they
// are records for the repository, not files a browser needs.
//
//go:embed assets/app.css assets/app.js assets/vendor assets/fonts assets/brand
var assetFS embed.FS

const assetPrefix = "/assets/"

type asset struct {
	body  []byte
	ctype string
	etag  string
}

// Assets serves the embedded UI assets under content-hashed names.
type Assets struct {
	paths  map[string]string // "vendor/htmx.min.js" -> "/assets/vendor/htmx.min.<hash>.js"
	served map[string]*asset // hashed URL path -> asset
}

var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".woff2": "font/woff2",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".txt":   "text/plain; charset=utf-8",
}

// LoadAssets reads the embedded assets and names each one by its content
// hash. Stylesheets that name another asset by its plain path
// ("/assets/fonts/x.woff2") are rewritten to the hashed path before they are
// hashed themselves, so a changed font also renames the stylesheet.
func LoadAssets() (*Assets, error) {
	a := &Assets{paths: map[string]string{}, served: map[string]*asset{}}
	files := map[string][]byte{}
	err := fs.WalkDir(assetFS, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := assetFS.ReadFile(p)
		files[strings.TrimPrefix(p, "assets/")] = b
		return err
	})
	if err != nil {
		return nil, err
	}
	if _, ok := files["app.css"]; !ok {
		return nil, fmt.Errorf("ui: app.css is not embedded; run sh build.sh gen")
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	// Everything but CSS first, so CSS can refer to the hashed names.
	for _, css := range []bool{false, true} {
		for _, n := range names {
			if (path.Ext(n) == ".css") != css {
				continue
			}
			b := files[n]
			if css {
				for _, other := range names {
					if p, ok := a.paths[other]; ok {
						b = bytes.ReplaceAll(b, []byte(assetPrefix+other), []byte(p))
					}
				}
			}
			a.add(n, b)
		}
	}
	return a, nil
}

func (a *Assets) add(name string, body []byte) {
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	dir, base := path.Split(name)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	p := assetPrefix + dir + stem + "." + h[:10] + ext
	ctype, ok := contentTypes[ext]
	if !ok {
		ctype = "application/octet-stream"
	}
	a.paths[name] = p
	a.served[p] = &asset{body: body, ctype: ctype, etag: `"` + h + `"`}
}

// Path returns the hashed URL of an asset named relative to the assets
// directory ("app.css", "vendor/htmx.min.js"). An unknown name is a
// programming error and panics, so a typo fails the first render test.
func (a *Assets) Path(name string) string {
	p, ok := a.paths[name]
	if !ok {
		panic("ui: unknown asset " + name)
	}
	return p
}

// Handler serves assets by hashed name only, cached for a year as
// immutable. Any other path under /assets/ is 404.
func (a *Assets) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := a.served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("Content-Type", f.ctype)
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("ETag", f.etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.body))
	})
}
