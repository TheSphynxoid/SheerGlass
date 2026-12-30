// Package docs serves and lists the documentation shipped in the binaries
// (the root package's Docs): sheerglassd answers it on its listener, at the
// files' paths in the repository so their relative links work unchanged,
// and `sheerglass docs` fetches it from there, or prints its own. The docs
// hold no secrets, so reading them needs no sign-in. What they say of their
// release, and the list of changes, do: see Handler.
package docs

import (
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"

	sheerglass "github.com/TheSphynxoid/sheerglass"
)

// FS is the shipped documentation.
func FS() fs.FS { return sheerglass.Docs }

// Mounts are the patterns sheerglassd routes to Handler: every shipped
// file's top-level path. A directory mount ends in "/".
var Mounts = []string{
	"/llms.txt",
	"/README.md",
	"/AGENTS.md",
	"/docs/",
	"/internal/spec/testdata/galerie.yaml",
}

// contentType is the Content-Type of a shipped file, by extension.
func contentType(name string) string {
	switch path.Ext(name) {
	case ".md":
		return "text/markdown; charset=utf-8"
	case ".yaml":
		return "text/yaml; charset=utf-8"
	case ".json":
		return "application/json"
	case ".svg":
		return "image/svg+xml"
	}
	return "text/plain; charset=utf-8"
}

// SignInForChanges is how the answer to a stranger on the public address who
// asks for the list of changes begins. The CLI knows a server of SheerGlass by
// it, also one of another release, so it must not change.
const SignInForChanges = "Sign in to read what changed between releases"

// Handler answers GET and HEAD for the shipped files, as a server that runs
// version. A path ending in "/" that names a shipped directory gets a
// markdown list of its files (the docs link runbooks/ that way); anything
// else is 404.
//
// tell says who may know the version; nil is everybody (the private
// address). Anybody else gets the same text under a fingerprint of it, which
// tells no more than the text does, and not the list of changes; and in that
// text every release's name is ReleaseElided (Unreleased): the newest one
// named would be the server's.
func Handler(version string, tell func(*http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		var body []byte
		ctype := contentType(name)
		if strings.HasSuffix(r.URL.Path, "/") {
			b, ok := index(name)
			if !ok {
				http.NotFound(w, r)
				return
			}
			body, ctype = b, contentType(".md")
		} else {
			b, err := fs.ReadFile(FS(), name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			body = b
		}
		told := tell == nil || tell(r)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Vary", "Accept")
		if tell != nil {
			// No cache on the way may give one caller's answer to another.
			w.Header().Set("Cache-Control", "private, no-cache")
			w.Header().Set("Vary", "Accept, Authorization, Cookie")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if name == ChangesPath && !told {
			http.Error(w, SignInForChanges+": in the browser, with sheerglass docs changes, or with your token.", http.StatusUnauthorized)
			return
		}
		if name == ReleasesPath && !told {
			// Its table of releases grows by a row a release.
			http.Error(w, "Sign in to read the list of releases: in the browser, or with your token.", http.StatusUnauthorized)
			return
		}
		if !told {
			body = Unreleased(body)
		}
		if Stamped(name) {
			release := ""
			if told {
				release = version
			}
			body = append([]byte(Stamp(release)), body...)
		}
		// A browser downloads text/markdown instead of showing it: give it
		// the same bytes as plain text. Agents and curl get text/markdown.
		if strings.Contains(r.Header.Get("Accept"), "text/html") && ctype != contentType(".txt") {
			ctype = contentType(".txt")
		}
		w.Header().Set("Content-Type", ctype)
		if r.Method == http.MethodHead {
			return
		}
		w.Write(body)
	})
}

// ReleasesPath is the document that lists every release so far: a stranger
// on the public address doesn't get it.
const ReleasesPath = "docs/releasing.md"

// ReleaseElided stands for a release's name in what a stranger reads.
const ReleaseElided = "vX.Y.Z"

// releaseName is a release's name as the documents write one: v0.19.1,
// v0.20.0-rc.6, or a line of releases (v0.19, v1.0).
var releaseName = regexp.MustCompile(`\bv[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?\b`)

// Unreleased is b with every release's name in it ReleaseElided.
func Unreleased(b []byte) []byte {
	return releaseName.ReplaceAllLiteral(b, []byte(ReleaseElided))
}

// index lists the shipped files directly in dir, as markdown links. Only a
// directory holding files has one (docs/ itself holds only directories and
// files listed in llms.txt, so it gets none).
func index(dir string) ([]byte, bool) {
	ents, err := fs.ReadDir(FS(), dir)
	if err != nil || dir == "docs" {
		return nil, false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", dir)
	n := 0
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		fmt.Fprintf(&b, "- [%s](%s)\n", e.Name(), e.Name())
		n++
	}
	return []byte(b.String()), n > 0
}

// A Doc is a shipped document by a short name, for `sheerglass docs`.
type Doc struct {
	Name, Path, About string
}

// topics are the named documents; runbooks are added by name.
var topics = []Doc{
	{"llms", "llms.txt", "the index for agents: what SheerGlass is and where each doc is"},
	{"agents", "docs/agents.md", "operating guide for agents: rules, workflows and commands"},
	{"changes", ChangesPath, "what is different in each release since v0.15.0, for agents (better: docs changes --since)"},
	{"api", "docs/api.md", "the API contract: errors and their codes, /v1/info, stability"},
	{"openapi", "docs/openapi.json", "every API route, its parameters and its JSON types (OpenAPI 3.1)"},
	{"install", "docs/install.md", "installing, upgrading, rolling back, and every setting"},
	{"releasing", "docs/releasing.md", "versions, tags and what each release brought"},
	{"follow-ups", "docs/follow-ups.md", "known gaps"},
	{"readme", "README.md", "overview and repository layout"},
	{"developing", "AGENTS.md", "build, test and repository rules for agents that change the code"},
	{"example-spec", "docs/example.sheerglass.yaml", "an example sheerglass.yaml (version 2, with lists)"},
	{"example-takeover", "internal/spec/testdata/galerie.yaml", "a larger sheerglass.yaml: builds, a database, a volume and pinned networks"},
	{"spec-schema", "docs/sheerglass.schema.json", "a JSON Schema of sheerglass.yaml, with each key's explanation"},
}

// Topics lists every named document, the runbooks last (each by its file
// name without .md).
func Topics() []Doc {
	out := append([]Doc(nil), topics...)
	runbooks, _ := fs.Glob(FS(), "docs/runbooks/*.md")
	sort.Strings(runbooks)
	for _, p := range runbooks {
		out = append(out, Doc{Name: strings.TrimSuffix(path.Base(p), ".md"), Path: p, About: "runbook"})
	}
	return out
}

// Topic returns the document called name.
func Topic(name string) (Doc, []byte, bool) {
	for _, t := range Topics() {
		if t.Name == name {
			b, err := fs.ReadFile(FS(), t.Path)
			return t, b, err == nil
		}
	}
	return Doc{}, nil, false
}
