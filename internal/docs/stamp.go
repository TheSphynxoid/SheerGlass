package docs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// ChangesPath is the list of changes.
const ChangesPath = "docs/changes.md"

// stamped are the documents that begin with the release they are for.
var stamped = []string{"llms.txt", "docs/agents.md", "docs/api.md", ChangesPath}

// Stamped reports whether the document at path begins with its release.
func Stamped(path string) bool { return slices.Contains(stamped, path) }

// unprinted are the files the fingerprint leaves out: they tell nobody how to
// operate SheerGlass, or (the list of changes) are not for everybody.
var unprinted = []string{ChangesPath, "README.md", "AGENTS.md", "LICENSE", "NOTICE", "docs/releasing.md", "docs/brand/banner.svg"}

// Fingerprint names the text of the operating documents: the same text has
// the same fingerprint, in whatever release. Everybody may have it, so it is
// made only of files that everybody can read, and never of the version.
var Fingerprint = sync.OnceValue(func() string { return fingerprint(FS()) })

func fingerprint(fsys fs.FS) string {
	h := sha256.New()
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || slices.Contains(unprinted, p) {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		fmt.Fprintf(h, "%s %d\n", p, len(b))
		h.Write(b)
		return err
	})
	if err != nil {
		panic(err) // the files are in the program
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// stampRe reads what Stamp writes. Programs of other releases read it too:
// keep its form.
var stampRe = regexp.MustCompile(`^> (?:For SheerGlass ([0-9A-Za-z.+-]{1,64}?)(?:, a development build)?\. )?Fingerprint of the documents: ([0-9a-f]{12})\.`)

// Stamp is the first line of a stamped document (and an empty one) for
// release version; "" is for a reader who may not know the version.
func Stamp(version string) string {
	print := "Fingerprint of the documents: " + Fingerprint() + "."
	switch {
	case version == "":
		return "> " + print + " Sign in to see which release they are for.\n\n"
	case !release.ValidVersion(version):
		version += ", a development build"
	}
	return "> For SheerGlass " + version + ". " + print + " What changed, by release: `sheerglass docs changes`.\n\n"
}

// ReadStamp reads a document's first line: the version ("" if it names none)
// and the fingerprint. ok is false for a document without one, as servers
// before v0.19.0 send them.
func ReadStamp(doc []byte) (version, fingerprint string, ok bool) {
	m := stampRe.FindSubmatch(doc[:min(len(doc), 512)])
	if m == nil {
		return "", "", false
	}
	return string(m[1]), string(m[2]), true
}

// A Release is one entry of the list of changes.
type Release struct {
	Version string `json:"version"`
	Changes string `json:"changes"`
}

var releaseRe = regexp.MustCompile(`(?m)^## (v\d+\.\d+\.\d+)$`)

// Changes reads the list of changes, newest release first. Programs of other
// releases read the list too: keep "## vX.Y.Z" as the start of each entry.
func Changes(doc []byte) []Release {
	s := string(doc)
	var out []Release
	at := releaseRe.FindAllStringSubmatchIndex(s, -1)
	for i, m := range at {
		end := len(s)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		out = append(out, Release{Version: s[m[2]:m[3]], Changes: strings.TrimSpace(s[m[1]:end])})
	}
	slices.SortStableFunc(out, func(a, b Release) int { return semver.Compare(b.Version, a.Version) })
	return out
}
