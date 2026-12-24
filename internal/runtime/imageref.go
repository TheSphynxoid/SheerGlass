package runtime

import (
	"strings"

	"github.com/distribution/reference"
)

// ImageRef is an image reference split into forms that compare equal
// however it was spelled ("nginx", "docker.io/library/nginx:latest"). Tag
// is "<repository>:<tag>" ("latest" when ref gives neither tag nor digest)
// and Digest "<repository>@<digest>"; each is "" when ref has none. Repo is
// the repository. A ref that does not parse has Tag set to itself and no
// Repo, so it equals only its own spelling.
type ImageRef struct{ Repo, Tag, Digest string }

// RepoDigest is the registry's digest ("sha256:...") of the image ref names,
// from digests, an image's repo digests ("<repository>@<digest>"): the one
// of ref's repository, or ref's own when it names one. "" when none is (an
// image built on the node, or one whose digest the engine does not list).
func RepoDigest(ref string, digests []string) string {
	r := ParseImageRef(ref)
	if r.Digest != "" {
		_, d, _ := strings.Cut(r.Digest, "@")
		return d
	}
	if r.Repo == "" {
		return ""
	}
	for _, d := range digests {
		if p := ParseImageRef(d); p.Repo == r.Repo && p.Digest != "" {
			_, out, _ := strings.Cut(p.Digest, "@")
			return out
		}
	}
	return ""
}

// ParseImageRef splits ref.
func ParseImageRef(ref string) ImageRef {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return ImageRef{Tag: ref}
	}
	named = reference.TagNameOnly(named)
	r := ImageRef{Repo: named.Name()}
	if t, ok := named.(reference.Tagged); ok {
		r.Tag = r.Repo + ":" + t.Tag()
	}
	if d, ok := named.(reference.Digested); ok {
		r.Digest = r.Repo + "@" + d.Digest().String()
	}
	return r
}
