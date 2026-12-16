package spec

import (
	"regexp"
	"strings"

	"github.com/distribution/reference"
)

// maxImage is the longest image reference there is: a name of 255
// characters, a tag of 128 and a digest, and some room.
const maxImage = 512

// imageDigest is the form of a digest. Docker checks its length.
var imageDigest = regexp.MustCompile(`^sha(256|512):[0-9A-Za-z]+$`)

// IsImage reports whether s has the form of an image reference, as Docker
// reads one: [registry[:port]/]name[:tag][@digest]. It isn't part of
// Validate, as a spec stored before this was asked for may hold another.
func IsImage(s string) bool {
	if len(s) > maxImage {
		return false
	}
	name, digest, pinned := strings.Cut(s, "@")
	if pinned && !imageDigest.MatchString(digest) {
		return false
	}
	_, err := reference.ParseNormalizedNamed(name)
	return err == nil
}
