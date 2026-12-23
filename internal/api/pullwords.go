package api

// PullWords is text, the error of a pull of image (or of a registry's check
// of it) as Docker or the registry gave it, in SheerGlass's own words: "pull
// image <image>: " and fixed words that the intake reads as the same reason
// (dockerReasons), or, for none it knows, pullUnrecognised. Nothing of text
// is kept: the node keeps and sends these words alone, however long and
// however often a held app is reported with them, so no value or login
// that text may quote outlives the moment it was read.
func PullWords(text, image string) string {
	words := pullUnrecognised
	if r, ok := findReason(plainText(text, imageForms(image))); ok {
		if w, ok := pullCauseWords[r.name]; ok {
			words = w
		}
	}
	return "pull image " + image + ": " + words
}

// pullUnrecognised is PullWords' words for a reason SheerGlass does not
// know ("pull not recognised").
const pullUnrecognised = "the pull failed for a reason that the node does not keep"

// pullCauseWords is, by reason, words of SheerGlass's own that the reason's
// rule matches (TestPullWordsKeepTheReason).
var pullCauseWords = map[string]string{
	"rate limit":           "too many requests",
	"login refused":        "unauthorized",
	"image missing":        "manifest unknown",
	"image name not valid": "invalid reference format",
	"wrong processor":      "no matching manifest for this node's platform",
	"registry not trusted": "x509: certificate is not valid here",
	"registry unreachable": "connection refused",
	"registry fault":       "503 service unavailable",
	"pull timed out":       "context deadline exceeded",
	"registry login file":  "registry auth file cannot be read",
	"no space":             "no space left on device",
}
