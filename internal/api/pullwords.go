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
	// As the intake: a longer text has no reason SheerGlass can tell, and
	// is not read.
	if len(text) > maxReasonText {
		return "pull image " + image + ": " + words
	}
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
	"rate limit":            "too many requests",
	"login refused":         "unauthorized",
	"image missing":         "manifest unknown",
	"image name not valid":  "invalid reference format",
	"wrong processor":       "no matching manifest for this node's platform",
	"registry not trusted":  "x509: certificate is not valid here",
	"registry unreachable":  "connection refused",
	"registry fault":        "503 service unavailable",
	"pull timed out":        "context deadline exceeded",
	"registry login file":   "registry auth file cannot be read",
	"no space":              "no space left on device",
	"disk quota":            "disk quota exceeded",
	"read-only":             "read-only file system",
	"permission denied":     "permission denied",
	"out of memory":         "cannot allocate memory",
	"image not on the node": "no such image",
	"engine not answering":  "cannot connect to the docker daemon",
	"cancelled":             "context canceled",
}

// notOfAPull is the reasons whose words a pull's text can hold but that no
// pull gives, by name, with why: PullWords words none of them, and so says
// it does not know (TestPullWordsKeepTheReason walks every reason).
var notOfAPull = map[string]string{
	"command cannot run here":      "a container's command, run after the pull",
	"port in use":                  "a container's ports, bound after the pull",
	"port address not on the node": "a container's ports, bound after the pull",
	"port not allowed":             "a container's ports, bound after the pull",
	"port cannot be used":          "a container's ports, bound after the pull",
	"address ranges":               "a network's range, made by the apply",
	"command missing":              "a container's command, run after the pull",
	"command not executable":       "a container's command, run after the pull",
	"mount source missing":         "a container's mounts, made after the pull",
	"mount of two kinds":           "a container's mounts, made after the pull",
	"mount not allowed":            "a container's mounts, made after the pull",
	"device missing":               "a container's devices, given at its start",
	"network missing":              "a container's networks, joined at its start",
	"volume missing":               "a volume's directory, made by the apply",
	"container missing":            "a container, which a pull does not touch",
	"removal under way":            "a container's removal, which a pull does not make",
	"timed out":                    "a pull's reads as pull timed out",
}
