package release

import (
	"crypto/ed25519"
	_ "embed"
	"strings"
)

// DefaultRepo is the GitHub repository releases are fetched from unless the
// box's release.yaml names another.
const DefaultRepo = "TheSphynxoid/SheerGlass"

//go:embed rootkeys.txt
var rootKeysText []byte

// DefaultRootKeys returns the root public keys built into this binary. It
// panics if rootkeys.txt holds an invalid key; it is empty until the key
// ceremony has filled the file.
func DefaultRootKeys() []ed25519.PublicKey {
	hasKey := false
	for _, line := range strings.Split(string(rootKeysText), "\n") {
		if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
			hasKey = true
		}
	}
	if !hasKey {
		return nil
	}
	keys, err := ParsePublicKeys(rootKeysText)
	if err != nil {
		panic("release: embedded rootkeys.txt is invalid: " + err.Error())
	}
	return keys
}
