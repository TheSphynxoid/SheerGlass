package api

import (
	"strings"
	"testing"
)

// PullWords puts a pull's error in words that read as the same reason, and
// keeps nothing of it: every sample of a reason it words, with a secret in
// it, comes out as that reason, without the secret or any other word of the
// sample.
func TestPullWordsKeepTheReason(t *testing.T) {
	const image = "registry.example.net/shop:2"
	const secret = "hunter2-registry-password"
	for name := range pullCauseWords {
		samples := reasonSamples[name]
		if len(samples) == 0 {
			t.Errorf("%s: no sample", name)
		}
		for _, sample := range samples {
			text := sample + " " + secret
			got := PullWords(text, image)
			if strings.Contains(got, secret) || !strings.HasPrefix(got, "pull image "+image+": ") {
				t.Errorf("%s: %q", name, got)
			}
			if r, ok := findReason(plainText(got, imageForms(image))); !ok || r.name != name {
				t.Errorf("%s: %q reads as %q", name, got, r.name)
			}
			if got != "pull image "+image+": "+pullCauseWords[name] {
				t.Errorf("%s: %q keeps more than its words", name, got)
			}
		}
	}
	got := PullWords("Error response from daemon: something new "+secret, image)
	if r, ok := findReason(plainText(got, imageForms(image))); !ok || r.name != "pull not recognised" || strings.Contains(got, secret) {
		t.Errorf("an unknown reason: %q", got)
	}
}
