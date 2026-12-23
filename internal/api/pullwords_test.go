package api

import (
	"strings"
	"testing"
)

// PullWords puts a pull's error in words that read as the same reason, and
// keeps nothing of it: every sample of a reason it words, with a secret in
// it, comes out as that reason, without the secret or any other word of the
// sample. Every reason of the intake that a pull's text can hold is worded,
// or listed in notOfAPull with why; a text longer than the intake reads is
// not.
func TestPullWordsKeepTheReason(t *testing.T) {
	const image = "registry.example.net/shop:2"
	const secret = "hunter2-registry-password"
	for _, r := range dockerReasons {
		// The exact reasons are SheerGlass's own sentences, which no text
		// of Docker's or a registry's holds; but "cancelled", which is
		// Go's ("context canceled").
		if r.strength == isStep || (r.strength == isExact && r.name != "cancelled") {
			continue
		}
		for _, sample := range reasonSamples[r.name] {
			got, ok := findReason(plainText("pull image "+image+": "+sample, imageForms(image)))
			if !ok || got.name != r.name {
				continue
			}
			_, worded := pullCauseWords[r.name]
			_, notPull := notOfAPull[r.name]
			if !worded && !notPull && !ownPullWords[r.name] {
				t.Errorf("%s: a pull's text can hold it, and PullWords words it not", r.name)
			}
			break
		}
	}
	for name := range notOfAPull {
		if _, worded := pullCauseWords[name]; worded {
			t.Errorf("%s: worded and listed as no pull's", name)
		}
	}
	long := "manifest unknown " + strings.Repeat("x", maxReasonText)
	if got := PullWords(long, image); got != "pull image "+image+": "+pullUnrecognised {
		t.Errorf("a text past what the intake reads: %q", got)
	}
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

// ownPullWords is the reasons whose words are SheerGlass's own already: the
// driver keeps them as they are (runtime/docker's jobWords), never through
// PullWords.
var ownPullWords = map[string]bool{
	"pull given up": true, "registry check given up": true, "pull given up earlier": true,
	"pull not recognised": true, "registry not reached": true, "image not open to the organisation": true,
	"image access not checked": true,
}
