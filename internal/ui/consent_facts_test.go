package ui

import (
	"strings"
	"testing"
)

// assertFactsLarge checks that the destination and the unverified label are
// in bold lede paragraphs above the form's fields.
func assertFactsLarge(t *testing.T, body, dest string) {
	t.Helper()
	fields := strings.Index(body, `name="org"`)
	for _, want := range []string{dest, "named by itself, unverified"} {
		p := `<p class="signin-lede"><b>` + want + `</b></p>`
		i := strings.Index(body, p)
		if i < 0 {
			t.Errorf("the consent page lacks the bold lede %q", want)
		} else if fields < 0 || i > fields {
			t.Errorf("%q is not above the fields", want)
		}
	}
}
