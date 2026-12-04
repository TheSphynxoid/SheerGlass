package identity

import (
	"regexp"
	"strings"
	"testing"
)

func TestValidSlug(t *testing.T) {
	for _, s := range []string{"acme", "a-b", "a", strings.Repeat("a", 31)} {
		if !ValidSlug(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	for _, s := range []string{"A", "1a", "-a", "", "a_b", "a\n", strings.Repeat("a", 32)} {
		if ValidSlug(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestNewPrefix(t *testing.T) {
	re := regexp.MustCompile(`^[a-z0-9]{6}$`)
	for i := 0; i < 1000; i++ {
		p, err := NewPrefix()
		if err != nil || !re.MatchString(p) {
			t.Fatalf("prefix %q err=%v", p, err)
		}
	}
}
