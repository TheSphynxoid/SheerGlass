package spec

import (
	"strings"
	"testing"
)

// maxErrorText bounds the error of any spec, whatever its size: an answer and
// an audit entry carry it.
const maxErrorText = maxProblems*(maxQuoted+300) + 100

// A key given twice stops the parse at once, with an error of its own size,
// however often it repeats.
func TestParseStopsAtTheFirstRepeatedKey(t *testing.T) {
	for _, in := range []string{
		strings.Repeat("name: shop\n", 20000),
		"name: shop\nservices:\n  web:\n    image: a\n    image: b\n",
		"name: shop\nservices:\n  web:\n" + strings.Repeat("    image: "+strings.Repeat("x", 1000)+"\n", 2000),
		"name: shop\n" + strings.Repeat("? "+strings.Repeat("k", 5000)+"\n: 1\n", 50),
	} {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), "given twice") {
			t.Errorf("Parse(%.40q...) = %v, want a repeated key", in, err)
			continue
		}
		if n := len(err.Error()); n > 300 {
			t.Errorf("Parse(%.40q...): an error of %d bytes", in, n)
		}
	}
	if _, err := Parse([]byte("name: shop\nservices:\n  web: {image: a}\n  api: {image: b}\n")); err != nil {
		t.Errorf("keys that differ: %v", err)
	}
}

// Validate names a bounded number of problems, each quoting a bounded part
// of what the spec holds.
func TestValidateErrorIsBounded(t *testing.T) {
	long := strings.Repeat("s", 200000)
	var b strings.Builder
	b.WriteString("name: shop\nservices:\n  ? " + long + "\n  :\n    image: a\n    depends_on:\n")
	for i := range 3000 {
		b.WriteString("      - missing" + strings.Repeat("x", i%50) + "\n")
	}
	b.WriteString("    secrets:\n")
	for range 3000 {
		b.WriteString("      - bad-" + strings.Repeat("y", 100) + "\n")
	}
	a, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	err = a.Validate(nil)
	if err == nil {
		t.Fatal("a spec with thousands of problems validates")
	}
	if n := len(err.Error()); n > maxErrorText {
		t.Errorf("Validate: an error of %d bytes", n)
	}
	if !strings.Contains(err.Error(), "more") {
		t.Errorf("Validate doesn't say that it names some problems only: %.300s", err)
	}
}
