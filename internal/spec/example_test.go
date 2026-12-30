package spec

import (
	"os"
	"testing"
)

// The example `sheerglass docs example-spec` prints is a valid version 2
// spec with a list of each common kind.
func TestExampleSpecIsValidV2(t *testing.T) {
	b, err := os.ReadFile("../../docs/example.sheerglass.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(nil); err != nil {
		t.Fatal(err)
	}
	if a.Version != 2 || a.Services["admin"].Expose.Allow == nil || a.Services["api"].Expose.Allow[0].Token == "" {
		t.Errorf("the example: version %d, lists %+v", a.Version, a.Services)
	}
}
