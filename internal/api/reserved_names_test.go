package api

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/identity"
)

// TestFixedActorsReserved: no account can take the name of an actor the
// audit log writes itself (the box, anonymous steps, the system, the
// owner), or its entries could not be told apart. A new fixed actor
// written as a string in this package fails here until it is reserved.
func TestFixedActorsReserved(t *testing.T) {
	for _, n := range []string{"box", "anonymous", "system", "owner"} {
		if err := checkAccountName(n); err == nil {
			t.Errorf("the account name %q can be registered", n)
		}
	}
	literal := regexp.MustCompile(`Actor:\s*"([^"]*)"|const actor[A-Za-z]*\s*=\s*"([^"]*)"|const Actor[A-Za-z]*\s*=\s*"([^"]*)"`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range literal.FindAllStringSubmatch(string(b), -1) {
			name := m[1] + m[2] + m[3]
			// A name no account can take (node:<id>) needs no entry.
			if identity.ValidSlug(name) && !slices.Contains(reservedNames, name) {
				t.Errorf("%s: the fixed actor %q is not in reservedNames", f, name)
			}
		}
	}
}
