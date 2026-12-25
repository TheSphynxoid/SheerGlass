package resolve

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A value a node would refuse for its whole assignment is refused here,
// wherever it comes from (a secret, a dashboard override, the platform),
// naming the variable and where its value comes from, never the value.
func TestResolveRefusesAValueANodeRefuses(t *testing.T) {
	long := strings.Repeat("v", spec.MaxEnvEntry)
	for name, c := range map[string]struct {
		edit func(*Input)
		want []string
	}{
		"a secret with a NUL byte": {func(in *Input) {
			in.Vault = fakeVault{"default/galerie/SESSION_SECRET": "abc\x00def"}
		}, []string{"SESSION_SECRET", "NUL", "secret"}},
		"an override with a NUL byte": {func(in *Input) {
			in.Overrides = []store.Override{{Path: "api.env.EXTRA", Value: "x\x00y"}}
		}, []string{"EXTRA", "NUL"}},
		"a platform value with a NUL byte": {func(in *Input) {
			in.PlatformEnv = func(string, store.Node) map[string]string { return map[string]string{"SG_X": "\x00"} }
		}, []string{"SG_X", "NUL"}},
		"a secret too long": {func(in *Input) {
			in.Vault = fakeVault{"default/galerie/SESSION_SECRET": long}
		}, []string{"SESSION_SECRET", "longer than"}},
		"an override too long": {func(in *Input) {
			in.Overrides = []store.Override{{Path: "api.env.EXTRA", Value: long}}
		}, []string{"EXTRA", "longer than"}},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t)
			c.edit(&in)
			_, _, err := Resolve(context.Background(), in)
			if err == nil {
				t.Fatal("resolved")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not name %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "abc") || strings.Contains(err.Error(), "vvvv") {
				t.Errorf("error %q carries the value", err)
			}
		})
	}
}

// The longest variable a container's environment takes seals to a value a
// node opens: what resolve lets through never stops a node's assignment
// from being opened.
func TestLongestEnvSealsToWhatANodeOpens(t *testing.T) {
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	container := "sg-" + strings.Repeat("o", 31) + "-" + strings.Repeat("a", 31) + "-" + strings.Repeat("s", 31) + "-next"
	name := strings.Repeat("N", 128)
	value := strings.Repeat("v", spec.MaxEnvEntry-len(name)-2)
	sv, err := seal.Seal(k.Public, container, name, value)
	if err != nil {
		t.Fatal(err)
	}
	ring := &seal.KeyRing{Current: k}
	if got, err := ring.Open(container, name, sv); err != nil || got != value {
		t.Fatalf("a node opens the longest value: %v", err)
	}
}
