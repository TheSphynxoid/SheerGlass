package release

import "testing"

func TestDefaultRootKeys(t *testing.T) {
	if DefaultRepo != "TheSphynxoid/SheerGlass" {
		t.Fatalf("DefaultRepo = %q", DefaultRepo)
	}
	keys := DefaultRootKeys()
	if len(keys) == 0 {
		t.Fatal("no default root key: rootkeys.txt must hold at least one (docs/releasing.md)")
	}
	for _, k := range keys {
		if len(k) != 32 {
			t.Fatalf("bad key length %d", len(k))
		}
	}
}
