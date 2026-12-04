package release

import (
	"strings"
	"testing"
)

func TestParseSums(t *testing.T) {
	h1, h2 := strings.Repeat("a", 64), strings.Repeat("0", 64)
	in := h1 + "  zeta\n" + h2 + "  alpha.bin\n"
	s, err := ParseSums([]byte(in))
	if err != nil || s["zeta"] != h1 || s["alpha.bin"] != h2 {
		t.Fatalf("parse: %v %v", s, err)
	}
	want := h2 + "  alpha.bin\n" + h1 + "  zeta\n"
	if string(s.Bytes()) != want {
		t.Fatalf("Bytes not sorted: %q", s.Bytes())
	}
	s2, err := ParseSums(s.Bytes())
	if err != nil || string(s2.Bytes()) != want {
		t.Fatal("round trip failed")
	}
	for name, bad := range map[string]string{
		"upper hex":        strings.Repeat("A", 64) + "  x\n",
		"one space":        h1 + " x\n",
		"traversal":        h1 + "  ../x\n",
		"duplicate":        h1 + "  x\n" + h2 + "  x\n",
		"short hash":       "abc  x\n",
		"empty line":       h1 + "  x\n\n",
		"empty":            "",
		"no final newline": h1 + "  x",
	} {
		if _, err := ParseSums([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseManifest(t *testing.T) {
	c := strings.Repeat("a", 40)
	m, err := ParseManifest([]byte(`{"version":"v0.5.0","commit":"` + c + `","schema":14}`))
	if err != nil || m.Version != "v0.5.0" || m.Commit != c || m.Schema != 14 {
		t.Fatalf("good manifest: %v %v", m, err)
	}
	for _, bad := range []string{
		`{"version":"v1.2","commit":"` + c + `","schema":1}`,
		`{"version":"v1.2.3-rc1","commit":"` + c + `","schema":1}`,
		`{"version":"v1.2.3+meta","commit":"` + c + `","schema":1}`,
		`{"version":"v1.2.3","commit":"` + c + `","schema":1,"extra":1}`,
		`{"version":"v1.2.3","commit":"` + c + `","schema":0}`,
		`{"version":"v1.2.3","commit":"` + c + `","schema":-1}`,
		`{"version":"v1.2.3","commit":"","schema":1}`,
		`{"version":"v1.2.3","commit":"` + strings.ToUpper(c) + `","schema":1}`,
		`{"version":"v1.2.3","commit":"` + c + `","schema":1} {}`,
		`{"VERSION":"v1.2.3","commit":"` + c + `","schema":1}`,
		`{"version":"v1.2.4","version":"v1.2.3","commit":"` + c + `","schema":1}`,
		`garbage`,
	} {
		if _, err := ParseManifest([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if !ValidVersion("v10.0.3") {
		t.Error("ValidVersion")
	}
	for _, v := range []string{"", "1.2.3", "v1.2", "v1.2.3.4", "v1.2.x", "v-1.2.3", "v1.2.3\n"} {
		if ValidVersion(v) {
			t.Errorf("ValidVersion(%q)", v)
		}
	}
}
