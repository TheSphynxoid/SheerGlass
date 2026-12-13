package hostname

import "testing"

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"perline.example.net":  "perline.example.net",
		"Perline.Example.NET":  "perline.example.net",
		"perline.example.net.": "perline.example.net",
		"PERLINE.example.net.": "perline.example.net",
		"":                     "",
	} {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}
