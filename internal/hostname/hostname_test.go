package hostname

import (
	"strings"
	"testing"
)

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

func TestValid(t *testing.T) {
	for h, want := range map[string]bool{
		"perline.example.net":             true,
		"a.b":                             true,
		"x-1.example.net":                 true,
		"":                                false,
		"localhost":                       false,
		"*.example.net":                   false,
		"*":                               false,
		"a.*.example.net":                 false,
		"{http.request.host}":             false,
		"{http.request.host}.example.net": false,
		"app.{x}.example.net":             false,
		"Perline.example.net":             false, // not canonical
		"perline.example.net.":            false,
		"-a.example.net":                  false,
		"a_b.example.net":                 false,
		"a b.example.net":                 false,
		strings.Repeat("a.", 127) + "net": false, // 257 bytes
	} {
		if got := Valid(h); got != want {
			t.Errorf("Valid(%q) = %v, want %v", h, got, want)
		}
	}
}
