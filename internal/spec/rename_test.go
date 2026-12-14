package spec

import (
	"strings"
	"testing"
)

func TestSetNameKeepsTheRest(t *testing.T) {
	cases := []struct{ name, in, to, want string }{
		{"brief", "# top\nname: galerie # codename\nservices:\n  web: {}\n", "perline",
			"# top\nname: perline # codename\nservices:\n  web: {}\n"},
		{"not first", "services:\n  web:\n    image: example.net/web:1\n    env:\n      name: galerie\nname: galerie\n", "perline",
			"services:\n  web:\n    image: example.net/web:1\n    env:\n      name: galerie\nname: perline\n"},
		{"double quoted", "name: \"galerie\"   # x\nservices: {}\n", "perline", "name: \"perline\"   # x\nservices: {}\n"},
		{"single quoted", "name: 'galerie'\n", "it's", "name: 'it''s'\n"},
		{"flow", "{name: galerie, services: {web: {}}}\n", "perline", "{name: perline, services: {web: {}}}\n"},
		{"crlf", "name: galerie\r\nservices: {}\r\n", "perline", "name: perline\r\nservices: {}\r\n"},
		{"unicode before", "# café\nname:   galerie\n", "perline", "# café\nname:   perline\n"},
		{"needs quoting", "name: galerie\n", "true", "name: \"true\"\n"},
		{"shorter", "name: galerie-long\nx: 1\n", "d", "name: d\nx: 1\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := SetName([]byte(c.in), c.to)
			if err != nil {
				t.Fatalf("SetName: %v", err)
			}
			if string(got) != c.want {
				t.Fatalf("SetName =\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

func TestSetNameRefusals(t *testing.T) {
	for _, c := range []struct{ name, in, to string }{
		{"no name", "services:\n  web: {}\n", "perline"},
		{"nested name only", "services:\n  name: galerie\n", "perline"},
		{"not a mapping", "- name: galerie\n", "perline"},
		{"empty name", "name:\nservices: {}\n", "perline"},
		{"name not a string", "name: 12\n", "perline"},
		{"name a mapping", "name: {a: b}\n", "perline"},
		{"block scalar", "name: |\n  galerie\n", "perline"},
		{"twice", "name: a\nname: b\n", "perline"},
		{"anchored", "name: &n galerie\nx: *n\n", "perline"},
		{"bad yaml", "name: [\n", "perline"},
		{"empty new", "name: galerie\n", ""},
		{"new on two lines", "name: galerie\n", "per\nline"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := SetName([]byte(c.in), c.to)
			if err == nil {
				t.Fatalf("SetName(%q, %q) = %q, want an error", c.in, c.to, got)
			}
			if got != nil {
				t.Fatalf("SetName returned %q with its error", got)
			}
		})
	}
}

// The rewritten spec parses, with the new name and everything else as it was.
func TestSetNameParses(t *testing.T) {
	in := "name: galerie\nservices:\n  web:\n    image: example.net/web:1\n    env:\n      A: \"1\"\n"
	out, err := SetName([]byte(in), "perline")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "perline" || a.Services["web"].Image != "example.net/web:1" || a.Services["web"].Env["A"] != "1" {
		t.Fatalf("parsed %+v", a)
	}
	if strings.Count(string(out), "galerie") != 0 {
		t.Fatalf("old name left: %q", out)
	}
}

// A rename keeps the spec's version: key as it was, before or after the
// name, and a spec without one still reads as version 1.
func TestSetNameKeepsTheVersion(t *testing.T) {
	for _, in := range []string{
		"version: 1\nname: galerie\nservices:\n  web:\n    image: example.net/web:1\n",
		"name: galerie # the app\nversion: 1\nservices:\n  web:\n    image: example.net/web:1\n",
		"name: galerie\nservices:\n  web:\n    image: example.net/web:1\n",
	} {
		out, err := SetName([]byte(in), "perline")
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if want := strings.Replace(in, "galerie", "perline", 1); string(out) != want {
			t.Errorf("SetName(%q) = %q, want %q", in, out, want)
		}
		a, err := Parse(out)
		if err != nil {
			t.Fatalf("%q: %v", out, err)
		}
		if wantV := strings.Contains(in, "version: 1"); (a.Version == 1) != wantV || (!wantV && a.Version != 0) {
			t.Errorf("%q: version %d", out, a.Version)
		}
	}
}
