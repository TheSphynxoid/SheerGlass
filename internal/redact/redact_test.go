package redact

import (
	"strings"
	"testing"
)

func TestEnvOverlappingValues(t *testing.T) {
	env := map[string]string{"A": "abc", "B": "abcdef", "C": "cde", "D": "", "E": "red"}
	for i := 0; i < 20; i++ { // map order varies
		got := Env("x abcdef y abc z cde w", env)
		if want := "x " + Marker + " y " + Marker + " z " + Marker + " w"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	// A value inside the marker is not replaced again.
	if got := Env("a red b", env); got != "a "+Marker+" b" {
		t.Errorf("got %q", got)
	}
	for _, v := range []string{"abc", "abcdef", "cde"} {
		if strings.Contains(Env("..."+v+"...", env), v) {
			t.Errorf("%q left in", v)
		}
	}
	if got := Env("nothing", nil); got != "nothing" {
		t.Errorf("got %q", got)
	}
	if got := Values("abcd", "", "bc", "abc"); got != Marker+"d" {
		t.Errorf("got %q", got)
	}
}

// Values that overlap without one containing the other are removed whole.
func TestValuesOverlapping(t *testing.T) {
	env := map[string]string{"A": "abc", "B": "bcdefgh"}
	for range 20 {
		if got := Env("abcdefgh", env); got != Marker {
			t.Fatalf("got %q, want %q", got, Marker)
		}
		if got := Env("x abcdefgh y bcdefgh z abc", env); got != "x "+Marker+" y "+Marker+" z "+Marker {
			t.Fatalf("got %q", got)
		}
	}
	// Repeated, self-overlapping occurrences.
	if got := Values("aaaa-aa", "aa"); got != Marker+"-"+Marker {
		t.Errorf("got %q", got)
	}
}
