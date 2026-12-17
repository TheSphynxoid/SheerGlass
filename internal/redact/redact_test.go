package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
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

// Every form of a value is taken out: as it is, in hex, URL-encoded,
// JSON-escaped and in base64 at any offset of a longer text.
func TestSecretsTakesEveryForm(t *testing.T) {
	const v = `s3cr3t-"value"/+é`
	texts := []string{
		"plain " + v,
		"hex " + hex.EncodeToString([]byte(v)),
		"HEX " + strings.ToUpper(hex.EncodeToString([]byte(v))),
		"query " + url.QueryEscape(v),
		"path " + url.PathEscape(v),
	}
	j, _ := json.Marshal(v)
	texts = append(texts, "json "+string(j))
	for k := range 4 {
		texts = append(texts, "b64 "+base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{'x'}, k), v...)))
		texts = append(texts, "b64url "+base64.URLEncoding.EncodeToString(append(bytes.Repeat([]byte{'x'}, k), v...)))
	}
	for _, text := range texts {
		got := Secrets(text, v)
		for _, f := range Forms(v) {
			if strings.Contains(got, f.Text) {
				t.Errorf("%q: %s is left in %q", text, f.Name, got)
			}
		}
		if !strings.Contains(got, Marker) {
			t.Errorf("%q: nothing taken out: %q", text, got)
		}
	}
	if got := Secrets("nothing here", v, ""); got != "nothing here" {
		t.Errorf("changed a text without the value: %q", got)
	}
}
