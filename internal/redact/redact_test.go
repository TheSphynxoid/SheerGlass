package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestEnvOverlappingValues(t *testing.T) {
	env := map[string]string{"A": "abc", "B": "abcdef", "C": "cde", "D": "", "E": "red"}
	for i := 0; i < 20; i++ { // map order varies
		got := Env("x abcdef y abc z cde w", env, slices.Collect(maps.Keys(env)))
		if want := "x " + Marker + " y " + Marker + " z " + Marker + " w"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	// A value inside the marker is not replaced again.
	if got := Env("a red b", env, slices.Collect(maps.Keys(env))); got != "a "+Marker+" b" {
		t.Errorf("got %q", got)
	}
	for _, v := range []string{"abc", "abcdef", "cde"} {
		if strings.Contains(Env("..."+v+"...", env, slices.Collect(maps.Keys(env))), v) {
			t.Errorf("%q left in", v)
		}
	}
	if got := Env("nothing", nil, nil); got != "nothing" {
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
		if got := Env("abcdefgh", env, slices.Collect(maps.Keys(env))); got != Marker {
			t.Fatalf("got %q, want %q", got, Marker)
		}
		if got := Env("x abcdefgh y bcdefgh z abc", env, slices.Collect(maps.Keys(env))); got != "x "+Marker+" y "+Marker+" z "+Marker {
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

// Go's %q and %+q, and JSON without HTML escaping, write a value that holds
// both an HTML character and a quote in forms neither the plain nor the
// escaped JSON form is in: each is taken out too (root review R1).
func TestSecretsTakesQuotedForms(t *testing.T) {
	const v = `pa&ss"wo<rd1`
	var nohtml bytes.Buffer
	enc := json.NewEncoder(&nohtml)
	enc.SetEscapeHTML(false)
	enc.Encode(map[string]string{"DB": v})
	for _, text := range []string{
		fmt.Sprintf("invalid env %q", "DB="+v),
		fmt.Sprintf("invalid env %+q", "DB="+v+"é"),
		"body " + nohtml.String(),
	} {
		got := Secrets(text, v)
		if !strings.Contains(got, Marker) || strings.Contains(got, "wo<rd1") {
			t.Errorf("%q: the value stays: %q", text, got)
		}
	}
}

// A tool that cuts its text may cut a value: the end of a text that is the
// start of a secret, in any form, of 8 bytes or more, is taken out. A shorter
// one, or one inside the text, is ordinary text.
func TestSecretsTakesACutValue(t *testing.T) {
	const v = `pa&ss"wo<rd1-long-enough`
	for _, text := range []string{
		"invalid env DB=pa&ss\"wo",                  // as it is
		fmt.Sprintf("invalid env %q", "DB="+v)[:24], // Go-quoted, cut
		"invalid env DB=pa&ss\"wo<rd...",            // cut, with an ellipsis
		"invalid env DB=pa&ss\"wo<rd1-lo…\n",        // and a line's end
		"hex " + hex.EncodeToString([]byte(v))[:20], // another form
	} {
		got := Secrets(text, v)
		if !strings.Contains(got, Marker) || strings.Contains(got, "ss\"wo") || strings.Contains(got, `ss\"wo`) || strings.Contains(got, "70615f26") {
			t.Errorf("%q: the cut value stays: %q", text, got)
		}
	}
	for _, text := range []string{
		"code pa&ss\"w",            // 7 bytes
		"pa&ss\"wo then more text", // not at the end
	} {
		if got := Secrets(text, v); got != text {
			t.Errorf("%q changed: %q", text, got)
		}
	}
}

// Every secret value is taken out whatever its length; a plain env value only
// from 4 bytes, since "1" or "on" is ordinary text (root review).
func TestEnvKeepsShortPlainValues(t *testing.T) {
	env := map[string]string{"PORT": "8080", "N": "1", "ON": "on", "PIN": "7"}
	const text = "port 8080 exited with code 1 after 10s, on 7"
	if got, want := Env(text, env, []string{"PIN"}), "port "+Marker+" exited with code 1 after 10s, on "+Marker; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Env("x 1 y", env, []string{"N"}); got != "x "+Marker+" y" {
		t.Errorf("a short secret stays: %q", got)
	}
}

// A Set computes the forms once and takes out what Secrets does.
func TestSetMatchesSecrets(t *testing.T) {
	vals := []string{`s3cr3t-"value"/+é`, "abcdefghijkl", "x"}
	s := New(vals...)
	for _, text := range []string{"plain abcdefghijkl and x", "hex " + hex.EncodeToString([]byte(vals[0])), "cut abcdefghi"} {
		if got, want := s.Text(text), Secrets(text, vals...); got != want {
			t.Errorf("%q: Set gives %q, Secrets %q", text, got, want)
		}
	}
	if !New().Empty() || New("").Text("a") != "a" {
		t.Error("an empty set changes text")
	}
}
