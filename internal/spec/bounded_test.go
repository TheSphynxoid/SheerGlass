package spec

import (
	"fmt"
	"strings"
	"testing"
)

// maxErrorText bounds the error of any spec, whatever its size: an answer and
// an audit entry carry it.
const maxErrorText = maxProblems*(maxQuoted+300) + 100

// A key given twice stops the parse at once, with an error of its own size,
// however often it repeats.
func TestParseStopsAtTheFirstRepeatedKey(t *testing.T) {
	for _, in := range []string{
		strings.Repeat("name: shop\n", 20000),
		"name: shop\nservices:\n  web:\n    image: a\n    image: b\n",
		"name: shop\nservices:\n  web:\n" + strings.Repeat("    image: "+strings.Repeat("x", 1000)+"\n", 2000),
		"name: shop\n" + strings.Repeat("? "+strings.Repeat("k", 5000)+"\n: 1\n", 50),
	} {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), "given twice") {
			t.Errorf("Parse(%.40q...) = %v, want a repeated key", in, err)
			continue
		}
		if n := len(err.Error()); n > 300 {
			t.Errorf("Parse(%.40q...): an error of %d bytes", in, n)
		}
	}
	if _, err := Parse([]byte("name: shop\nservices:\n  web: {image: a}\n  api: {image: b}\n")); err != nil {
		t.Errorf("keys that differ: %v", err)
	}
}

// A key is a plain scalar: a list, a mapping or an alias as a key is refused
// at once, with an error of its own size, however many such keys there are.
func TestParseRefusesKeysThatAreNotNames(t *testing.T) {
	for what, in := range map[string]string{
		"lists":     "name: shop\nservices:\n" + strings.Repeat("  ? []\n  : {}\n", 1500),
		"mappings":  "name: shop\nservices:\n" + strings.Repeat("  ? {a: 1}\n  : {}\n", 1500),
		"flow":      "name: shop\nservices:\n  [web]: {image: a}\n",
		"an alias":  "name: &n shop\nservices:\n  *n : {image: a}\n",
		"in a list": "name: shop\nservices:\n  web:\n    image: a\n    secrets:\n      - {? [x] : 1}\n",
	} {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), "a key must be a plain name") {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if n := len(err.Error()); n > 300 {
			t.Errorf("%s: an error of %d bytes", what, n)
		}
	}
}

// What yaml.v3 does with a spec's keys grows with the square of a mapping's
// size, and again with every alias that repeats it: past what a spec of its
// size may hold, Parse refuses it before yaml.v3 reads it. A spec as large
// as anybody writes parses.
func TestParseWorkIsBoundedBySize(t *testing.T) {
	env := func(n int) string {
		var b strings.Builder
		b.WriteString("name: shop\nservices:\n  web:\n    image: nginx\n    env:\n")
		for i := range n {
			fmt.Fprintf(&b, "      K%07d: v\n", i)
		}
		return b.String()
	}
	anchor := func(keys, aliases int) string {
		var b strings.Builder
		b.WriteString("name: shop\nservices:\n  s:\n    image: nginx\n    env: &e\n")
		for i := range keys {
			fmt.Fprintf(&b, "      K%05d: v\n", i)
		}
		for i := range aliases {
			fmt.Fprintf(&b, "  s%d: {image: nginx, env: *e}\n", i)
		}
		return b.String()
	}
	if _, err := Parse([]byte(anchor(100, 20))); err != nil {
		t.Errorf("100 keys repeated through 20 aliases: %.200v", err)
	}
	for what, in := range map[string]string{
		"one mapping of 50000 keys":              env(50000),
		"1000 keys repeated through 300 aliases": anchor(1000, 300),
	} {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), "more keys than") {
			t.Errorf("%s: %.200v", what, err)
		}
	}
	if _, err := Parse([]byte(env(8000))); err != nil {
		t.Errorf("8000 env variables: %.200v", err)
	}
	// An allow list is a list of small mappings: a long one parses and
	// validates in time linear in its size, and one repeated through
	// aliases past what the file's size may hold is refused.
	allow := func(entries, aliases int) string {
		var b strings.Builder
		b.WriteString("version: 2\nname: shop\nservices:\n  web:\n    image: nginx\n    expose:\n      port: 80\n      domain: web.example.net\n      allow: &a\n")
		for i := range entries {
			fmt.Fprintf(&b, "        - {ips: [10.%d.%d.0/24], token: T%d}\n", i/256%256, i%256, i)
		}
		for i := range aliases {
			fmt.Fprintf(&b, "  s%d: {image: nginx, expose: {port: 80, domain: s%d.example.net, allow: *a}}\n", i, i)
		}
		return b.String()
	}
	a, err := Parse([]byte(allow(20000, 0)))
	if err != nil {
		t.Fatalf("an allow of 20000 entries: %.200v", err)
	}
	if err := a.Validate(nil); err == nil || len(err.Error()) > maxErrorText {
		t.Errorf("an allow of 20000 entries: %.300v", err)
	}
	if _, err := Parse([]byte(allow(1000, 3000))); err == nil || !strings.Contains(err.Error(), "more keys than") {
		t.Errorf("an allow of 1000 entries repeated through 3000 aliases: %.200v", err)
	}
	// Empty entries and conditions, read again at every alias of the list
	// within what the file's size may hold: one bounded refusal.
	var e strings.Builder
	e.WriteString("version: 2\nname: shop\nservices:\n  web:\n    image: nginx\n    expose:\n      port: 80\n      domain: web.example.net\n      allow: &a\n")
	for i := range 1000 {
		fmt.Fprintf(&e, "        - ~\n        - {ips: [10.%d.%d.0/24, ~], token: }\n", i/256%256, i%256)
	}
	for i := range 30 {
		fmt.Fprintf(&e, "  s%d: {image: nginx, expose: {port: 80, domain: s%d.example.net, allow: *a}}\n", i, i)
	}
	_, err = Parse([]byte(e.String()))
	if err == nil || !strings.Contains(err.Error(), "services.s0.expose.allow[0] is empty") || !strings.Contains(err.Error(), "more") {
		t.Errorf("empty entries repeated through aliases: %.300v", err)
	} else if n := len(err.Error()); n > maxErrorText {
		t.Errorf("empty entries repeated through aliases: an error of %d bytes", n)
	}
	merged := "name: shop\nservices:\n  web: &b {image: nginx, env: {A: b}}\n  api: {<<: *b}\n  job: {<<: *b}\n"
	if a, err := Parse([]byte(merged)); err != nil || a.Services["api"].Image != "nginx" {
		t.Errorf("a merge of a small anchor: %v", err)
	}
}

// Validate names a bounded number of problems, each quoting a bounded part
// of what the spec holds.
func TestValidateErrorIsBounded(t *testing.T) {
	long := strings.Repeat("s", 200000)
	var b strings.Builder
	b.WriteString("name: shop\nservices:\n  ? " + long + "\n  :\n    image: a\n    depends_on:\n")
	for i := range 3000 {
		b.WriteString("      - missing" + strings.Repeat("x", i%50) + "\n")
	}
	b.WriteString("    secrets:\n")
	for range 3000 {
		b.WriteString("      - bad-" + strings.Repeat("y", 100) + "\n")
	}
	a, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	err = a.Validate(nil)
	if err == nil {
		t.Fatal("a spec with thousands of problems validates")
	}
	if n := len(err.Error()); n > maxErrorText {
		t.Errorf("Validate: an error of %d bytes", n)
	}
	if !strings.Contains(err.Error(), "more") {
		t.Errorf("Validate doesn't say that it names some problems only: %.300s", err)
	}

	// 10 000 entries of an allow, each refused, and each quoting a long value.
	b.Reset()
	b.WriteString("version: 2\nname: shop\nservices:\n  web:\n    image: a\n    expose:\n      port: 80\n      domain: web.example.net\n      allow:\n")
	for i := range 10000 {
		fmt.Fprintf(&b, "        - {ips: [%s%d], token: bad-%s, header: %s}\n", strings.Repeat("x", 300), i, strings.Repeat("y", 300), strings.Repeat("z", 300))
	}
	a, err = Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	err = a.Validate(nil)
	if err == nil {
		t.Fatal("an allow of 10 000 refused entries validates")
	}
	if n := len(err.Error()); n > maxErrorText {
		t.Errorf("Validate: an error of %d bytes", n)
	}
	if !strings.Contains(err.Error(), "more") || !strings.Contains(err.Error(), "services.web.expose.allow[0].ips") {
		t.Errorf("Validate: %.300s", err)
	}
}
