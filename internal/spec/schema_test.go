package spec

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "rewrite docs/sheerglass.schema.json")

const schemaFile = "../../docs/sheerglass.schema.json"

func schemaJSON(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(Schema()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestSchemaDoc keeps docs/sheerglass.schema.json in step with the spec
// types. After changing them: go test ./internal/spec/ -run TestSchemaDoc -update
func TestSchemaDoc(t *testing.T) {
	want := schemaJSON(t)
	if *update {
		if err := os.WriteFile(schemaFile, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/spec/ -run TestSchemaDoc -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("docs/sheerglass.schema.json is stale: run go test ./internal/spec/ -run TestSchemaDoc -update")
	}
}

// TestSchemaDescribesEveryKey: every key of the file has its FieldDocs
// sentence, and every rule in schemaExtras lands on a key that exists.
func TestSchemaDescribesEveryKey(t *testing.T) {
	seen := map[string]bool{}
	var walk func(s map[string]any, key string)
	walk = func(s map[string]any, key string) {
		seen[key] = true
		if props, ok := s["properties"].(map[string]any); ok {
			for name, p := range props {
				k := joinPath(key, name)
				ps := p.(map[string]any)
				if d, _ := ps["description"].(string); d == "" {
					t.Errorf("%s has no description", k)
				}
				walk(ps, k)
			}
		}
		if ap, ok := s["additionalProperties"].(map[string]any); ok {
			walk(ap, joinPath(key, "*"))
		}
		if it, ok := s["items"].(map[string]any); ok {
			walk(it, joinPath(key, "*"))
		}
	}
	walk(Schema(), "")
	for k := range schemaExtras {
		if !seen[k] {
			t.Errorf("schemaExtras names %s, which is not a key of the spec", k)
		}
	}
}

// checkSchema is the part of JSON Schema that Schema uses, enough to hold
// specs against it here: type, properties, additionalProperties, items,
// enum, pattern, maxLength, propertyNames, required, minimum, maximum,
// exclusiveMinimum and minItems.
func checkSchema(s map[string]any, n *yaml.Node, path string) []string {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, path+": "+fmt.Sprintf(f, a...)) }
	if n.Kind == yaml.DocumentNode {
		return checkSchema(s, n.Content[0], path)
	}
	switch s["type"] {
	case "object":
		if n.Kind != yaml.MappingNode {
			add("want an object")
			return errs
		}
		props, _ := s["properties"].(map[string]any)
		keys := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i].Value, n.Content[i+1]
			keys[k] = true
			if pn, ok := s["propertyNames"].(map[string]any); ok {
				if p, ok := pn["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(k) {
					add("key %q does not match %s", k, p)
				}
			}
			if ps, ok := props[k].(map[string]any); ok {
				errs = append(errs, checkSchema(ps, v, joinPath(path, k))...)
			} else if ap, ok := s["additionalProperties"].(map[string]any); ok {
				errs = append(errs, checkSchema(ap, v, joinPath(path, k))...)
			} else {
				add("unknown key %q", k)
			}
		}
		if req, ok := s["required"].([]string); ok {
			for _, r := range req {
				if !keys[r] {
					add("missing %q", r)
				}
			}
		}
	case "array":
		if n.Kind != yaml.SequenceNode {
			add("want a list")
			return errs
		}
		if m, ok := s["minItems"].(int); ok && len(n.Content) < m {
			add("a list of fewer than %d items", m)
		}
		for i, c := range n.Content {
			errs = append(errs, checkSchema(s["items"].(map[string]any), c, fmt.Sprintf("%s[%d]", path, i))...)
		}
	default:
		if n.Kind != yaml.ScalarNode {
			add("want a %s", s["type"])
			return errs
		}
		var v any
		_ = n.Decode(&v)
		typ := s["type"]
		if ts, ok := typ.([]string); ok {
			// Text that YAML may read as a number or a boolean.
			if !slices.Equal(ts, []string{"string", "number", "boolean"}) {
				add("unexpected type list %q", ts)
			}
			typ = "any scalar"
		}
		switch typ {
		case "any scalar":
		case "string":
			if _, ok := v.(string); !ok {
				add("want text, got %q", n.Value)
				return errs
			}
		case "integer":
			if _, ok := v.(int); !ok {
				add("want a whole number, got %q", n.Value)
				return errs
			}
		case "number":
			switch v.(type) {
			case int, float64:
			default:
				add("want a number, got %q", n.Value)
				return errs
			}
		case "boolean":
			if _, ok := v.(bool); !ok {
				add("want true or false, got %q", n.Value)
				return errs
			}
		}
		if e, ok := s["enum"].([]string); ok && !slices.Contains(e, n.Value) {
			add("%q is not one of %q", n.Value, e)
		}
		if m, ok := s["maxLength"].(int); ok && len([]rune(n.Value)) > m {
			add("%q is longer than %d", n.Value, m)
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(n.Value) {
			add("%q does not match %s", n.Value, p)
		}
		num := func() float64 { var f float64; _ = n.Decode(&f); return f }
		if m, ok := s["minimum"].(int); ok && num() < float64(m) {
			add("%s is below %d", n.Value, m)
		}
		if m, ok := s["maximum"].(int); ok && num() > float64(m) {
			add("%s is above %d", n.Value, m)
		}
		if m, ok := s["exclusiveMinimum"].(int); ok && num() <= float64(m) {
			add("%s must be above %d", n.Value, m)
		}
	}
	return errs
}

func checkYAML(t *testing.T, src string) []string {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(src), &n); err != nil {
		t.Fatal(err)
	}
	return checkSchema(Schema(), &n, "")
}

// TestSchemaAcceptsValidSpecs: a spec that parses and validates fits the
// schema, so the schema never refuses what a deploy accepts.
func TestSchemaAcceptsValidSpecs(t *testing.T) {
	galerie, err := os.ReadFile("testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := os.ReadFile("testdata/allow.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"galerie": string(galerie),
		"allow":   string(allow),
		"numbers as text": "name: x\nservices:\n  api:\n    image: x:1\n    env:\n      PORT: 8080\n      DEBUG: true\n" +
			"resources:\n  db:\n    postgres: 17\n",
		"job": jobYAML("prune", okJob+"    timeout: 30m\n    concurrency: replace\n    secrets: [API_KEY]\n    env:\n      LOG: debug\n"),
		"versioned": "version: 1\nname: x\nsource: dashboard-only\nservices:\n  api:\n    image: x:1\n    update: stop-first\n" +
			"    limits: {cpus: 1.5, memory_mb: 256}\n    placement: {arch: arm64}\n    secrets: [SESSION_SECRET]\n",
	} {
		if _, err := Parse([]byte(src)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if errs := checkYAML(t, src); len(errs) > 0 {
			t.Errorf("%s: the schema refuses a spec SheerGlass reads:\n%s", name, strings.Join(errs, "\n"))
		}
	}
}

// TestSchemaRefusesWhatValidateRefuses: each rule the schema states
// catches the spec Parse or Validate refuses.
func TestSchemaRefusesWhatValidateRefuses(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"unknown key", "name: x\nservices:\n  api:\n    image: x:1\n    replicas: 2\n", `unknown key "replicas"`},
		{"no name", "services:\n  api:\n    image: x:1\n", `missing "name"`},
		{"bad app name", "name: X_1\n", "does not match"},
		{"bad service name", "name: x\nservices:\n  Api:\n    image: x:1\n", `key "Api"`},
		{"bad source", "name: x\nsource: git\n", "is not one of"},
		{"bad update", "name: x\nservices:\n  api:\n    image: x:1\n    update: rolling\n", "is not one of"},
		{"bad arch", "name: x\nservices:\n  api:\n    image: x:1\n    placement: {arch: riscv}\n", "is not one of"},
		{"bad secret name", "name: x\nservices:\n  api:\n    image: x:1\n    secrets: [lower]\n", "does not match"},
		{"bad concurrency", jobYAML("prune", okJob+"    concurrency: queue\n"), "is not one of"},
		{"version zero", "version: 0\nname: x\n", "below 1"},
		{"version too new", fmt.Sprintf("version: %d\nname: x\n", Version+1), "above"},
		{"port as text", "name: x\nservices:\n  api:\n    image: x:1\n    expose: {port: http}\n", "whole number"},
		{"list as text", "name: x\nservices:\n  api:\n    image: x:1\n    depends_on: db\n", "want a list"},
		{"range a word", allowSpec("[{ips: [office]}]"), "does not match"},
		{"range a mapped address", allowSpec(`[{ips: ["::ffff:10.0.0.0/104"]}]`), "does not match"},
		{"range uppercase", allowSpec(`[{ips: ["2001:DB8::/32"]}]`), "does not match"},
		{"token name", allowSpec("[{token: gate}]"), "does not match"},
		{"empty ips beside a token", allowSpec("[{token: GATE, ips: []}]"), "fewer than 1"},
		{"header form", allowSpec("[{token: GATE, header: X_Gate}]"), "does not match"},
		{"header of seven hyphens", allowSpec("[{token: GATE, header: X-A-B-C-D-E-F-G}]"), "does not match"},
		{"header too long", allowSpec("[{token: GATE, header: X" + strings.Repeat("a", 64) + "}]"), "longer than 64"},
		{"unknown condition", allowSpec("[{tls: true}]"), `unknown key "tls"`},
		{"route name", routeSpec("  Back: {domain: back.example.net, port: 9100}\n"), `key "Back"`},
		{"route port", routeSpec("  back: {domain: back.example.net, port: 70000}\n"), "above 65535"},
		{"route host", routeSpec("  back: {domain: back.example.net, port: 9100, host: 127.0.0.1}\n"), `unknown key "host"`},
		{"route without port", routeSpec("  back: {domain: back.example.net}\n"), `missing "port"`},
	} {
		errs := checkYAML(t, tc.src)
		if !strings.Contains(strings.Join(errs, "\n"), tc.want) {
			t.Errorf("%s: schema errors %q, want one with %q", tc.name, errs, tc.want)
		}
		a, perr := Parse([]byte(tc.src))
		if perr == nil {
			perr = a.Validate(sizes)
		}
		if perr == nil {
			t.Errorf("%s: SheerGlass reads it, but the schema refuses it", tc.name)
		}
	}
}

func TestVersion(t *testing.T) {
	if Version != 2 || AllowVersion != 2 {
		t.Errorf("Version %d, AllowVersion %d: v0.21.0 reads version 2, the first with allow and routes", Version, AllowVersion)
	}
	for _, src := range []string{"name: x\n", "version: 1\nname: x\n", "version: 2\nname: x\n"} {
		a, err := Parse([]byte(src))
		if err != nil {
			t.Errorf("%q: %v", src, err)
			continue
		}
		if a.Version > Version {
			t.Errorf("%q: version %d", src, a.Version)
		}
	}
	// A newer spec names its version, not its first new key.
	newer := fmt.Sprintf("version: %d\nname: x\nservices:\n  api:\n    image: x:1\n    replicas: 3\n", Version+1)
	_, err := Parse([]byte(newer))
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("version %d", Version+1)) || strings.Contains(err.Error(), "replicas") {
		t.Errorf("newer spec: %v", err)
	}
	_, err = Parse([]byte("version: 3\nname: x\nservices:\n  api:\n    image: x:1\n    replicas: 3\n"))
	if err == nil || !strings.Contains(err.Error(), "this spec is version 3, and this SheerGlass reads up to version 2") {
		t.Errorf("version 3: %v", err)
	}
	for _, bad := range []string{"version: 0\nname: x\n", "version: one\nname: x\n", "version: 1.5\nname: x\n", "version: [1]\nname: x\n"} {
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "version must be") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
