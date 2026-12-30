package config

import (
	"bytes"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The committed example configs (deploy/*.example.yaml) load, name only real
// fields, and show every field. A field listed in commented may be shown
// commented out ("# key: ..."), because setting it on a first run would
// break that run; its commented block must still show every field.
func TestExampleConfigs(t *testing.T) {
	for _, c := range []struct {
		path      string
		into      any
		load      func(string) error
		commented []string
	}{
		{"../../deploy/sheerglassd.example.yaml", &Server{}, func(p string) error { _, err := LoadServer(p); return err }, []string{"public_listen"}},
		{"../../deploy/agent.example.yaml", &Agent{}, func(p string) error { _, err := LoadAgent(p); return err }, []string{"server_pins"}},
	} {
		if err := c.load(c.path); err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		data, err := os.ReadFile(c.path)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(c.into); err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		var raw map[string]any
		if err := yaml.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		typ := reflect.TypeOf(c.into).Elem()
		for _, missing := range missingKeys(typ, raw, "") {
			if !slices.Contains(c.commented, missing) {
				t.Errorf("%s does not show %s", c.path, missing)
				continue
			}
			leaf := missing[strings.LastIndex(missing, ".")+1:]
			v, ok := commentedBlock(string(data), leaf)
			if !ok {
				t.Errorf("%s does not show %s, even commented out", c.path, missing)
				continue
			}
			if ft := fieldType(typ, missing); ft.Kind() == reflect.Struct {
				for _, m := range missingKeys(ft, v, missing+".") {
					t.Errorf("%s: commented-out %s does not show %s", c.path, missing, m)
				}
			}
		}
		for _, k := range c.commented {
			if !slices.Contains(missingKeys(typ, raw, ""), k) {
				t.Errorf("%s sets %s; the example must leave it commented out", c.path, k)
			}
		}
	}
	// The server example holds the bootstrap keys only: everything else is a
	// setting in the database (`sheerglass settings`, the UI).
	l, err := LoadLegacy("../../deploy/sheerglassd.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Keys) != 0 {
		t.Errorf("server example sets settings that belong in the database: %v", l.Keys)
	}

	a, err := LoadAgent("../../deploy/agent.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if a.DataRoot != "/srv/sheerglass" || a.Location != "datacenter" || a.Availability != "always-on" {
		t.Errorf("agent example: data_root %q, location %q, availability %q", a.DataRoot, a.Location, a.Availability)
	}
	// As install.md's step 6: an agent on another machine speaks https.
	if !strings.HasPrefix(a.Server, "https://") {
		t.Errorf("agent example: server %q, want https://", a.Server)
	}
	s, err := LoadServer("../../deploy/sheerglassd.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if s.OrgDefault != "default" || s.Listen != "<tailscale-ip>:7700" || s.StateDir != "/var/lib/sheerglassd" || s.ResticPath != "restic" {
		t.Errorf("server example: %+v", s)
	}
}

// missingKeys lists the yaml keys of struct type typ (recursively) that v
// does not set.
func missingKeys(typ reflect.Type, v any, prefix string) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return []string{prefix + " (not a mapping)"}
	}
	var out []string
	for i := range typ.NumField() {
		f := typ.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if key == "" || key == "-" {
			continue
		}
		val, ok := m[key]
		if !ok {
			out = append(out, prefix+key)
			continue
		}
		switch ft := f.Type; {
		case ft.Kind() == reflect.Struct:
			out = append(out, missingKeys(ft, val, prefix+key+".")...)
		case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
			items, _ := val.([]any)
			if len(items) == 0 {
				out = append(out, prefix+key+"[]")
			}
			for _, it := range items {
				out = append(out, missingKeys(ft.Elem(), it, prefix+key+"[].")...)
			}
		case ft.Kind() == reflect.Map && ft.Elem().Kind() == reflect.Struct:
			items, _ := val.(map[string]any)
			if len(items) == 0 {
				out = append(out, prefix+key+".*")
			}
			for k, it := range items {
				out = append(out, missingKeys(ft.Elem(), it, prefix+key+"."+k+".")...)
			}
		}
	}
	return out
}

// commentedBlock finds the commented-out line "# key: ..." in text and the
// commented lines that follow it at the same indentation, uncomments them
// and returns key's value.
func commentedBlock(text, key string) (any, bool) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		indent := len(l) - len(strings.TrimLeft(l, " "))
		if !strings.HasPrefix(l[indent:], "# "+key+":") {
			continue
		}
		prefix := l[:indent] + "# "
		var block []string
		for _, b := range lines[i:] {
			if !strings.HasPrefix(b, prefix) {
				break
			}
			block = append(block, strings.TrimPrefix(b, prefix))
		}
		var m map[string]any
		if err := yaml.Unmarshal([]byte(strings.Join(block, "\n")), &m); err != nil {
			return nil, false
		}
		v, ok := m[key]
		return v, ok
	}
	return nil, false
}

// fieldType is the type of the field at the dotted yaml path in typ.
func fieldType(typ reflect.Type, path string) reflect.Type {
	for _, key := range strings.Split(path, ".") {
		for i := range typ.NumField() {
			if k, _, _ := strings.Cut(typ.Field(i).Tag.Get("yaml"), ","); k == key {
				typ = typ.Field(i).Type
				break
			}
		}
	}
	return typ
}
