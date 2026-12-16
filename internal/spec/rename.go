package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// byteOrderMark starts a file of some Windows editors.
var byteOrderMark = []byte("\xef\xbb\xbf")

// SetName returns raw with its top-level name set to name. Only the name's
// scalar changes, in its own quoting style: comments, key order, layout and
// every other byte are kept. raw with no top-level name, a name that is not
// a one-line string, or a name that cannot be written in place is an
// error, and nothing is returned.
func SetName(raw []byte, name string) ([]byte, error) {
	if name == "" || strings.ContainsAny(name, "\r\n") || !utf8.ValidString(name) {
		return nil, errors.New("spec: set name: a name is one non-empty line")
	}
	// A byte order mark stays, and the YAML parser counts no column for it.
	if rest, ok := bytes.CutPrefix(raw, byteOrderMark); ok {
		out, err := SetName(rest, name)
		if err != nil {
			return nil, err
		}
		return slices.Concat(byteOrderMark, out), nil
	}
	val, err := topName(raw)
	if err != nil {
		return nil, err
	}
	start, err := offsetOf(raw, val.Line, val.Column)
	if err != nil {
		return nil, err
	}
	end, err := scalarEnd(raw, start, val)
	if err != nil {
		return nil, err
	}
	repl, err := writeScalar(name, val.Style)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(raw)-(end-start)+len(repl))
	out = append(out, raw[:start]...)
	out = append(out, repl...)
	out = append(out, raw[end:]...)

	// The result must read as raw with only the name changed.
	got, err := topName(out)
	if err != nil || got.Value != name {
		return nil, errors.New("spec: set name: the name could not be written in place")
	}
	before, err := canonical(raw, name)
	if err != nil {
		return nil, err
	}
	after, err := canonical(out, name)
	if err != nil || !bytes.Equal(before, after) {
		return nil, errors.New("spec: set name: the name could not be written in place")
	}
	return out, nil
}

// topName returns the value node of raw's top-level name: one, a string.
func topName(raw []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("spec: set name: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("spec: set name: the spec is not a mapping")
	}
	m := doc.Content[0]
	var val *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		if k := m.Content[i]; k.Kind == yaml.ScalarNode && k.Value == "name" {
			if val != nil {
				return nil, errors.New("spec: set name: the spec names its app twice")
			}
			val = m.Content[i+1]
		}
	}
	if val == nil {
		return nil, errors.New("spec: set name: the spec has no top-level name")
	}
	if val.Kind != yaml.ScalarNode || val.Tag != "!!str" || val.Anchor != "" || val.Value == "" ||
		val.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 || strings.ContainsAny(val.Value, "\r\n") {
		return nil, errors.New("spec: set name: the spec's name is not a one-line string")
	}
	return val, nil
}

// offsetOf is the byte offset of line and column (both from 1, the column
// counted in characters, as the YAML parser counts them).
func offsetOf(raw []byte, line, col int) (int, error) {
	off := 0
	for l := 1; l < line; l++ {
		i := bytes.IndexByte(raw[off:], '\n')
		if i < 0 {
			return 0, errors.New("spec: set name: the name's position is past the spec")
		}
		off += i + 1
	}
	for c := 1; c < col; c++ {
		if off >= len(raw) || raw[off] == '\n' {
			return 0, errors.New("spec: set name: the name's position is past its line")
		}
		_, w := utf8.DecodeRune(raw[off:])
		off += w
	}
	return off, nil
}

// scalarEnd is the offset just past the scalar val that starts at start,
// on one line.
func scalarEnd(raw []byte, start int, val *yaml.Node) (int, error) {
	bad := errors.New("spec: set name: the name could not be found in place")
	switch {
	case val.Style&yaml.DoubleQuotedStyle != 0:
		if start >= len(raw) || raw[start] != '"' {
			return 0, bad
		}
		for i := start + 1; i < len(raw) && raw[i] != '\n'; i++ {
			switch raw[i] {
			case '\\':
				i++
			case '"':
				return i + 1, nil
			}
		}
	case val.Style&yaml.SingleQuotedStyle != 0:
		if start >= len(raw) || raw[start] != '\'' {
			return 0, bad
		}
		for i := start + 1; i < len(raw) && raw[i] != '\n'; i++ {
			if raw[i] == '\'' {
				if i+1 < len(raw) && raw[i+1] == '\'' {
					i++
					continue
				}
				return i + 1, nil
			}
		}
	default:
		// A plain scalar on one line is its value, byte for byte.
		if bytes.HasPrefix(raw[start:], []byte(val.Value)) {
			return start + len(val.Value), nil
		}
	}
	return 0, bad
}

// writeScalar writes name in style: plain when it reads back as itself,
// else double-quoted.
func writeScalar(name string, style yaml.Style) ([]byte, error) {
	switch {
	case style&yaml.SingleQuotedStyle != 0:
		return []byte("'" + strings.ReplaceAll(name, "'", "''") + "'"), nil
	case style&yaml.DoubleQuotedStyle == 0:
		var back yaml.Node
		if strings.TrimSpace(name) == name && !strings.ContainsAny(name, "#:,[]{}&*!|>'\"%@`") &&
			yaml.Unmarshal([]byte(name), &back) == nil && len(back.Content) == 1 &&
			back.Content[0].Kind == yaml.ScalarNode && back.Content[0].Tag == "!!str" && back.Content[0].Value == name {
			return []byte(name), nil
		}
	}
	b, err := json.Marshal(name) // a JSON string is a YAML double-quoted scalar
	if err != nil {
		return nil, fmt.Errorf("spec: set name: %w", err)
	}
	return b, nil
}

// canonical is raw re-encoded with its top-level name set to name and
// every scalar's style dropped: two specs that differ only in the name
// (and its quoting) encode alike.
func canonical(raw []byte, name string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("spec: set name: %w", err)
	}
	if _, err := topName(raw); err != nil {
		return nil, err
	}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == "name" && m.Content[i].Kind == yaml.ScalarNode {
			m.Content[i+1].Value = name
			m.Content[i+1].Style = 0
		}
	}
	return yaml.Marshal(&doc)
}
