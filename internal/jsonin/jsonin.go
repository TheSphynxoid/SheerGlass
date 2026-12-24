// Package jsonin decodes the JSON that a person or an agent sends: a request
// body, or a value inside one (a setting). It is read once, into the value
// that every later step uses, and only in a form that every reader of it
// reads alike: each key given once and, where a struct field takes it, in
// that field's own case.
//
// encoding/json matches a struct's fields without case and keeps the last of
// a repeated key, while a map keeps "repo" and "REPO" apart and its JSON
// comes out sorted: a check that reads a value one way and a store that keeps
// it the other way could see two different values. Decode refuses what they
// would read differently.
package jsonin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// maxKeyShown is how much of a key an error quotes: a key can be as long as
// the body.
const maxKeyShown = 64

// MaxDepth is how many arrays and objects a value may hold one inside
// another. No body SheerGlass takes comes near it; past it the value is
// refused before anything else reads it, so what a body costs to check
// stays a small multiple of its size.
const MaxDepth = 64

var errTooDeep = refuse("the JSON nests arrays and objects more than %d deep", MaxDepth)

// Error is a refusal of what was sent, worded for whoever sent it.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func refuse(format string, args ...any) error { return &Error{msg: fmt.Sprintf(format, args...)} }

// Decode reads data, one JSON value and then only white space, into v (a
// pointer). Besides what encoding/json refuses, with unknown fields
// refused, it refuses a key given twice in one object (for a struct's
// fields, two that encoding/json would take for one field: "a" and "A";
// for a map's keys, two equal ones), a key that names a struct field in
// another case than the field's, and data after the value. Its errors
// quote at most the start of a key, never a value.
func Decode(data []byte, v any) error {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return errors.New("jsonin: Decode needs a pointer")
	}
	if err := Check(data, t.Elem()); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

// Check is Decode without the decoding: it refuses what Decode refuses
// before encoding/json reads data as a t. A nil t checks keys as for a
// value of any type: in every object, keys that differ only in case are one
// key.
func Check(data []byte, t reflect.Type) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec, t, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return refuse("there is data after the JSON value")
	}
	return nil
}

// RepeatedKey returns the first key that an object in data, at any depth,
// gives more than once, compared as decoded ("a" and "\u0061" are one key)
// and without case ("a" and "A" are one key too), as for a value of any
// type. Only directly inside the top object's own "env", a map of
// environment variables, do keys that differ in case stand apart:
// http_proxy and HTTP_PROXY are two variables. It reads data's first JSON
// value only, and reports nothing from where that is not JSON or nests
// deeper than MaxDepth (Decode refuses both).
func RepeatedKey(data []byte) (string, bool) {
	type level struct {
		keys   map[string]bool // nil for an array
		isName bool            // an object's next token is a key
		exact  bool            // keys that differ in case are two keys
		last   string          // the key whose value is being read, folded
	}
	var open []level
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		if n := len(open); n > 0 && open[n-1].isName {
			if key, ok := tok.(string); ok {
				top := &open[n-1]
				top.last = Fold(key)
				same := top.last
				if top.exact {
					same = key
				}
				if top.keys[same] {
					return key, true
				}
				top.keys[same] = true
				top.isName = false
				continue
			}
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			if len(open) >= MaxDepth {
				return "", false
			}
		}
		switch tok {
		case json.Delim('{'):
			exact := len(open) == 1 && open[0].keys != nil && open[0].last == Fold("env")
			open = append(open, level{keys: map[string]bool{}, isName: true, exact: exact})
			continue
		case json.Delim('['):
			open = append(open, level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
		// A value ended: the object that holds it goes on with a key.
		if len(open) == 0 {
			return "", false
		}
		if top := &open[len(open)-1]; top.keys != nil {
			top.isName = true
		}
	}
}

// Fold maps every key that encoding/json takes for one struct field to one
// string: each rune becomes the smallest of those it folds to, which covers
// the letters strings.ToLower misses (U+017F for s, U+212A for k).
func Fold(key string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, key)
}

// Shown is key as an error may quote it: its start only.
func Shown(key string) string {
	if len(key) <= maxKeyShown {
		return fmt.Sprintf("%q", key)
	}
	n := maxKeyShown
	for n > 0 && !utf8.RuneStart(key[n]) {
		n--
	}
	return fmt.Sprintf("%q…", key[:n])
}

var jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()

// opaque reports whether t reads its own JSON (or is any value): its keys
// are checked as for a value of any type.
func opaque(t reflect.Type) bool {
	if t == nil || t.Kind() == reflect.Interface {
		return true
	}
	return t.Implements(jsonUnmarshaler) || reflect.PointerTo(t).Implements(jsonUnmarshaler)
}

// walk reads one JSON value from dec, checking its keys as a value of type
// t takes them; depth is how many arrays and objects hold it.
func walk(dec *json.Decoder, t reflect.Type, depth int) error {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if opaque(t) {
		t = nil
	}
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			return refuse("there is no JSON value")
		}
		return refuse("not valid JSON")
	}
	switch tok {
	case json.Delim('{'), json.Delim('['):
		if depth >= MaxDepth {
			return errTooDeep
		}
	}
	switch tok {
	case json.Delim('{'):
		return walkObject(dec, t, depth+1)
	case json.Delim('['):
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for dec.More() {
			if err := walk(dec, elem, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return refuse("not valid JSON")
		}
	}
	return nil
}

func walkObject(dec *json.Decoder, t reflect.Type, depth int) error {
	var fields map[string]reflect.Type // a struct's, by their exact names
	var folded map[string]string       // a struct's names, by Fold
	var elem reflect.Type
	exact := false
	switch {
	case t == nil:
	case t.Kind() == reflect.Struct:
		fields, folded = structFields(t)
		exact = true
	case t.Kind() == reflect.Map:
		// A map keeps "a" and "A" apart: they are two keys.
		elem, exact = t.Elem(), true
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return refuse("not valid JSON")
		}
		key, ok := tok.(string)
		if !ok {
			return refuse("not valid JSON")
		}
		same := key
		if !exact || fields != nil {
			same = Fold(key)
		}
		if seen[same] {
			return refuse("%s is given more than once in one object (upper and lower case are one key): give each key once", Shown(key))
		}
		seen[same] = true
		valueType := elem
		if fields != nil {
			ft, ok := fields[key]
			if !ok {
				if name, other := folded[Fold(key)]; other {
					return refuse("%s is written %s", Shown(key), Shown(name))
				}
				return refuse("unknown field %s", Shown(key))
			}
			valueType = ft
		}
		if err := walk(dec, valueType, depth); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return refuse("not valid JSON")
	}
	return nil
}

type fieldSet struct {
	exact  map[string]reflect.Type
	folded map[string]string
}

var fieldCache sync.Map // reflect.Type -> fieldSet

// structFields are the names encoding/json gives t's fields (those of
// embedded structs without a name of their own included), each with its
// type, and the same names by Fold.
func structFields(t reflect.Type) (map[string]reflect.Type, map[string]string) {
	if fs, ok := fieldCache.Load(t); ok {
		return fs.(fieldSet).exact, fs.(fieldSet).folded
	}
	exact, folded := map[string]reflect.Type{}, map[string]string{}
	var add func(t reflect.Type, depth int)
	add = func(t reflect.Type, depth int) {
		var embedded []reflect.Type // after this level's own: the shallower name wins
		for i := range t.NumField() {
			f := t.Field(i)
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			ft := f.Type
			if f.Anonymous && name == "" {
				for ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct {
					if depth < 8 {
						embedded = append(embedded, ft)
					}
					continue
				}
			}
			if !f.IsExported() {
				continue
			}
			if name == "" {
				name = f.Name
			}
			if _, ok := exact[name]; ok {
				continue // the shallower one wins, as in encoding/json
			}
			exact[name], folded[Fold(name)] = f.Type, name
		}
		for _, e := range embedded {
			add(e, depth+1)
		}
	}
	add(t, 0)
	fieldCache.Store(t, fieldSet{exact, folded})
	return exact, folded
}
