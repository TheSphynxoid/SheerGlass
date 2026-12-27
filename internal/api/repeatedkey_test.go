package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

func TestRepeatedKey(t *testing.T) {
	for _, c := range []struct {
		body, key string
	}{
		{``, ""},
		{`null`, ""},
		{`"a"`, ""},
		{`{}`, ""},
		{`{"a":1,"b":2}`, ""},
		{`{"a":{"a":1},"b":{"a":1}}`, ""},
		{`[{"a":1},{"a":2}]`, ""},
		{`{"a":["a","a"],"b":"a"}`, ""},
		{`{"a":1,"A":2}`, "A"},
		{`{"from":"x","From":"y"}`, "From"},
		{`{"images":{},"imageſ":{}}`, "imageſ"},
		{`{"key":1,"Key":2}`, "Key"},
		{`{"env":{"http_proxy":"a","HTTP_PROXY":"b"}}`, ""},
		{`{"ENV":{"http_proxy":"a","HTTP_PROXY":"b"}}`, ""},
		{`{"env":{"A":"a","A":"b"}}`, "A"},
		{`{"env":{"a":{"b":1,"B":2}}}`, "B"},
		{`{"env":{},"Env":{}}`, "Env"},
		{`{"x":{"env":{"a":1,"A":2}}}`, "A"},
		{`[{"env":{"a":1,"A":2}}]`, "A"},
		{`{"env":[{"a":1,"A":2}]}`, "A"},
		{`{"a":1,"a":2}`, "a"},
		{`{"a":"x","a":null}`, "a"},
		{`{"value":"x","\u0076alue":null}`, "value"},
		{`{"e":{"A":"1"},"e":{"B":"2"}}`, "e"},
		{`{"x":[0,{"y":{"z":1,"k":[],"z":2}}]}`, "z"},
		{`{"a":{},"b":[],"a":1}`, "a"},
		{`{"a":1,"a":`, "a"},
		{`{"a":1,`, ""},
		{`{"a" 1}`, ""},
		{`not json`, ""},
		{strings.Repeat("[", 100000), ""},
	} {
		key, ok := repeatedKey([]byte(c.body))
		if key != c.key || ok != (c.key != "") {
			t.Errorf("repeatedKey(%.60s) = %q, %v, want %q", c.body, key, ok, c.key)
		}
	}
}

// An approval shows and binds a body's keys sorted, each with its last
// value, while a handler fills one field from every key that names it: an agent's body that repeats a key is refused before
// anything is held, and an approval given for one is not spent by it.
func TestAgentBodyRepeatingAKeyRefused(t *testing.T) {
	h := newHoldFixture(t)
	path := "/v1/apps/" + backup.PlatformApp + "/secrets/TUNNEL_TOKEN"
	for _, body := range []string{
		`{"value":"shown","value":null}`,
		`{"value":"shown","\u0076alue":null}`,
		`{"value":"shown","Value":null}`,
	} {
		code, _, got := h.call(t, h.agent.Token, "PUT", path, body, nil)
		if code != http.StatusBadRequest || !strings.Contains(got, "more than once") || strings.Contains(got, "shown") {
			t.Errorf("%s = %d %s, want 400", body, code, got)
		}
	}
	if hs, err := allApps(h.st, org).Holds(context.Background(), ""); err != nil || len(hs) != 0 {
		t.Errorf("%d requests held, %v, want none", len(hs), err)
	}

	// The swap itself: approved as one value, sent again with another in front.
	code, _, got := h.call(t, h.agent.Token, "PUT", path, `{"value":null}`, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(got), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("hold = %d %s", code, got)
	}
	h.approve(t, hb.ApprovalID)
	code, _, got = h.call(t, h.agent.Token, "PUT", path, `{"value":"swapped","value":null}`, map[string]string{"Approval": hb.ApprovalID})
	if code != http.StatusBadRequest {
		t.Errorf("the swapped request = %d %s, want 400", code, got)
	}
	if hold, err := h.st.Hold(context.Background(), hb.ApprovalID); err != nil || hold.State != "approved" {
		t.Errorf("hold = %s, %v after the refused use, want approved", hold.State, err)
	}
}

// Two keys that differ in case fill one field, the later one winning, and an
// approval does not bind their order: a copy of one secret approved must not
// run as a copy of another.
func TestApprovedPipeCannotSwapItsSource(t *testing.T) {
	for _, body := range []string{
		`{"From":"api/CROWN","from":"api/HARMLESS"}`,
		`{"from":"api/HARMLESS","From":"api/CROWN"}`,
	} {
		h := newHoldFixture(t)
		code, _, got := h.call(t, h.agent.Token, "PUT", "/v1/apps/web/secrets/KEYONE", body, nil)
		if code != http.StatusBadRequest || !strings.Contains(got, "more than once") {
			t.Errorf("%s = %d %s, want 400", body, code, got)
		}
		if hs, err := allApps(h.st, org).Holds(context.Background(), ""); err != nil || len(hs) != 0 {
			t.Errorf("%s: %d requests held, %v, want none", body, len(hs), err)
		}
	}
}

// envFields returns the type of every field a JSON object decoded into typ
// fills from its key "env", in any case, as encoding/json finds them:
// embedded structs included, and a map's values, which any key may fill.
// One that another field hides is returned too.
func envFields(typ reflect.Type) []reflect.Type {
	var out []reflect.Type
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if typ.Kind() == reflect.Map {
			out = append(out, typ.Elem())
			return
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := range typ.NumField() {
			f := typ.Field(i)
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if f.Anonymous && name == "" {
				in := f.Type
				if in.Kind() == reflect.Pointer {
					in = in.Elem()
				}
				if in.Kind() == reflect.Struct {
					walk(in) // an unexported one's fields are filled too
					continue
				}
			}
			if !f.IsExported() {
				continue
			}
			if name == "" {
				name = f.Name
			}
			if foldKey(name) == foldKey("env") {
				out = append(out, f.Type)
			}
		}
	}
	walk(typ)
	return out
}

// decodedAs is, for each request type with its own UnmarshalJSON, the type
// that method decodes the body into: the one to check.
var decodedAs = map[reflect.Type]reflect.Type{
	reflect.TypeFor[TokenRequest]():         reflect.TypeFor[tokenRequestWire](),
	reflect.TypeFor[ServiceAccessRequest](): reflect.TypeFor[serviceAccessWire](),
}

// badEnv says why typ may not be a route's request type: repeatedKey takes
// the keys directly inside a body's own "env" for variables, which differ
// by case, so that object must be exactly a map[string]string. In a struct
// "From" and "from" are one field, and an approval could be spent on a
// request other than the one shown. "" when typ is fine.
func badEnv(typ reflect.Type) string {
	if wire, ok := decodedAs[typ]; ok {
		typ = wire
	}
	if u := reflect.TypeFor[json.Unmarshaler](); typ.Implements(u) || reflect.PointerTo(typ).Implements(u) {
		return typ.String() + " decodes itself: name the type it decodes into in decodedAs"
	}
	for _, f := range envFields(typ) {
		if f != reflect.TypeFor[map[string]string]() {
			return typ.String() + " decodes \"env\" into " + f.String() + ", not map[string]string: repeatedKey (holds.go) " +
				"takes its keys for variables, so one that repeats in another case would pass"
		}
	}
	return ""
}

// The guard on repeatedKey's one exception. TestRouteDocsMatchHandlers
// keeps each route's doc.In the type its handler decodes.
func TestRequestEnvIsAMapOfVariables(t *testing.T) {
	n := 0
	for _, rt := range routeTable {
		if rt.doc.In == nil {
			continue
		}
		typ := reflect.TypeOf(rt.doc.In)
		if why := badEnv(typ); why != "" {
			t.Errorf("%s: %s", rt.pattern, why)
		}
		n += len(envFields(typ))
	}
	if n == 0 {
		t.Error("no route's request has an env: the guard looks at nothing")
	}
}

type (
	envStruct   struct{ From string }
	envNamed    map[string]string
	envEmbedded struct {
		Env envStruct `json:"env"`
	}
	envDecoder struct{}
)

func (*envDecoder) UnmarshalJSON([]byte) error { return nil }

func TestBadEnvFindsEveryForm(t *testing.T) {
	for _, v := range []any{
		struct {
			Env envStruct `json:"env"`
		}{},
		struct {
			Env *envStruct `json:"env,omitempty"`
		}{},
		struct{ Env envStruct }{},
		struct{ ENV envStruct }{},
		struct {
			Vars envStruct `json:"eNv"`
		}{},
		struct {
			Env envStruct `json:",omitempty"`
		}{},
		struct {
			Env envNamed `json:"env"`
		}{},
		struct {
			Env any `json:"env"`
		}{},
		struct {
			Env json.RawMessage `json:"env"`
		}{},
		struct {
			Env map[string]envStruct `json:"env"`
		}{},
		struct {
			Env []envStruct `json:"env"`
		}{},
		struct{ envEmbedded }{},
		struct{ *envEmbedded }{},
		&envEmbedded{},
		map[string]envStruct{},
		envDecoder{},
		struct{ envDecoder }{},
	} {
		if badEnv(reflect.TypeOf(v)) == "" {
			t.Errorf("%T passes", v)
		}
	}
	for _, v := range []any{
		struct {
			Env map[string]string `json:"env,omitempty"`
		}{},
		struct {
			Env envStruct `json:"-"`
		}{},
		struct {
			Env envStruct `json:"environment"`
		}{},
		struct {
			In struct{ Env envStruct } // not the body's own
		}{},
	} {
		if why := badEnv(reflect.TypeOf(v)); why != "" {
			t.Errorf("%T: %s", v, why)
		}
	}
}
