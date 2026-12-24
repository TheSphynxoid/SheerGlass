package jsonin

import (
	"encoding/json"
	"strings"
	"testing"
)

type target struct {
	Name string `json:"name"`
	Repo string `json:"repo"`
}

type inner struct {
	Deep string `json:"deep"`
}

type body struct {
	inner
	Targets []target          `json:"targets"`
	Env     map[string]string `json:"env"`
	Raw     json.RawMessage   `json:"raw"`
	Any     any               `json:"any"`
	Skip    string            `json:"-"`
	Plain   int
}

// What encoding/json and a map would read differently is refused: one value
// is read, the same by every reader.
func TestDecodeReadsOneValue(t *testing.T) {
	for _, c := range []struct{ in, refused string }{
		{`{"targets":[{"name":"a","repo":"/new","REPO":"/old"}]}`, `"REPO" is given more than once`},
		{`{"targets":[{"name":"a","repo":"/x","repo":"/y"}]}`, `"repo" is given more than once`},
		{`{"targets":[{"name":"a","REPO":"/x"}]}`, `"REPO" is written "repo"`},
		{`{"targets":[{"name":"a","re\u0070o":"/x","repo":"/y"}]}`, `more than once`},
		{`{"targets":[{"name":"a","ſ":"/x"}]}`, `unknown field`},
		{`{"deep":"a","DEEP":"b"}`, `more than once`},
		{`{"raw":{"a":1,"A":2}}`, `more than once`},
		{`{"any":[{"k":1,"K":2}]}`, `more than once`},
		{`{"plain":1}`, `"plain" is written "Plain"`},
		{`{"Skip":"x"}`, `unknown field`},
		{`{"name":"x"}`, `unknown field`},
		{`{"targets":[]} {}`, `data after`},
		{`{"env":{"A":"1","A":"2"}}`, `more than once`},
		{`{"` + strings.Repeat("k", 5000) + `":1}`, `unknown field "kkkk`},
	} {
		var b body
		err := Decode([]byte(c.in), &b)
		if err == nil || !strings.Contains(err.Error(), c.refused) {
			t.Errorf("Decode(%.60s) = %v, want %q", c.in, err, c.refused)
		}
		if err != nil && len(err.Error()) > 200 {
			t.Errorf("Decode(%.60s): an error of %d bytes", c.in, len(err.Error()))
		}
	}
	var b body
	in := `{"deep":"d","targets":[{"name":"a","repo":"/r"}],"env":{"http_proxy":"1","HTTP_PROXY":"2"},"raw":{"a":1},"any":null,"Plain":3}`
	if err := Decode([]byte(in), &b); err != nil {
		t.Fatal(err)
	}
	if b.Deep != "d" || b.Targets[0].Repo != "/r" || len(b.Env) != 2 || b.Plain != 3 {
		t.Errorf("decoded %+v", b)
	}
}

func TestRepeatedKey(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1,"A":2}`: "A",
		`{"env":{"a":1,"A":2},"x":{"b":1,"B":1}}`: "B",
		`{"env":{"a":1,"A":2}}`:                   "",
		`[{"k":1},{"k":2}]`:                       "",
	} {
		got, ok := RepeatedKey([]byte(in))
		if got != want || ok != (want != "") {
			t.Errorf("RepeatedKey(%s) = %q, %v", in, got, ok)
		}
	}
}

// MaxDepth arrays and objects one inside another are read; one more is
// refused, by Check and by RepeatedKey alike.
func TestDepthIsBounded(t *testing.T) {
	nest := func(n int) string {
		return strings.Repeat(`[{"a":`, n/2) + "1" + strings.Repeat("}]", n/2)
	}
	if err := Check([]byte(nest(MaxDepth)), nil); err != nil {
		t.Errorf("%d deep: %v", MaxDepth, err)
	}
	if err := Check([]byte(nest(MaxDepth+2)), nil); err == nil || !strings.Contains(err.Error(), "nests") {
		t.Errorf("%d deep: %v", MaxDepth+2, err)
	}
	deep := strings.Repeat("[", MaxDepth) + `{"k":1,"k":2}` + strings.Repeat("]", MaxDepth)
	if k, ok := RepeatedKey([]byte(deep)); ok {
		t.Errorf("RepeatedKey read past the depth: %q", k)
	}
	within := strings.Repeat("[", MaxDepth-1) + `{"k":1,"k":2}` + strings.Repeat("]", MaxDepth-1)
	if _, ok := RepeatedKey([]byte(within)); !ok {
		t.Error("RepeatedKey missed a key within the depth")
	}
}
