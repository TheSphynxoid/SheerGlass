package api

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"io"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/textcap"
)

// An error built from what was sent is bounded in the answer and in the audit
// log, whatever the request's size: a spec that repeats a key, one whose
// problems quote a long name, and an entry whose error is longer still.
func TestErrorTextIsBounded(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	long := strings.Repeat("s", 100000)
	var many strings.Builder
	many.WriteString("name: shop\nservices:\n  ? " + long + "\n  :\n    image: nginx:1.27\n    secrets:\n")
	for range 2000 {
		many.WriteString("      - bad-" + strings.Repeat("y", 200) + "\n")
	}
	for what, sp := range map[string]string{
		"a repeated key":            strings.Repeat("name: shop\n", 50000),
		"keys that are lists":       "name: shop\nservices:\n" + strings.Repeat("  ? []\n  : {}\n", 1500),
		"problems with a long name": many.String(),
	} {
		_, err := f.owner.Deploy(ctx, "shop", sp, nil)
		if err == nil {
			t.Fatalf("%s: deployed", what)
		}
		if n := len(err.Error()); n > textcap.Error+200 {
			t.Errorf("%s: an answer of %d bytes", what, n)
		}
	}
	for _, e := range auditEntries(t, f, org, "deploy.failed") {
		b, _ := json.Marshal(e.Data)
		if len(b) > textcap.Error+500 {
			t.Errorf("a deploy.failed entry of %d bytes", len(b))
		}
	}
	if len(auditEntries(t, f, org, "deploy.failed")) == 0 {
		t.Error("no deploy.failed entry")
	}
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: "test.bounded",
		Data: map[string]any{"error": strings.Repeat("e", 1<<20), "reason": strings.Repeat("r", 1<<20), "other": "x"}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range auditEntries(t, f, org, "test.bounded") {
		for _, k := range []string{"error", "reason"} {
			if s, _ := e.Data[k].(string); len(s) > textcap.Error || !strings.HasSuffix(s, textcap.Marker) {
				t.Errorf("an audit entry's %s of %d bytes", k, len(s))
			}
		}
	}
}

// Every answer's error goes through textcap: an ErrorBody's Error is a
// constant or textcap.Cut of the text.
func TestAnswerErrorsAreCut(t *testing.T) {
	p := mustCheckAPI(t, "")
	for _, file := range p.files {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || p.info.TypeOf(lit) == nil || p.info.TypeOf(lit).String() != "github.com/TheSphynxoid/sheerglass/internal/api.ErrorBody" {
				return true
			}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					t.Errorf("%s: an ErrorBody without field names", p.at(lit))
					continue
				}
				if id, _ := kv.Key.(*ast.Ident); id == nil || id.Name != "Error" {
					continue
				}
				if tv := p.info.Types[kv.Value]; tv.Value != nil {
					continue // a constant
				}
				call, ok := kv.Value.(*ast.CallExpr)
				sel, _ := func() (*ast.SelectorExpr, bool) {
					if !ok {
						return nil, false
					}
					s, ok := call.Fun.(*ast.SelectorExpr)
					return s, ok
				}()
				if sel == nil || sel.Sel.Name != "Cut" || p.info.Uses[sel.Sel] == nil || p.info.Uses[sel.Sel].Pkg().Path() != "github.com/TheSphynxoid/sheerglass/internal/textcap" {
					t.Errorf("%s: an answer's error not cut: use textcap.Cut", p.at(kv.Value))
				}
			}
			return true
		})
	}
}

// A body that nests arrays and objects deeper than any request does is
// refused before anything reads it further, by a stranger's route too, and
// its check costs a small multiple of its size: no stack grows with it
// (a goroutine past 16 MiB of stack would end the test binary) and little
// is allocated.
func TestNestingIsBounded(t *testing.T) {
	f := newFixture(t, time.Second)
	old := debug.SetMaxStack(16 << 20)
	defer debug.SetMaxStack(old)
	// A stranger's route reads no more than maxStrangerBody.
	for what, body := range map[string][]byte{
		"arrays":  bytes.Repeat([]byte("["), maxStrangerBody),
		"objects": bytes.Repeat([]byte(`{"account":`), maxStrangerBody/11),
		"in a field": append([]byte(`{"account":"x","password":`),
			bytes.Repeat([]byte("["), maxStrangerBody-40)...),
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		res, err := http.Post(f.http.URL+"/v1/signin", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		runtime.ReadMemStats(&after)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "nests") {
			t.Errorf("%s: %d %.200s", what, res.StatusCode, raw)
		}
		if n := after.TotalAlloc - before.TotalAlloc; n > 16*uint64(len(body)) {
			t.Errorf("%s: %d MiB allocated for a body of %d MiB", what, n>>20, len(body)>>20)
		}
	}
}
