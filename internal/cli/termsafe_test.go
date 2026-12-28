package cli

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const evil = "x\x1b[2J\u009b\x7f\nThe audit log only grew\tz"

// poison sets every string of v to evil, with one element in each list.
func poison(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		poison(v.Elem())
	case reflect.String:
		v.SetString(evil)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && v.Field(i).Type().PkgPath() != "time" {
				poison(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			poison(v.Index(i))
		}
	}
}

func poisoned[T any]() T {
	var v T
	poison(reflect.ValueOf(&v).Elem())
	return v
}

// The main commands show a server's text with nothing in it that a terminal
// acts on, and no line of its own.
func TestServerTextIsEscaped(t *testing.T) {
	h := newHarness(t)
	for path, v := range map[string]any{
		"GET /v1/status":         poisoned[api.Status](),
		"GET /v1/apps":           poisoned[[]api.AppSummary](),
		"GET /v1/ps":             poisoned[[]api.PSRow](),
		"GET /v1/audit":          poisoned[api.AuditResponse](),
		"GET /v1/platform/nodes": poisoned[[]api.PlatformNode](),
		"GET /v1/runs/r1":        poisoned[api.RunInfo](),
		"GET /v1/apps/x":         poisoned[api.AppDetail](),
		"GET /v1/apps/x/access":  poisoned[[]api.ServiceAccess](),
	} {
		h.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, v) })
	}
	for _, args := range [][]string{{"status"}, {"apps"}, {"ps"}, {"audit"}, {"platform", "nodes"}, {"runs", "show", "r1"}, {"app", "x"}, {"access", "show", "x"}} {
		h.reset()
		h.run(args...)
		out := h.stdout.String() + h.stderr.String()
		if strings.ContainsAny(out, "\x1b\u009b\x7f") {
			t.Errorf("%v prints a control code: %q", args, out)
		}
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "The audit log only grew") {
				t.Errorf("%v prints a line of the server's: %q", args, l)
			}
		}
		// The node tables (main's narrowTable) drop a control code where the
		// others show it escaped: either way the terminal acts on nothing.
		if !strings.Contains(out, `\u001b`) && !strings.Contains(out, "x[2J The audit log only grew") {
			t.Errorf("%v shows nothing of it: %q", args, out)
		}
	}
}

// A change of who may reach a service shows the server's text (both sides
// of its plan, what it opens and closes, the deployment and its warnings,
// a failed deployment's error) with nothing a terminal acts on and no line
// of its own.
func TestAccessChangeTextIsEscaped(t *testing.T) {
	h := newHarness(t)
	answer := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dry_run") == "true" {
			writeJSON(w, poisoned[api.AccessPlan]())
			return
		}
		writeJSON(w, poisoned[api.AccessChangeResponse]())
	}
	h.mux.HandleFunc("PUT /v1/apps/x/access/web", answer)
	h.mux.HandleFunc("DELETE /v1/apps/x/access/web", answer)
	h.mux.HandleFunc("GET /v1/deployments/{id...}", func(w http.ResponseWriter, r *http.Request) {
		d := poisoned[api.DeploymentStatus]()
		d.State = api.DeployFailed
		writeJSON(w, d)
	})
	for _, args := range [][]string{
		{"access", "set", "x", "web", "--everybody", "--yes"},
		{"access", "clear", "x", "web", "--yes"},
		{"access", "set", "x", "web", "--entry", "ips=203.0.113.0/24"},
	} {
		h.reset()
		h.run(args...)
		out := h.stdout.String() + h.stderr.String()
		if strings.ContainsAny(out, "\x1b\u009b\x7f") {
			t.Errorf("%v prints a control code: %q", args, out)
		}
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "The audit log only grew") {
				t.Errorf("%v prints a line of the server's: %q", args, l)
			}
		}
		if !strings.Contains(out, `\u001b`) {
			t.Errorf("%v shows nothing of it: %q", args, out)
		}
	}
}
