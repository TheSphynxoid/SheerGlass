package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// The plain-text diagnosis heads each section, names what was left out
// and why, and prints the spec's changes and the logs.
func TestPrintDiagnosis(t *testing.T) {
	d := &api.Diagnosis{
		App:       "galerie",
		At:        time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		Truncated: true,
		Omitted:   map[string]string{"audit": "needs audit.read"},
		AppInfo:   api.DiagApp{Name: "galerie", Status: "degraded", Nodes: []string{"box"}},
		SpecDiffs: api.DiagSpecDiffs{Previous: "d1", PreviousDiff: []spec.Change{
			{Path: "services.api.image", Kind: spec.ChangeChanged, Old: "a:1", New: "a:2"},
		}},
		Logs: []api.DiagLogs{{Service: "api", Lines: []string{"2026-12-15T09:59:00Z api panic: boom"}}},
	}
	var b strings.Builder
	printDiagnosis(&b, d)
	out := b.String()
	for _, want := range []string{
		"Diagnosis of galerie at 2026-12-15T10:00:00Z",
		"cut to fit",
		"Left out: audit (needs audit.read)",
		"== App", "status degraded, nodes box",
		"services.api.image: a:1 -> a:2",
		"since the last that succeeded: no earlier deployment",
		"== Logs of api", "panic: boom",
		"== Proposals", "none open",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
