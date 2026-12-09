package api

import (
	"context"
	"testing"
)

// olderBuild returns the WarnOlderBuild warnings of the status.
func olderBuild(t *testing.T, f *fixture) []Warning {
	t.Helper()
	var out []Warning
	for _, w := range statusWarnings(t, f) {
		if w.Kind == WarnOlderBuild {
			out = append(out, w)
		}
	}
	return out
}

// reportWeb reports sg-a-web running at build version bv.
func reportWeb(t *testing.T, f *fixture, g int64, bv int) {
	t.Helper()
	rep := Report{Generation: g, Containers: []ContainerState{{Name: "sg-a-web", State: StateRunning, BuildVersion: bv}}}
	if err := f.node.Report(context.Background(), f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}

func TestStatusWarnsOlderBuild(t *testing.T) {
	f, _, g := rollingFixture(t)
	// A legacy node: its containers carry no build version, and it is not
	// warned about.
	reportWeb(t, f, g, 0)
	if ws := olderBuild(t, f); len(ws) != 0 {
		t.Fatalf("legacy node warned: %+v", ws)
	}
	a := rollOn(t, f, g)
	reportWeb(t, f, a.Generation, 0)
	ws := olderBuild(t, f)
	want := Warning{Kind: "older-build", Key: "a", Message: "built by an older SheerGlass; applies at the next deploy"}
	if len(ws) != 1 || ws[0] != want {
		t.Fatalf("warnings %+v, want [%+v]", ws, want)
	}
	reportWeb(t, f, a.Generation, 1)
	if ws := olderBuild(t, f); len(ws) != 0 {
		t.Errorf("warned after a current build: %+v", ws)
	}
}
