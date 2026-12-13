package api

import (
	"context"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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

// reportWeb reports a's web running at build version bv.
func reportWeb(t *testing.T, f *fixture, g int64, bv int) {
	t.Helper()
	rep := Report{Generation: g, Containers: []ContainerState{{Name: objName(t, f.st, org, "a", "web"), State: StateRunning, BuildVersion: bv}}}
	if err := f.node.Report(context.Background(), f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}

// atBuild makes resolve.BuildVersion v for the test.
func atBuild(t *testing.T, v int) {
	t.Helper()
	was := resolve.BuildVersion
	resolve.BuildVersion = v
	t.Cleanup(func() { resolve.BuildVersion = was })
}

func TestStatusWarnsOlderBuild(t *testing.T) {
	atBuild(t, 2) // before the fixture, so it is restored after the server stops
	f, _, g := rollingFixture(t)
	// A legacy node is not warned about, whatever it reports.
	reportWeb(t, f, g, 1)
	if ws := olderBuild(t, f); len(ws) != 0 {
		t.Fatalf("legacy node warned: %+v", ws)
	}
	a := rollOn(t, f, g)
	reportWeb(t, f, a.Generation, 1) // a pre-U1 container, or one of build 1
	ws := olderBuild(t, f)
	want := Warning{Kind: "older-build", Key: "a", Message: "built by an older SheerGlass; applies at the next deploy"}
	if len(ws) != 1 || ws[0] != want {
		t.Fatalf("warnings %+v, want [%+v]", ws, want)
	}
	reportWeb(t, f, a.Generation, 2)
	if ws := olderBuild(t, f); len(ws) != 0 {
		t.Errorf("warned after a current build: %+v", ws)
	}
}
