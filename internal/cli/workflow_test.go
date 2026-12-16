package cli

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestReleaseWaitsForOtherSystems: self-update replaces the CLI on people's
// own computers, and only a Windows and a macOS runner can test that. A
// release waits for them; tools/releasesign checks that publish waits for
// every job.
func TestReleaseWaitsForOtherSystems(t *testing.T) {
	var jobs [2]any
	for i, file := range []string{"release.yml", "test.yml"} {
		b, err := os.ReadFile("../../.github/workflows/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var w struct {
			Jobs map[string]struct {
				Strategy struct{ Matrix map[string][]string }
				Steps    []struct{ Run string }
			}
		}
		var raw struct{ Jobs map[string]any }
		for _, into := range []any{&raw, &w} {
			// The matrix of another job holds numbers, which a string takes.
			if err := yaml.Unmarshal(b, into); err != nil {
				t.Fatal(err)
			}
		}
		j := w.Jobs["cli"]
		if os := j.Strategy.Matrix["os"]; !slices.Contains(os, "windows-latest") || !slices.Contains(os, "macos-latest") {
			t.Errorf("%s: the job cli runs on %q, want Windows and macOS", file, os)
		}
		if !slices.ContainsFunc(j.Steps, func(s struct{ Run string }) bool {
			return s.Run == "go test -timeout 15m ./internal/cli/ ./internal/release/"
		}) {
			t.Errorf("%s: the job cli does not run the CLI's tests", file)
		}
		jobs[i] = raw.Jobs["cli"]
	}
	a, _ := yaml.Marshal(jobs[0])
	b, _ := yaml.Marshal(jobs[1])
	if string(a) != string(b) {
		t.Error("the job cli differs between release.yml and test.yml")
	}
}
