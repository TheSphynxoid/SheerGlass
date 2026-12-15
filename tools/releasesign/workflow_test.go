package main

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type workflowStep struct {
	Name, Uses, Run string
	With, Env       map[string]string
}

type workflowJob struct {
	Environment string
	Steps       []workflowStep
}

// TestSigningJobRunsNothingFromTheBuild keeps the job that holds the signing
// key from running anything the build job made. The build runs every test and
// every dependency; if one of them is bad, it must not get at the key.
func TestSigningJobRunsNothingFromTheBuild(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	job := parseJobs(t, b)["publish"]
	if job.Environment != "release" {
		t.Fatal("release.yml has no publish job in the release environment")
	}
	for _, p := range signingJobProblems(job) {
		t.Error(p)
	}

	// The mistakes it is there for.
	find := func(s []workflowStep, what string) int {
		i := slices.IndexFunc(s, func(s workflowStep) bool { return strings.Contains(s.Uses+s.Run, what) })
		if i < 0 {
			t.Fatalf("no step with %q", what)
		}
		return i
	}
	for name, change := range map[string]func(s []workflowStep) []workflowStep{
		"the tool is built after the download": func(s []workflowStep) []workflowStep {
			i := find(s, "go build")
			build := s[i]
			s = slices.Delete(s, i, i+1)
			return slices.Insert(s, find(s, "download-artifact")+1, build)
		},
		"unpacked over the checkout": func(s []workflowStep) []workflowStep {
			s[find(s, "download-artifact")].With = map[string]string{"name": "release", "path": "."}
			return s
		},
		"unpacked where the default is": func(s []workflowStep) []workflowStep {
			s[find(s, "download-artifact")].With = map[string]string{"name": "release"}
			return s
		},
		"a script runs afterwards": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: "sh scripts/x.sh"})
		},
		"a file of the artifact runs": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: `"$RUNNER_TEMP/artifact/tool" x`})
		},
		"a script runs behind another command": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: "test -f x && sh x"})
		},
		"a script's output is used": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: "x=$(sh x)"})
		},
		"an action runs afterwards": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Uses: "./action"})
		},
		"another step gets the key": func(s []workflowStep) []workflowStep {
			s[0].Env = map[string]string{"K": "${{ secrets.RELEASE_SIGNING_KEY }}"}
			return s
		},
	} {
		if len(signingJobProblems(workflowJob{Steps: change(slices.Clone(job.Steps))})) == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}
}

// The notice is compared with the commit, not with a file the artifact could
// have replaced, and the rules run again on the tags of that moment.
func TestSigningJobChecksAgain(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	steps := parseJobs(t, b)["publish"].Steps
	if steps[0].With["fetch-depth"] != "0" {
		t.Error("the rules need every tag and branch: fetch-depth 0")
	}
	before := ""
	for _, s := range steps {
		if s.Name == "Sign" {
			break
		}
		before += s.Run + "\n"
	}
	for _, want := range []string{
		`git show "$GITHUB_SHA:release/security.json" | cmp - dist/security-notice.json`,
		`"$RUNNER_TEMP/releasesign" patch-rule --tag "$GITHUB_REF_NAME"`,
		`"$RUNNER_TEMP/releasesign" branch-rule --tag "$GITHUB_REF_NAME"`,
		`"$RUNNER_TEMP/releasesign" notice-rule --tag "$GITHUB_REF_NAME"`,
	} {
		if !strings.Contains(before, want+"\n") {
			t.Errorf("before it signs, the job does not run %s", want)
		}
	}
}

func parseJobs(t *testing.T, b []byte) map[string]workflowJob {
	t.Helper()
	var w struct{ Jobs map[string]workflowJob }
	if err := yaml.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w.Jobs
}

const unpackedTo = "${{ runner.temp }}/artifact"

// What a command may start with once the artifact is there. Each of these
// only reads it, or is the tool built before it came.
var (
	readsOnly   = regexp.MustCompile(`^(mkdir|cp|cmp|test|for|done|git show|gh release create|"\$RUNNER_TEMP/releasesign")( |$)|^[a-z]+=$`)
	nextCommand = regexp.MustCompile("[;&|\n`(]+( *do )?")
)

func signingJobProblems(job workflowJob) (problems []string) {
	built, unpacked := false, false
	for i, s := range job.Steps {
		bad := func(format string, args ...any) {
			problems = append(problems, fmt.Sprintf("step %d (%s%s): ", i+1, s.Name, s.Uses)+fmt.Sprintf(format, args...))
		}
		for _, v := range s.Env {
			if strings.Contains(v, "RELEASE_SIGNING_KEY") && s.Name != "Sign" {
				bad("only the step Sign may see the signing key")
			}
		}
		if strings.Contains(s.Run, "secrets.") {
			bad("a secret is written into the command")
		}
		switch {
		case strings.HasPrefix(s.Uses, "actions/download-artifact@"):
			if !built {
				bad("the release tool must be built before the artifact is there")
			}
			if s.With["path"] != unpackedTo {
				bad("the artifact must go to %s, not over the checkout", unpackedTo)
			}
			unpacked = true
		case !unpacked:
			built = built || strings.Contains(s.Run, `go build -o "$RUNNER_TEMP/releasesign" ./tools/releasesign`)
		case s.Uses != "":
			bad("no action may run once the artifact is there")
		default:
			run := strings.ReplaceAll(s.Run, "\\\n", " ")
			for _, c := range nextCommand.Split(run, -1) {
				c = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c), "do ")), "$")
				if c != "" && c != "do" && !readsOnly.MatchString(c) {
					bad("%q may run something from the artifact", c)
				}
			}
		}
	}
	if !unpacked {
		problems = append(problems, "no step downloads the artifact")
	}
	return problems
}

// The signing job takes the files by name, so a file that release.sh adds
// must be named there too.
func TestSigningJobTakesEveryFile(t *testing.T) {
	script, err := os.ReadFile("../../scripts/release.sh")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"SHA256SUMS", "release.json", "signing-keys.pub", "signing-keys.pub.sig"}
	for _, m := range regexp.MustCompile(`(?m)^\s*cp .* "?dist/([a-z][^"\s]*)"?$`).FindAllStringSubmatch(string(script), -1) {
		if strings.Contains(m[1], "$arch") {
			want = append(want, strings.ReplaceAll(m[1], "$arch", "amd64"), strings.ReplaceAll(m[1], "$arch", "arm64"))
		} else {
			want = append(want, m[1])
		}
	}
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range parseJobs(t, b)["publish"].Steps {
		if m := regexp.MustCompile(`(?s)for f in (.*?); do`).FindStringSubmatch(s.Run); m != nil {
			got = strings.Fields(strings.ReplaceAll(m[1], "\\\n", " "))
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the signing job takes\n%v\nand release.sh makes\n%v", got, want)
	}
}
