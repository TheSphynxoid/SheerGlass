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
	ID, Name, Uses, Run string
	With, Env           map[string]string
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
	for _, p := range append(signingJobProblems(job), secretProblems(string(b))...) {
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
		"the tool is replaced by a file of the artifact": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: `cp "$RUNNER_TEMP/artifact/dist/x" "$RUNNER_TEMP/tool/releasesign"`})
		},
		"the artifact is copied over the checkout": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: `cp -r "$RUNNER_TEMP/artifact/." .`})
		},
		"a file is written with >": func(s []workflowStep) []workflowStep {
			return append(s, workflowStep{Run: `git show x >"$RUNNER_TEMP/tool/releasesign"`})
		},
		"the tool lies above the artifact": func(s []workflowStep) []workflowStep {
			for i := range s {
				s[i].Run = strings.ReplaceAll(s[i].Run, "/tool/", "/")
			}
			return s
		},
		"the tool runs before its hash is checked": func(s []workflowStep) []workflowStep {
			i := find(s, "ls-remote")
			s[i].Run = strings.Replace(s[i].Run, toolCheck+"\n", "", 1)
			return s
		},
		"the tool gets the key before its hash is checked": func(s []workflowStep) []workflowStep {
			i := find(s, " sign ")
			s[i].Run = strings.Replace(s[i].Run, toolCheck+"\n", "", 1)
			return s
		},
		"the hash is not the one taken before the download": func(s []workflowStep) []workflowStep {
			i := find(s, " sign ")
			s[i].Env = map[string]string{"TOOL_SHA256": "x"}
			return s
		},
	} {
		if len(signingJobProblems(workflowJob{Steps: change(slices.Clone(job.Steps))})) == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}
	for name, change := range map[string][2]string{
		"the job gets the key":     {"    environment: release\n", "    environment: release\n    env:\n      K: ${{ secrets.RELEASE_SIGNING_KEY }}\n"},
		"an action gets the key":   {"          persist-credentials: false\n", "          persist-credentials: false\n          token: ${{ secrets.RELEASE_SIGNING_KEY }}\n"},
		"a step gets every secret": {"          GH_TOKEN: ", "          ALL: ${{ toJSON(secrets) }}\n          GH_TOKEN: "},
		"another step gets it too": {"          GH_TOKEN: ", "          RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}\n          GH_TOKEN: "},
		"jobs inherit it":          {"permissions: {}\n", "permissions: {}\nenv:\n  K: ${{ secrets['RELEASE_SIGNING_KEY'] }}\n"},
	} {
		changed := strings.Replace(string(b), change[0], change[1], 1)
		if changed == string(b) || len(secretProblems(changed)) == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}
}

// secretProblems looks through the whole file: the signing key is the only
// secret in it, and only the step Sign gets it.
func secretProblems(file string) (problems []string) {
	const key = "          RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}"
	step, found := "", 0
	for i, l := range strings.Split(file, "\n") {
		if strings.HasPrefix(l, "      - ") {
			step = l
		}
		if strings.HasPrefix(strings.TrimSpace(l), "#") || !strings.Contains(strings.ToLower(l), "secrets") {
			continue
		}
		if found++; l != key || step != "      - name: Sign" {
			problems = append(problems, fmt.Sprintf("line %d: only the step Sign may name a secret, and only the signing key", i+1))
		}
	}
	if found != 1 {
		problems = append(problems, fmt.Sprintf("secrets are named %d times, want once", found))
	}
	return problems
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
		`at=$(git ls-remote origin "refs/tags/$GITHUB_REF_NAME" "refs/tags/$GITHUB_REF_NAME^{}" | tail -n 1 | cut -f 1)`,
		`test "$at" = "$GITHUB_SHA"`,
		`git show "$GITHUB_SHA:release/security.json" | cmp - dist/security-notice.json`,
		`"$RUNNER_TEMP/tool/releasesign" patch-rule --tag "$GITHUB_REF_NAME"`,
		`"$RUNNER_TEMP/tool/releasesign" branch-rule --tag "$GITHUB_REF_NAME"`,
		`"$RUNNER_TEMP/tool/releasesign" notice-rule --tag "$GITHUB_REF_NAME"`,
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

const (
	unpackedTo = "${{ runner.temp }}/artifact"
	toolCheck  = `echo "$TOOL_SHA256  $RUNNER_TEMP/tool/releasesign" | sha256sum -c -`
)

// What a command may start with once the artifact is there. Each of these
// only reads it, or is the tool built before it came.
var (
	readsOnly   = regexp.MustCompile(`^(mkdir|cmp|test|for|done|echo|sha256sum -c|tail|cut|git show|git ls-remote|gh release create|"\$RUNNER_TEMP/tool/releasesign")( |$)|^[a-z]+=$`)
	mayCopy     = regexp.MustCompile(`^cp "\$RUNNER_TEMP/artifact/(dist/\$f" dist/|release-notes\.md" "\$RUNNER_TEMP/")$`)
	nextCommand = regexp.MustCompile("[;&|\n`(]+( *do )?")
)

func signingJobProblems(job workflowJob) (problems []string) {
	built, unpacked, checked := false, false, false
	for i, s := range job.Steps {
		bad := func(format string, args ...any) {
			problems = append(problems, fmt.Sprintf("step %d (%s%s): ", i+1, s.Name, s.Uses)+fmt.Sprintf(format, args...))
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
			built = built || s.ID == "tool" && strings.Contains(s.Run, `go build -o "$RUNNER_TEMP/tool/releasesign" ./tools/releasesign`)
		case s.Uses != "":
			bad("no action may run once the artifact is there")
		default:
			run := strings.ReplaceAll(s.Run, "\\\n", " ")
			if strings.Contains(run, ">") {
				bad("it writes a file")
			}
			if strings.HasPrefix(run, toolCheck+"\n") && s.Env["TOOL_SHA256"] == "${{ steps.tool.outputs.sha256 }}" {
				checked = true
			} else if strings.Contains(run, "RUNNER_TEMP/tool/") && !checked || s.Name == "Sign" {
				bad("the tool's hash must be checked first")
			}
			for _, c := range nextCommand.Split(run, -1) {
				c = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c), "do ")), "$")
				if c != "" && c != "do" && !readsOnly.MatchString(c) && !mayCopy.MatchString(c) {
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
