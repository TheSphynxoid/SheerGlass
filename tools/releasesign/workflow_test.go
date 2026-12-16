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

// Other holds the keys that are none of those above it. In the signing job
// there may be none: "if", "continue-on-error", "shell", "defaults" and
// "container" can switch a check off or change what runs it.
type workflowStep struct {
	ID, Name, Uses, Run string
	With, Env           map[string]string
	Other               map[string]any `yaml:",inline"`
}

type workflowJob struct {
	Needs, Permissions any
	RunsOn             any `yaml:"runs-on"`
	TimeoutMinutes     any `yaml:"timeout-minutes"`
	Environment        string
	Steps              []workflowStep
	Other              map[string]any `yaml:",inline"`
}

type workflow struct {
	Name            string
	On, Permissions any
	Jobs            map[string]workflowJob
	Other           map[string]any `yaml:",inline"`
}

// TestSigningJobRunsNothingFromTheBuild keeps the job that holds the signing
// key from running anything the build job made. The build runs every test and
// every dependency; if one of them is bad, it must not get at the key.
func TestSigningJobRunsNothingFromTheBuild(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	w := parseWorkflow(t, b)
	job := w.Jobs["publish"]
	if job.Environment != "release" {
		t.Fatal("release.yml has no publish job in the release environment")
	}
	problems := func(file string) []string {
		w := parseWorkflow(t, []byte(file))
		return slices.Concat(otherKeys("the workflow", w.Other), signingJobProblems(w.Jobs["publish"]), secretProblems(file))
	}
	for _, p := range problems(string(b)) {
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
	const (
		jobStart  = "    environment: release\n"
		rulesStep = "      - name: Check the rules again\n"
		signStep  = "      - name: Sign\n"
		toolRule  = `          "$RUNNER_TEMP/tool/releasesign" patch-rule`
	)
	for name, change := range map[string][2]string{
		"a failed check is ignored":        {rulesStep, rulesStep + "        continue-on-error: true\n"},
		"a check is switched off":          {rulesStep, rulesStep + "        if: false\n"},
		"it signs after a failed check":    {signStep, signStep + "        if: always()\n"},
		"a step gets another shell":        {rulesStep, rulesStep + "        shell: bash {0}\n"},
		"a step runs in another folder":    {rulesStep, rulesStep + "        working-directory: dist\n"},
		"the job gets another shell":       {jobStart, jobStart + "    defaults:\n      run:\n        shell: bash {0}\n"},
		"the workflow gets another shell":  {"permissions: {}\n", "permissions: {}\ndefaults:\n  run:\n    shell: bash {0}\n"},
		"the job runs in a container":      {jobStart, jobStart + "    container: example.net/x\n"},
		"the job may fail":                 {jobStart, jobStart + "    continue-on-error: true\n"},
		"a comment hides no next line":     {toolRule, "          # why \\\n          sh x\n" + toolRule},
		"a # behind a \\ hides no command": {toolRule, "          test -f x \\\n          # why\n          sh x\n" + toolRule},
		"a # in quotes hides no command":   {toolRule, "          echo \"\n          # $(sh x)\"\n" + toolRule},
		"a secret in a script's comment":   {toolRule, "          # ${{ secrets.RELEASE_SIGNING_KEY }}\n" + toolRule},
		"a secret in brackets":             {"          GH_TOKEN: ", "          K: ${{ secrets [format('{0}', 'X')] }}\n          GH_TOKEN: "},
		"a called workflow gets them":      {"jobs:\n", "jobs:\n  other:\n    uses: ./x.yml\n    secrets: inherit\n"},
		"the job gets the key":             {"    environment: release\n", "    environment: release\n    env:\n      K: ${{ secrets.RELEASE_SIGNING_KEY }}\n"},
		"an action gets the key":           {"          persist-credentials: false\n", "          persist-credentials: false\n          token: ${{ secrets.RELEASE_SIGNING_KEY }}\n"},
		"a step gets every secret":         {"          GH_TOKEN: ", "          ALL: ${{ toJSON(secrets) }}\n          GH_TOKEN: "},
		"another step gets it too":         {"          GH_TOKEN: ", "          RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}\n          GH_TOKEN: "},
		"jobs inherit it":                  {"permissions: {}\n", "permissions: {}\nenv:\n  K: ${{ secrets['RELEASE_SIGNING_KEY'] }}\n"},
	} {
		changed := strings.Replace(string(b), change[0], change[1], 1)
		if changed == string(b) || len(problems(changed)) == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}

	// What is no mistake.
	for name, change := range map[string][2]string{
		"a comment in a script":     {toolRule, "          # It doesn't hurt; sh x > y, and secrets.\n" + toolRule},
		"the word in a step's name": {rulesStep, "      - name: No secrets here, only the rules\n"},
		"a comment behind the key":  {"RELEASE_SIGNING_KEY }}\n", "RELEASE_SIGNING_KEY }} # of this environment\n"},
		"a timeout":                 {jobStart, jobStart + "    timeout-minutes: 20\n"},
	} {
		changed := strings.Replace(string(b), change[0], change[1], 1)
		if changed == string(b) {
			t.Errorf("%s: nothing changed", name)
		}
		for _, p := range problems(changed) {
			t.Errorf("%s: %s", name, p)
		}
	}
}

func otherKeys(where string, other map[string]any) (problems []string) {
	for k := range other {
		problems = append(problems, fmt.Sprintf("%s has the key %q, which can change what the signing job runs. If it can't, add it to the types in this test", where, k))
	}
	return problems
}

// script returns what the shell runs of a step: lines that end in \ joined
// with the next, and no comment lines. A # within quotes starts no comment.
func script(run string) string {
	kept, joined := "", false
	for _, l := range strings.Split(run, "\n") {
		quoted := strings.Count(kept, `"`)%2 != 0 || strings.Count(kept, "'")%2 != 0
		if !joined && !quoted && strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		joined = strings.HasSuffix(l, `\`) && !strings.HasSuffix(l, `\\`)
		if joined {
			kept += strings.TrimSuffix(l, `\`) + " "
		} else {
			kept += l + "\n"
		}
	}
	return strings.TrimSuffix(kept, "\n")
}

// secretProblems looks through the whole file: the signing key is the only
// secret in it, and only the step Sign gets it.
func secretProblems(file string) (problems []string) {
	step, found := "", 0
	for i, l := range strings.Split(file, "\n") {
		if strings.HasPrefix(l, "      - ") {
			step = l
		}
		// In a script, an expression is filled in within a comment too.
		comment := strings.HasPrefix(strings.TrimSpace(l), "#") && !strings.Contains(l, "${{")
		if comment || !usesSecrets.MatchString(l) {
			continue
		}
		if found++; !keyLine.MatchString(l) || step != "      - name: Sign" {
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
		before += script(s.Run) + "\n"
	}
	for _, want := range []string{
		`at=$(git ls-remote origin "refs/tags/$GITHUB_REF_NAME" "refs/tags/$GITHUB_REF_NAME^{}" | tail -n 1 | cut -f 1)`,
		`echo "The tag points to ${at:-nothing}, and this job signs $GITHUB_SHA"` + "\n" + `test "$at" = "$GITHUB_SHA"`,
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
	return parseWorkflow(t, b).Jobs
}

func parseWorkflow(t *testing.T, b []byte) workflow {
	t.Helper()
	var w workflow
	if err := yaml.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w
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
	usesSecrets = regexp.MustCompile(`(?i)\bsecrets\s*(\.\s*[\w*]|\[)|\(\s*secrets\s*[,)]|\bsecrets:\s*inherit`)
	keyLine     = regexp.MustCompile(`^ {10}RELEASE_SIGNING_KEY: \$\{\{ secrets\.RELEASE_SIGNING_KEY \}\}( +#.*)?$`)
	nextCommand = regexp.MustCompile("[;&|\n`(]+( *do )?")
)

func signingJobProblems(job workflowJob) (problems []string) {
	built, unpacked, checked := false, false, false
	problems = otherKeys("the signing job", job.Other)
	for i, s := range job.Steps {
		bad := func(format string, args ...any) {
			problems = append(problems, fmt.Sprintf("step %d (%s%s): ", i+1, s.Name, s.Uses)+fmt.Sprintf(format, args...))
		}
		for _, p := range otherKeys("it", s.Other) {
			bad("%s", p)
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
			run := script(s.Run)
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
