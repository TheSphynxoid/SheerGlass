package ciauth

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const releaseRev = "0123456789abcdef0123456789abcdef01234567"

func shopWorkflow() WorkflowInput {
	return WorkflowInput{
		Server: "https://sg.example.net", OrgID: "default", App: "shop", Branch: "main", Environment: "production",
		Registry: "ghcr.io/acme", WorkflowPath: ".github/workflows/deploy.yml",
		Builds: []WorkflowBuild{
			{Service: "api", Context: "api", Dockerfile: "Dockerfile.prod"},
			{Service: "web", Context: ".", Dockerfile: "Dockerfile"},
		},
		ActionRef: "TheSphynxoid/SheerGlass/action@" + releaseRev, Version: "v0.19.0",
	}
}

type workflowYAML struct {
	On struct {
		Push struct {
			Branches []string `yaml:"branches"`
		} `yaml:"push"`
	} `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress bool   `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		RunsOn      string `yaml:"runs-on"`
		Environment string `yaml:"environment"`
		Steps       []struct {
			ID   string            `yaml:"id"`
			Uses string            `yaml:"uses"`
			With map[string]string `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func parseWorkflow(t *testing.T, s string) workflowYAML {
	t.Helper()
	var w workflowYAML
	if err := yaml.Unmarshal([]byte(s), &w); err != nil {
		t.Fatalf("the template does not parse: %v\n%s", err, s)
	}
	return w
}

func TestWorkflowTemplate(t *testing.T) {
	out := Workflow(shopWorkflow())
	w := parseWorkflow(t, out)
	if got := w.On.Push.Branches; len(got) != 1 || got[0] != "main" {
		t.Errorf("on.push.branches = %v, want [main]", got)
	}
	for k, v := range map[string]string{"contents": "read", "packages": "write", "id-token": "write"} {
		if w.Permissions[k] != v {
			t.Errorf("permissions.%s = %q, want %s", k, w.Permissions[k], v)
		}
	}
	if len(w.Permissions) != 3 {
		t.Errorf("permissions = %v, want those three alone", w.Permissions)
	}
	if w.Concurrency.Group != "sheerglass-shop" || w.Concurrency.CancelInProgress {
		t.Errorf("concurrency = %+v, want group sheerglass-shop, no cancelling", w.Concurrency)
	}
	job, ok := w.Jobs["deploy"]
	if !ok || len(w.Jobs) != 1 {
		t.Fatalf("jobs = %v, want deploy alone", w.Jobs)
	}
	if job.RunsOn != "ubuntu-latest" || job.Environment != "production" {
		t.Errorf("job runs-on %q, environment %q", job.RunsOn, job.Environment)
	}
	var builds []string
	var action map[string]string
	var actionUses string
	for _, s := range job.Steps {
		switch {
		case strings.HasPrefix(s.Uses, "docker/build-push-action@"):
			builds = append(builds, s.ID)
			if s.With["push"] != "true" {
				t.Errorf("build %s does not push", s.ID)
			}
		case strings.HasPrefix(s.Uses, "docker/login-action@"):
			if s.With["registry"] != "ghcr.io" || s.With["username"] != "${{ github.actor }}" || s.With["password"] != "${{ secrets.GITHUB_TOKEN }}" {
				t.Errorf("login = %v", s.With)
			}
		case strings.HasPrefix(s.Uses, "TheSphynxoid/SheerGlass/action@"):
			action, actionUses = s.With, s.Uses
		}
	}
	if strings.Join(builds, ",") != "build-api,build-web" {
		t.Errorf("build steps = %v, want build-api, build-web", builds)
	}
	for _, s := range job.Steps {
		if s.ID == "build-web" {
			if s.With["tags"] != "ghcr.io/acme/shop-web:${{ github.sha }}" || s.With["context"] != "." || s.With["file"] != "Dockerfile" {
				t.Errorf("build-web with = %v", s.With)
			}
		}
		if s.ID == "build-api" && (s.With["context"] != "api" || s.With["file"] != "api/Dockerfile.prod") {
			t.Errorf("build-api with = %v", s.With)
		}
	}
	if !regexp.MustCompile(`^TheSphynxoid/SheerGlass/action@[0-9a-f]{40}$`).MatchString(actionUses) {
		t.Errorf("the Action is %q, want pinned by a 40-hex commit", actionUses)
	}
	if !strings.Contains(out, "uses: TheSphynxoid/SheerGlass/action@"+releaseRev+" # v0.19.0") {
		t.Errorf("the Action's line does not name its version:\n%s", out)
	}
	if action["server"] != "https://sg.example.net" || action["org"] != "default" || action["app"] != "shop" {
		t.Errorf("the Action's with = %v", action)
	}
	wantImages := "api=ghcr.io/acme/shop-api@${{ steps.build-api.outputs.digest }}\n" +
		"web=ghcr.io/acme/shop-web@${{ steps.build-web.outputs.digest }}\n"
	if action["images"] != wantImages {
		t.Errorf("images = %q, want %q", action["images"], wantImages)
	}
	if strings.Contains(out, "pull_request") {
		t.Error("the template names pull_request")
	}
	for _, want := range []string{"actions/checkout@v4", "docker/login-action@v3", "docker/build-push-action@v6",
		".github/workflows/deploy.yml", "pinned by commit SHA", "pin them by"} {
		if !strings.Contains(out, want) {
			t.Errorf("the template does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "development build") {
		t.Error("a release build's template says it is a development build")
	}
}

func TestWorkflowTemplateDevBuild(t *testing.T) {
	in := shopWorkflow()
	in.Version = "v0.19.0+3.gabcdef1"
	out := Workflow(in)
	parseWorkflow(t, out)
	if !strings.Contains(out, "development build") {
		t.Errorf("a development build's template does not say so:\n%s", out)
	}
}

// A value YAML would read as something else is quoted: an environment
// named "true" or "123", a branch starting with "#".
func TestWorkflowTemplateQuotes(t *testing.T) {
	in := shopWorkflow()
	in.Environment, in.Branch = "true", "#hotfix"
	in.Builds = in.Builds[:1]
	var raw map[string]any
	if err := yaml.Unmarshal([]byte(Workflow(in)), &raw); err != nil {
		t.Fatal(err)
	}
	job := raw["jobs"].(map[string]any)["deploy"].(map[string]any)
	if got, ok := job["environment"].(string); !ok || got != "true" {
		t.Errorf("environment = %#v, want the string true", job["environment"])
	}
	branches := raw["on"].(map[string]any)["push"].(map[string]any)["branches"].([]any)
	if len(branches) != 1 || branches[0] != "#hotfix" {
		t.Errorf("branches = %#v, want [#hotfix]", branches)
	}
	in.Environment = "123"
	if err := yaml.Unmarshal([]byte(Workflow(in)), &raw); err != nil {
		t.Fatal(err)
	}
	job = raw["jobs"].(map[string]any)["deploy"].(map[string]any)
	if got, ok := job["environment"].(string); !ok || got != "123" {
		t.Errorf("environment = %#v, want the string 123", job["environment"])
	}
}

// No environment: the job names none.
func TestWorkflowTemplateNoEnvironment(t *testing.T) {
	in := shopWorkflow()
	in.Environment = ""
	out := Workflow(in)
	if strings.Contains(out, "environment:") {
		t.Errorf("a rule with no environment gave a job with one:\n%s", out)
	}
	parseWorkflow(t, out)
}

func TestActionRef(t *testing.T) {
	ref, dev := ActionRef()
	// A test binary carries no vcs.revision.
	if !strings.HasPrefix(ref, "TheSphynxoid/SheerGlass/action@") || !dev {
		t.Errorf("ActionRef() = %q, %v; want the Action's path, dev", ref, dev)
	}
	for _, c := range []struct {
		rev, version string
		dev          bool
	}{
		{releaseRev, "v0.19.0", false},
		{releaseRev, "v0.19.0+2.g0123456", true},
		{releaseRev, "", true},
		{"", "v0.19.0", true},
		{"short", "v0.19.0", true},
	} {
		ref, dev := actionRef(c.rev, c.version)
		if dev != c.dev {
			t.Errorf("actionRef(%q, %q) dev = %v, want %v", c.rev, c.version, dev, c.dev)
		}
		if !c.dev && ref != "TheSphynxoid/SheerGlass/action@"+releaseRev {
			t.Errorf("actionRef(%q, %q) = %q", c.rev, c.version, ref)
		}
	}
}
