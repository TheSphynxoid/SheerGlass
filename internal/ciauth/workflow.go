package ciauth

import (
	"fmt"
	"path"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ActionPath is the SheerGlass Action's path as a workflow's uses: names
// it, before the @ and its commit.
const ActionPath = "TheSphynxoid/SheerGlass/action"

// WorkflowInput is what the workflow template of one trust rule is
// written from (Ruling 16).
type WorkflowInput struct {
	Server, OrgID, App, Branch, Environment, Registry, WorkflowPath string
	Builds                                                          []WorkflowBuild // one per build service, name order
	ActionRef                                                       string          // TheSphynxoid/SheerGlass/action@<rev>
	Version                                                         string          // the server's version, for the comment
	Dev                                                             bool            // ActionRef's dev: a development build (a modified tree, say)
}

// WorkflowBuild is one build service as its spec gives it: its context
// and its Dockerfile, relative to the context ("" when the Dockerfile is
// inline in the spec).
type WorkflowBuild struct{ Service, Context, Dockerfile string }

var (
	commitRev    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	plainVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

// ActionRef is the Action's uses: reference for this binary: pinned by
// its vcs.revision, which on a release is the tag's commit. dev is true
// for a development build: no revision, a modified tree, or a version
// that is not a plain vMAJOR.MINOR.PATCH (one with "+"). With no
// revision the reference names main.
func ActionRef() (ref string, dev bool) {
	var rev, version string
	if bi, ok := debug.ReadBuildInfo(); ok {
		version = bi.Main.Version
		for _, s := range bi.Settings {
			switch {
			case s.Key == "vcs.revision":
				rev = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				version += "+dirty"
			}
		}
	}
	return actionRef(rev, version)
}

func actionRef(rev, version string) (string, bool) {
	if !commitRev.MatchString(rev) {
		return ActionPath + "@main", true
	}
	return ActionPath + "@" + rev, !plainVersion.MatchString(version)
}

// yq is s as a YAML scalar that reads back as the string s: plain where
// YAML allows it, quoted where it would read as something else (true,
// 123, a comment).
func yq(s string) string {
	b, err := yaml.Marshal(s)
	out := strings.TrimSuffix(string(b), "\n")
	if err != nil || strings.Contains(out, "\n") {
		return strconv.Quote(s)
	}
	return out
}

// CleanRepoPath reports whether p, a build's context as a spec gives it,
// is a clean path relative to the repository's root ("" is the root):
// not absolute, no URL (://), no expression text (${{), no control
// character, and nothing above the root once cleaned. The template
// writes it into the workflow as a build-push-action input, so anything
// else could build from outside the checkout or carry an expression
// GitHub would expand.
func CleanRepoPath(p string) bool { return cleanPathText(p) && withinRoot(p) }

// CleanDockerfile reports whether dockerfile, relative to context as a
// spec gives it, is a clean path that stays in the repository: its own
// text as CleanRepoPath wants it, and context joined to it nothing above
// the root.
func CleanDockerfile(context, dockerfile string) bool {
	return cleanPathText(dockerfile) && withinRoot(path.Join(context, dockerfile))
}

// cleanPathText checks p's text, before any cleaning (path.Clean would
// turn a :// into :/ and drop a leading / on a join).
func cleanPathText(p string) bool {
	return !strings.HasPrefix(p, "/") && !strings.Contains(p, "://") && !strings.Contains(p, "${{") &&
		!strings.ContainsFunc(p, isControl)
}

func withinRoot(p string) bool {
	c := path.Clean(p)
	return c != ".." && !strings.HasPrefix(c, "../")
}

// registryHost is the host part of a registry setting (host/namespace).
func registryHost(registry string) string {
	h, _, _ := strings.Cut(registry, "/")
	return h
}

// Workflow is the GitHub Actions workflow that builds in.Builds, pushes
// them to in.Registry and deploys them to in.App by digest through the
// SheerGlass Action, on a push to in.Branch. It holds no secret: the
// registry login uses the run's own GITHUB_TOKEN, and SheerGlass trusts
// the job's OIDC token through the rule.
//
// A value that holds expression text (${{) or a control character is
// refused, whichever field it is in: the template is meant to be
// committed as it is, and GitHub would expand an expression in it (or a
// line break would add YAML of its own). The caller checks its values
// first; this is the last guard.
func Workflow(in WorkflowInput) (string, error) {
	fields := []struct{ name, v string }{
		{"server", in.Server}, {"organisation", in.OrgID}, {"app", in.App}, {"branch", in.Branch},
		{"environment", in.Environment}, {"registry", in.Registry}, {"workflow path", in.WorkflowPath},
		{"Action reference", in.ActionRef}, {"version", in.Version},
	}
	for _, bd := range in.Builds {
		fields = append(fields, struct{ name, v string }{"service name", bd.Service},
			struct{ name, v string }{"build context of " + bd.Service, bd.Context},
			struct{ name, v string }{"Dockerfile of " + bd.Service, bd.Dockerfile})
	}
	for _, f := range fields {
		// The name is ours; the value is never echoed.
		if strings.Contains(f.v, "${{") {
			return "", fmt.Errorf("the workflow template refuses the %s: it holds expression text (${{)", f.name)
		}
		if strings.ContainsFunc(f.v, isControl) {
			return "", fmt.Errorf("the workflow template refuses the %s: it holds a control character", f.name)
		}
	}
	rev := in.ActionRef[strings.LastIndex(in.ActionRef, "@")+1:]
	dev := in.Dev || !commitRev.MatchString(rev) || !plainVersion.MatchString(in.Version)
	host := registryHost(in.Registry)
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	w("# Deploys %s to SheerGlass on a push to %s.", in.App, in.Branch)
	if in.WorkflowPath != "" {
		w("# Save it as %s: the trust rule allows that workflow alone.", in.WorkflowPath)
	}
	w("#")
	w("# No secret is stored for it: SheerGlass trusts this job's OIDC token")
	w("# (id-token: write) through the rule, and the registry login uses the")
	w("# run's own GITHUB_TOKEN.")
	w("#")
	w("# The SheerGlass Action is pinned by commit SHA: a tag can be moved, a")
	w("# commit cannot, and the Action fetches and runs the CLI that deploys")
	w("# (it checks the CLI's release signatures first).")
	if dev {
		if in.Version != "" {
			w("# This server is a development build (%s): the Action's reference below", in.Version)
		} else {
			w("# This server is a development build: the Action's reference below")
		}
		w("# is not a release's. Pin it to a release's commit before relying on it.")
	}
	w("# GitHub's and Docker's actions are written at their major tags; pin them by")
	w("# commit SHA too, as you would any third-party action.")
	w("name: %s", yq("Deploy "+in.App+" to SheerGlass"))
	w("on:")
	w("  push:")
	w("    branches:")
	w("      - %s", yq(in.Branch))
	w("permissions:")
	w("  contents: read")
	w("  packages: write")
	w("  id-token: write")
	w("concurrency:")
	w("  group: %s", yq("sheerglass-"+in.App))
	w("  cancel-in-progress: false")
	w("jobs:")
	w("  deploy:")
	w("    runs-on: ubuntu-latest")
	if in.Environment != "" {
		w("    environment: %s", yq(in.Environment))
	}
	w("    steps:")
	w("      - uses: actions/checkout@v4")
	if host != "ghcr.io" {
		w("      # %s is not ghcr.io: GITHUB_TOKEN logs in to ghcr.io alone. Give", host)
		w("      # this step that registry's own push credentials.")
	}
	w("      - uses: docker/login-action@v3")
	w("        with:")
	w("          registry: %s", yq(host))
	w("          username: ${{ github.actor }}")
	w("          password: ${{ secrets.GITHUB_TOKEN }}")
	if len(in.Builds) > 0 {
		w("      # Each image is built for the runner's platform (linux/amd64). For arm64")
		w("      # nodes, add docker/setup-qemu-action and docker/setup-buildx-action")
		w("      # before the builds, and platforms: linux/amd64,linux/arm64 to each.")
	}
	for _, bd := range in.Builds {
		ctx := bd.Context
		if ctx == "" {
			ctx = "."
		}
		w("      - id: %s", yq("build-"+bd.Service))
		w("        uses: docker/build-push-action@v6")
		w("        with:")
		w("          context: %s", yq(ctx))
		if bd.Dockerfile != "" {
			w("          file: %s", yq(path.Join(ctx, bd.Dockerfile)))
		} else {
			w("          # %s's Dockerfile is inline in sheerglass.yaml: write it to a", bd.Service)
			w("          # file in the repo and name it here (file:).")
		}
		w("          push: true")
		w("          tags: %s", yq(in.Registry+"/"+in.App+"-"+bd.Service+":${{ github.sha }}"))
	}
	if !dev {
		w("      - uses: %s # %s", in.ActionRef, in.Version)
	} else {
		w("      - uses: %s", in.ActionRef)
	}
	w("        with:")
	w("          server: %s", yq(in.Server))
	w("          org: %s", yq(in.OrgID))
	w("          app: %s", yq(in.App))
	w("          images: |")
	for _, bd := range in.Builds {
		w("            %s=%s/%s-%s@${{ steps.build-%s.outputs.digest }}", bd.Service, in.Registry, in.App, bd.Service, bd.Service)
	}
	return b.String(), nil
}
