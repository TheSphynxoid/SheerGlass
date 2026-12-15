package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// SpecFile is the app spec deploy reads from --dir.
const SpecFile = "sheerglass.yaml"

// oidcUsage is the command line of a deploy from GitHub Actions.
const oidcUsage = "deploy --oidc --server https://<host> --org <id> --app <app> [--image service=ref ...] [--spec sheerglass.yaml] [--timeout 10m]"

// DefaultDeployTimeout is how long deploy follows a deployment.
const DefaultDeployTimeout = 10 * time.Minute

// imageFlags collects repeated --image service=ref flags.
type imageFlags map[string]string

func (m imageFlags) String() string { return "" }

func (m imageFlags) Set(v string) error {
	service, ref, ok := strings.Cut(v, "=")
	if !ok || service == "" || ref == "" {
		return errors.New("want service=ref")
	}
	m[service] = ref
	return nil
}

// deploy builds the spec's build services that --image does not name,
// posts the spec with their digests and follows the deployment.
func (c *CLI) deploy(ctx context.Context, args []string) error {
	f := c.newFlags("deploy", "deploy [--dir .] [--image service=ref ...] [--no-wait] [--timeout 10m] | "+oidcUsage)
	dir := f.String("dir", ".", "directory holding "+SpecFile+" (the repo)")
	images := imageFlags{}
	f.Var(images, "image", "service=ref: deploy ref for service instead of building it (repeatable)")
	noWait := f.Bool("no-wait", false, "do not follow the deployment")
	timeout := f.Duration("timeout", DefaultDeployTimeout, "how long to follow the deployment")
	oidc := f.Bool("oidc", false, "in a GitHub Actions job: deploy by digest with the job's OIDC token, as a CI trust rule allows (never reads the config or a token)")
	org := f.String("org", "", "with --oidc: the organisation's id")
	appName := f.String("app", "", "with --oidc: the app to deploy")
	specPath := f.String("spec", "", "with --oidc: a "+SpecFile+" to deploy (for a trust rule of mode spec)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	given := map[string]bool{}
	f.Visit(func(fl *flag.Flag) { given[fl.Name] = true })
	if *oidc {
		for _, name := range []string{"dir", "no-wait", "token-file"} {
			if given[name] {
				return usageErr{fmt.Sprintf("deploy --oidc takes no --%s: it never builds, always follows, and uses the job's OIDC token\nusage: sheerglass %s", name, oidcUsage)}
			}
		}
		if f.server == "" || *org == "" || *appName == "" {
			return usageErr{"deploy --oidc needs --server, --org and --app\nusage: sheerglass " + oidcUsage}
		}
		return c.deployOIDC(ctx, oidcDeploy{server: f.server, org: *org, app: *appName, spec: *specPath, images: images, timeout: *timeout})
	}
	for _, name := range []string{"org", "app", "spec"} {
		if given[name] {
			return usageErr{fmt.Sprintf("--%s goes with --oidc (a deploy from GitHub Actions); a deploy from a repo reads --dir", name)}
		}
	}
	root, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(root, SpecFile))
	if err != nil {
		return err
	}
	app, err := spec.Parse(raw)
	if err != nil {
		return err
	}
	for _, s := range slices.Sorted(maps.Keys(images)) {
		if _, ok := app.Services[s]; !ok {
			return fmt.Errorf("--image %s: the spec has no service %q", s, s)
		}
	}
	var builds []string
	for _, s := range slices.Sorted(maps.Keys(app.Services)) {
		if _, given := images[s]; app.Services[s].Build != nil && !given {
			builds = append(builds, s)
		}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	// git state is read once; outside a repo (or without git) no commit is
	// recorded, and only a build needs it.
	sha, dirty, gitErr := c.gitState(ctx, root)
	ver := gitVersion{sha, dirty}
	if len(builds) > 0 {
		tag := ver.tag()
		err := gitErr
		if err != nil {
			return fmt.Errorf("%w; pass --image for %s", err, strings.Join(builds, ", "))
		}
		info, err := cl.Info(ctx)
		if err != nil {
			return err
		}
		if info.Registry == "" {
			return errors.New("the server has no registry to push builds to: sheerglass settings set registry=<registry>, or Settings › General")
		}
		for _, s := range builds {
			repo := info.Registry + "/" + app.Name + "-" + s
			digest, err := c.build(ctx, root, repo+":"+tag, *app.Services[s].Build)
			if err != nil {
				return fmt.Errorf("build %s: %w", s, err)
			}
			images[s] = repo + "@" + digest
		}
	}
	var commit string
	if gitErr == nil {
		commit = ver.commit()
	}
	res, err := cl.DeployCommit(ctx, app.Name, string(raw), images, commit)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "deployment %s started\n", res.DeploymentID)
	for _, w := range res.Warnings {
		fmt.Fprintf(c.Stdout, "warning: %s\n", w)
	}
	if *noWait {
		return nil
	}
	if err := c.follow(ctx, cl, res.DeploymentID, *timeout); err != nil {
		return err
	}
	if commit != "" {
		fmt.Fprintf(c.Stdout, "deployed %s at %s\n", app.Name, shortCommit(commit))
	}
	return nil
}

// shortCommit is a recorded commit as people read it: the first 7
// characters, keeping the "-dirty" mark.
func shortCommit(c string) string {
	sha, dirty := strings.CutSuffix(c, "-dirty")
	sha = sha[:min(len(sha), 7)]
	if dirty {
		sha += "-dirty"
	}
	return sha
}

// gitState is the full HEAD commit of the repo at dir and whether the work
// tree has changes.
func (c *CLI) gitState(ctx context.Context, dir string) (sha string, dirty bool, err error) {
	git := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := c.Runner.Run(ctx, Cmd{Name: "git", Args: append([]string{"-C", dir}, args...), Stdout: &out, Stderr: &errOut})
		if err != nil {
			msg := strings.TrimSpace(errOut.String())
			if msg == "" {
				msg = err.Error()
			}
			return "", fmt.Errorf("%s is not a usable git repository (git: %s)", dir, msg)
		}
		return out.String(), nil
	}
	head, err := git("rev-parse", "HEAD")
	if err != nil {
		return "", false, err
	}
	changes, err := git("status", "--porcelain")
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(head), strings.TrimSpace(changes) != "", nil
}

// gitVersion is HEAD of a repo read once per deploy: the image tag and the
// recorded commit both come from it, so they cannot disagree.
type gitVersion struct {
	sha   string
	dirty bool
}

// tag is the short HEAD commit, with "-dirty" if the work tree has changes.
func (g gitVersion) tag() string {
	return shortCommit(g.commit())
}

// commit is what a deployment records: the full sha, with "-dirty" when the
// work tree has changes.
func (g gitVersion) commit() string {
	if g.dirty {
		return g.sha + "-dirty"
	}
	return g.sha
}

// build runs docker buildx build for b with tag, pushing it, and returns
// the pushed image's digest. Paths in b are relative to root (the context)
// and to the context (the Dockerfile). Build output goes to stderr.
func (c *CLI) build(ctx context.Context, root, tag string, b spec.Build) (string, error) {
	contextDir := b.Context
	if !filepath.IsAbs(contextDir) {
		contextDir = filepath.Join(root, contextDir)
	}
	meta, err := os.CreateTemp("", "sheerglass-build-*.json")
	if err != nil {
		return "", err
	}
	meta.Close()
	defer os.Remove(meta.Name())

	cmd := Cmd{Name: "docker", Dir: root, Stdout: c.Stderr, Stderr: c.Stderr}
	dockerfile := "-"
	if b.DockerfileInline != "" {
		cmd.Stdin = strings.NewReader(b.DockerfileInline)
	} else if dockerfile = b.Dockerfile; !filepath.IsAbs(dockerfile) {
		dockerfile = filepath.Join(contextDir, dockerfile)
	}
	cmd.Args = []string{"buildx", "build", "--platform", strings.Join(b.Platforms, ","), "--push",
		"-t", tag, contextDir, "-f", dockerfile, "--metadata-file", meta.Name()}
	if err := c.Runner.Run(ctx, cmd); err != nil {
		return "", fmt.Errorf("docker buildx build: %w", err)
	}
	raw, err := os.ReadFile(meta.Name())
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("docker buildx metadata: %w", err)
	}
	digest, _ := m["containerimage.digest"].(string)
	if digest == "" {
		return "", fmt.Errorf("docker buildx reported no pushed digest for %s", tag)
	}
	return digest, nil
}

// follow polls the deployment until it is done (nil) or failed (its
// error), or timeout passes.
func (c *CLI) follow(ctx context.Context, cl *api.Client, id string, timeout time.Duration) error {
	return c.await(ctx, timeout,
		func() error {
			return fmt.Errorf("deployment %s timed out after %s, still running; see sheerglass status", id, timeout)
		},
		func(ctx context.Context) (bool, error) {
			d, err := cl.Deployment(ctx, id)
			if err != nil {
				return false, err
			}
			switch d.State {
			case api.DeployDone:
				fmt.Fprintf(c.Stdout, "deployment %s done\n", id)
				return true, nil
			case api.DeployFailed:
				return false, fmt.Errorf("deployment %s failed: %s", id, d.Error)
			}
			return false, nil
		})
}

// await calls check every PollInterval until it reports done (nil) or an
// error (returned), or timeout passes (timedOut's error).
func (c *CLI) await(ctx context.Context, timeout time.Duration, timedOut func() error, check func(context.Context) (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	every := c.PollInterval
	if every <= 0 {
		every = DefaultPollInterval
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		done, err := check(ctx)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		if err != nil || done {
			return err
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return timedOut()
			}
			return ctx.Err()
		case <-tick.C:
		}
	}
}
