package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Run containers are throwaway: one command in a service's image, with the
// service's networks, volumes, env and size, and nothing that makes it
// reachable (no ports, aliases or pinned address) or kept alive (no
// restart, no health check). They carry resolve.LabelRun, so Apply never
// stops, recreates or removes them; only the Run methods do.

// runStopGrace is how long StopRun waits after SIGTERM before SIGKILL.
const runStopGrace = 10 // seconds

// runMaxLife is the deadline Runs assumes for a run container whose
// deadline label is missing or unreadable: the longest a run may last.
const runMaxLife = 24 * time.Hour

// runLog caps a run container's own log; docker logs reads it.
var runLog = container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "20m", "max-file": "2"}}

var (
	runID   = regexp.MustCompile(`^rn-[0-9a-f]{1,64}$`)
	appName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`) // spec's name rule
)

// isRun reports whether the container name, labelled labels, is a run
// container: it carries LabelRun with a run id, and has the name StartRun
// gives that run of its app (runName). Docker merges an image's labels into
// its containers', so a service's container may carry LabelRun from its
// image; never a run's name, which no service, resource or roll container
// can have ("_run_"). So only what SheerGlass made as a run is ever treated
// as one: listed by Runs, stopped at its deadline, removed by RemoveRun, and
// left alone by Apply.
func isRun(name string, labels map[string]string) bool {
	id := labels[resolve.LabelRun]
	if checkRunID(id) != nil {
		return false
	}
	return runName(name, labels[resolve.LabelApp], id) == name
}

// isRunContainer is isRun of a listed container.
func isRunContainer(s container.Summary) bool { return isRun(containerName(s), s.Labels) }

func checkRunID(id string) error {
	if !runID.MatchString(id) {
		return fmt.Errorf("run id %q is not rn-<hex>", id)
	}
	return nil
}

// runVolumeDirs resolves the directory of every volume spec's container
// mounts, each of which must be in spec.Volumes.
func runVolumeDirs(spec runtime.RunSpec, dataRoot string) (map[string]string, error) {
	given := map[string]model.VolumeSpec{}
	for _, v := range spec.Volumes {
		given[v.Name] = v
	}
	dirs := map[string]string{}
	for _, m := range spec.Container.Mounts {
		if m.HostPath != "" {
			continue
		}
		v, ok := given[m.Volume]
		if !ok {
			return nil, fmt.Errorf("mounts volume %s, which the run was not given", m.Volume)
		}
		dir, err := volume.Dir(dataRoot, v)
		if err != nil {
			return nil, err
		}
		dirs[v.Name] = dir
	}
	return dirs, nil
}

// runCreateOptions builds the run container for spec and returns it with
// the directories of the volumes it mounts (volume -> directory), refusing
// what it cannot build one from. Errors name keys and names only, never env
// values.
func runCreateOptions(spec runtime.RunSpec, dataRoot string, selector map[string]string) (client.ContainerCreateOptions, map[string]string, error) {
	c := spec.Container
	if err := checkRunID(spec.ID); err != nil {
		return client.ContainerCreateOptions{}, nil, err
	}
	fail := func(format string, args ...any) (client.ContainerCreateOptions, map[string]string, error) {
		return client.ContainerCreateOptions{}, nil, fmt.Errorf("run %s: "+format, append([]any{spec.ID}, args...)...)
	}
	app := c.Labels[resolve.LabelApp]
	if !appName.MatchString(app) {
		return fail("the container's %s label %q is not an app name", resolve.LabelApp, app)
	}
	if c.Image == "" {
		return fail("no image")
	}
	if len(c.Cmd) == 0 {
		return fail("no command")
	}
	if spec.Deadline.IsZero() {
		return fail("no deadline")
	}
	if err := checkEnv(c.Env); err != nil {
		return fail("%w", err)
	}
	// A run never binds a host path: no image is named for one.
	if err := checkMounts(c, nil); err != nil {
		return fail("%w", err)
	}
	dirs, err := runVolumeDirs(spec, dataRoot)
	if err != nil {
		return fail("%w", err)
	}
	for _, n := range c.Networks {
		if err := checkNetworkName(n); err != nil {
			return fail("%w", err)
		}
		if !slices.ContainsFunc(spec.Networks, func(s model.NetworkSpec) bool { return s.Name == n }) {
			return fail("joins network %s, which the run was not given", n)
		}
	}

	labels := withLabels(c.Labels, selector)
	delete(labels, resolve.LabelConfigHash)
	labels[resolve.LabelRun] = spec.ID
	labels[resolve.LabelRunDeadline] = strconv.FormatInt(spec.Deadline.Unix(), 10)
	withOwnLabels(labels)
	cfg := &container.Config{
		Image: c.Image, Cmd: slices.Clone(c.Cmd), Env: envList(c.Env), Labels: labels,
		// Disables a HEALTHCHECK the image may declare.
		Healthcheck: &container.HealthConfig{Test: []string{"NONE"}},
	}
	// Not the service's log driver: the agent reads the output with docker
	// logs, which json-file always serves.
	hc := &container.HostConfig{
		LogConfig:     container.LogConfig{Type: runLog.Type, Config: maps.Clone(runLog.Config)},
		RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyDisabled},
		Resources:     container.Resources{Memory: int64(c.MemoryMB) << 20, NanoCPUs: int64(c.CPUs * 1e9)},
	}
	for _, m := range c.Mounts {
		if m.HostPath != "" { // allowlisted and read-only (checkMounts)
			hc.Mounts = append(hc.Mounts, mount.Mount{Type: mount.TypeBind, Source: m.HostPath, Target: m.ContainerPath, ReadOnly: true})
			if gid, ok := fileGroup(m.HostPath); ok {
				hc.GroupAdd = append(hc.GroupAdd, strconv.Itoa(gid))
			}
			continue
		}
		hc.Mounts = append(hc.Mounts, mount.Mount{Type: mount.TypeBind, Source: dirs[m.Volume], Target: m.ContainerPath, ReadOnly: m.ReadOnly})
	}
	var nc *network.NetworkingConfig
	if len(c.Networks) > 0 {
		hc.NetworkMode = container.NetworkMode(c.Networks[0])
		nc = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{}}
		for _, n := range c.Networks {
			nc.EndpointsConfig[n] = &network.EndpointSettings{}
		}
	}
	return client.ContainerCreateOptions{Name: runName(c.Name, app, spec.ID), Config: cfg, HostConfig: hc, NetworkingConfig: nc}, dirs, nil
}

// runPrefix is an organisation prefix in a run container's name.
var runPrefix = regexp.MustCompile(`^[a-z0-9]{6}$`)

// runName is the name of run id's container of app: the server's (given,
// RunSpec.Container.Name) when it is names.Run(prefix, app, id) for an
// organisation prefix or the legacy form, else the legacy form. Nothing
// finds a run container by this name: the Run methods find it by its
// LabelRun label.
func runName(given, app, id string) string {
	legacy := names.Run("", app, id)
	if given == legacy {
		return given
	}
	// names.Run(p, app, id) is "sg-" + p + "-" + the legacy name's rest.
	rest, _ := strings.CutPrefix(legacy, "sg-")
	if p, ok := strings.CutSuffix(given, "-"+rest); ok {
		if p, ok := strings.CutPrefix(p, "sg-"); ok && runPrefix.MatchString(p) && given == names.Run(p, app, id) {
			return given
		}
	}
	return legacy
}

// StartRun creates and starts spec's run container. Every check runs before
// anything changes; it never creates a network or a volume directory.
func (d *Driver) StartRun(ctx context.Context, spec runtime.RunSpec) error {
	opts, dirs, err := runCreateOptions(spec, d.DataRoot, d.Selector)
	if err != nil {
		return err
	}
	for name, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			return fmt.Errorf("run %s: volume %s has no directory at %s", spec.ID, name, dir)
		}
	}
	// A run's volumes go through the rules of an assignment's: none inside
	// another, or inside or around a directory a container on the node binds;
	// checked again, with the links on the way, right before the bind.
	checkDirs := func() error {
		bound, err := d.boundVolumeDirs(ctx)
		if err != nil {
			return fmt.Errorf("run %s: %w", spec.ID, err)
		}
		if err := volume.Overlap(dirs, bound); err != nil {
			return fmt.Errorf("run %s: %w", spec.ID, err)
		}
		for name, dir := range dirs {
			if _, err := d.volumeSource(name, dir); err != nil {
				return fmt.Errorf("run %s: %w", spec.ID, err)
			}
		}
		return nil
	}
	if err := checkDirs(); err != nil {
		return err
	}
	// The image is pulled outside the lock: a slow pull must not hold up
	// an Apply. Everything from the network check on is inside it.
	f, err := d.ensureImage(ctx, spec.Container.Image, spec.Container.Labels[resolve.LabelOrg])
	if err != nil {
		return fmt.Errorf("run %s: %w", spec.ID, err)
	}
	// The image is on the node now, whatever happens to the run: its use
	// is reported for the agent's record (imagerecord.go).
	if spec.OnImage != nil && f.ID != "" {
		spec.OnImage(imageUse(spec.Container.Image, f, spec.Container.Labels, runService))
	}
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	if len(spec.Container.Networks) > 0 {
		nets, err := d.cli.NetworkList(ctx, client.NetworkListOptions{})
		if err != nil {
			return fmt.Errorf("run %s: list networks: %w", spec.ID, err)
		}
		for _, n := range spec.Container.Networks {
			if !slices.ContainsFunc(nets.Items, func(s network.Summary) bool { return s.Name == n && isManaged(s.Labels, d.Selector) }) {
				return fmt.Errorf("run %s: network %s does not exist", spec.ID, n)
			}
		}
	}
	// Checked again right before the bind: the engine follows a link.
	if err := checkDirs(); err != nil {
		return err
	}
	r, err := d.cli.ContainerCreate(ctx, opts)
	if err != nil {
		return fmt.Errorf("run %s: create: %w", spec.ID, err)
	}
	d.noteCreated(r.ID)
	if _, err := d.cli.ContainerStart(ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		// Not left behind as a run that never ran.
		_, _ = d.removeContainer(context.WithoutCancel(ctx), r.ID)
		return fmt.Errorf("run %s: start: %w", spec.ID, err)
	}
	return nil
}

// runFilters selects the managed run containers (of run id, if not "").
func (d *Driver) runFilters(id string) client.Filters {
	f := make(client.Filters).Add("label", resolve.LabelManaged+"=true")
	if id != "" {
		f.Add("label", resolve.LabelRun+"="+id)
	} else {
		f.Add("label", resolve.LabelRun)
	}
	for k, v := range d.Selector {
		f.Add("label", k+"="+v)
	}
	return f
}

// errNoRun is returned for a run id without a managed run container.
var errNoRun = runtime.ErrNoRunContainer

// findRun returns run id's container, which must be managed and carry
// LabelRun=id: nothing else is ever touched by the Run methods.
func (d *Driver) findRun(ctx context.Context, id string) (container.Summary, error) {
	if err := checkRunID(id); err != nil {
		return container.Summary{}, err
	}
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true, Filters: d.runFilters(id)})
	if err != nil {
		return container.Summary{}, fmt.Errorf("run %s: list containers: %w", id, err)
	}
	for _, c := range list.Items {
		if isManaged(c.Labels, d.Selector) && isRunContainer(c) && c.Labels[resolve.LabelRun] == id {
			return c, nil
		}
	}
	return container.Summary{}, fmt.Errorf("run %s: %w", id, errNoRun)
}

// RunLogs copies the run's stdout and stderr to w, in the order they
// arrive, until the container exits or ctx ends.
func (d *Driver) RunLogs(ctx context.Context, id string, since time.Time, w io.Writer) error {
	c, err := d.findRun(ctx, id)
	if err != nil {
		return err
	}
	ins, err := d.cli.ContainerInspect(ctx, c.ID, client.ContainerInspectOptions{})
	if err != nil {
		return fmt.Errorf("run %s: inspect: %w", id, err)
	}
	opts := client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Follow: true}
	if !since.IsZero() {
		opts.Since = fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond())
	}
	rc, err := d.cli.ContainerLogs(ctx, c.ID, opts)
	if err != nil {
		return fmt.Errorf("run %s: logs: %w", id, err)
	}
	defer rc.Close()
	if ins.Container.Config != nil && ins.Container.Config.Tty {
		_, err = io.Copy(w, rc)
	} else {
		_, err = stdcopy.StdCopy(w, w, rc)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("run %s: logs: %w", id, ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("run %s: logs: %w", id, err)
	}
	return nil
}

// WaitRun waits until the run's container is not running and returns its
// exit code.
func (d *Driver) WaitRun(ctx context.Context, id string) (int, error) {
	c, err := d.findRun(ctx, id)
	if err != nil {
		return 0, err
	}
	res := d.cli.ContainerWait(ctx, c.ID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	select {
	case r := <-res.Result:
		if r.Error != nil && r.Error.Message != "" {
			return 0, fmt.Errorf("run %s: wait: %s", id, r.Error.Message)
		}
		return int(r.StatusCode), nil
	case err := <-res.Error:
		if cerrdefs.IsNotFound(err) {
			return 0, fmt.Errorf("run %s: wait: %w", id, errNoRun)
		}
		return 0, fmt.Errorf("run %s: wait: %w", id, err)
	}
}

// StopRun sends the run SIGTERM, then SIGKILL after runStopGrace seconds.
func (d *Driver) StopRun(ctx context.Context, id string) error {
	c, err := d.findRun(ctx, id)
	if err != nil {
		return err
	}
	grace := runStopGrace
	if _, err := d.cli.ContainerStop(ctx, c.ID, client.ContainerStopOptions{Signal: "SIGTERM", Timeout: &grace}); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("run %s: stop: %w", id, err)
	}
	return nil
}

// RemoveRun removes the run's container, killing it if it still runs. A
// run with no container left is already removed.
func (d *Driver) RemoveRun(ctx context.Context, id string) error {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	c, err := d.findRun(ctx, id)
	if errors.Is(err, errNoRun) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := d.removeContainer(ctx, c.ID); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("run %s: remove: %w", id, err)
	}
	return nil
}

// Runs lists the managed run containers.
func (d *Driver) Runs(ctx context.Context) ([]runtime.RunContainer, error) {
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true, Filters: d.runFilters("")})
	if err != nil {
		return nil, fmt.Errorf("list run containers: %w", err)
	}
	var out []runtime.RunContainer
	for _, c := range list.Items {
		if !isManaged(c.Labels, d.Selector) || !isRunContainer(c) {
			continue
		}
		r := runtime.RunContainer{ID: c.Labels[resolve.LabelRun]}
		ins, err := d.cli.ContainerInspect(ctx, c.ID, client.ContainerInspectOptions{})
		if cerrdefs.IsNotFound(err) {
			continue // removed since the list
		}
		if err != nil {
			return nil, fmt.Errorf("inspect run %s: %w", r.ID, err)
		}
		if st := ins.Container.State; st != nil {
			r.Running, r.ExitCode = st.Running, st.ExitCode
			if t, err := time.Parse(time.RFC3339Nano, st.StartedAt); err == nil && t.Year() > 1 {
				r.StartedAt = t
			}
		}
		r.Deadline = runDeadline(c.Labels[resolve.LabelRunDeadline], r.StartedAt, time.Unix(c.Created, 0))
		out = append(out, r)
	}
	return out, nil
}

// runDeadline is the deadline in label (unix seconds). Missing or
// unreadable, it is runMaxLife after the run started (after the container
// was created, if it never started): never zero, so a run with a damaged
// label is still ended.
func runDeadline(label string, started, created time.Time) time.Time {
	if s, err := strconv.ParseInt(label, 10, 64); err == nil && s > 0 {
		return time.Unix(s, 0)
	}
	if !started.IsZero() {
		return started.Add(runMaxLife)
	}
	return created.Add(runMaxLife)
}
