package docker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Each app is applied in its own turn, beside the others. A container
// that can't be created or started, a dependency that never gets ready
// and a roll whose new container never gets healthy hold back that app
// alone, as an image it can't have does (hold.go): the app keeps what
// runs, the apps that depend on it are held with it, and every other app
// is applied. The turns run at once, so one app's wait for a dependency
// (HealthWait at most) never comes before another app's containers. The
// apply ends, and is reported, once every turn has.
//
// What a held app keeps:
//   - a roll's old container, which serves until the new one is healthy;
//   - a stop-first replace's old container, which is stopped and set
//     aside under another name, not removed, until its replacement runs;
//     a replacement that can't be created or started is removed and the
//     old container is started again under its name (replaceStopFirst);
//   - a new container that can't be started is removed: a new app keeps
//     nothing;
//   - Caddy's routes to it as they were before the apply (keepRoutesAfter).
//
// A failure is remembered (failMemo) for the container's config and
// deployment: until it is tried again, later applies hold the app at once
// with the same reason, without touching it or waiting. A stop-first
// replace is tried again only by a new deploy (or an agent restart), as each
// try stops the running container for a moment; anything else after
// failRetry, when the driver wakes the agent to apply again.

// failRetry is how long a container that failed waits to be tried again,
// a stop-first replace aside.
const failRetry = 15 * time.Minute

// failNote is a remembered failure of a container: for its config and
// deployment (key), why, and until when (zero: until either changes).
type failNote struct {
	key   string
	why   string
	until time.Time
	// deps, for a wait for dependencies that failed, are those it waited
	// for: once every one is ready, the container is tried at once.
	deps []string
}

// failKey is what a failure of c is remembered for.
func failKey(c model.Container) string {
	return wantHash(c) + "\x00" + c.Labels[resolve.LabelDeployment]
}

// clk is the driver's clock (clock.Real when nil).
func (d *Driver) clk() clock.Clock {
	if d.Clock == nil {
		return clock.Real
	}
	return d.Clock
}

// failedBefore is why c failed before, still to be held, and false when it
// is to be tried.
func (d *Driver) failedBefore(ctx context.Context, c model.Container) (string, bool) {
	d.failMu.Lock()
	n, ok := d.failMemo[c.Name]
	if !ok || n.key != failKey(c) {
		d.failMu.Unlock()
		return "", false
	}
	if !n.until.IsZero() && !d.clk().Now().Before(n.until) {
		delete(d.failMemo, c.Name)
		d.failMu.Unlock()
		return "", false
	}
	d.failMu.Unlock()
	if len(n.deps) > 0 {
		// A dependency that got ready since: tried again now, not at the
		// end of the wait.
		all := true
		for _, dep := range n.deps {
			if ok, _, err := d.ready(ctx, dep); err != nil || !ok {
				all = false
				break
			}
		}
		if all {
			d.forgetFailure(c.Name)
			return "", false
		}
	}
	return n.why, true
}

// noteFailure remembers that c failed (why); stopFirst, it is tried again
// only once its config or deployment changes. Otherwise the agent is woken
// when it may be tried again.
func (d *Driver) noteFailure(c model.Container, why string, stopFirst bool, deps []string) {
	d.noteFailed(c.Name, failKey(c), why, stopFirst)
	if len(deps) > 0 {
		d.failMu.Lock()
		if n, ok := d.failMemo[c.Name]; ok {
			n.deps = slices.Clone(deps)
			d.failMemo[c.Name] = n
		}
		d.failMu.Unlock()
	}
}

// noteFailed is noteFailure for the container name, for its failKey key.
func (d *Driver) noteFailed(name, key, why string, stopFirst bool) {
	n := failNote{key: key, why: why}
	if !stopFirst {
		n.until = d.clk().Now().Add(failRetry)
	}
	d.failMu.Lock()
	if d.failMemo == nil {
		d.failMemo = map[string]failNote{}
	}
	d.failMemo[name] = n
	d.failMu.Unlock()
	if !n.until.IsZero() {
		j := d.jobs()
		j.mu.Lock()
		d.wakeAt(j, d.clk(), n.until)
		j.mu.Unlock()
	}
}

// forgetFailure forgets c's failure: it was applied.
func (d *Driver) forgetFailure(name string) {
	d.failMu.Lock()
	delete(d.failMemo, name)
	d.failMu.Unlock()
}

// pruneFailures forgets the failures of containers cs no longer names.
func (d *Driver) pruneFailures(cs []model.Container) {
	d.failMu.Lock()
	defer d.failMu.Unlock()
	for name := range d.failMemo {
		if !slices.ContainsFunc(cs, func(c model.Container) bool { return c.Name == name }) {
			delete(d.failMemo, name)
		}
	}
}

// appTurns splits the indices of cs (in dependency order) into turns: the
// containers of an app, with those of any app one of them depends on or
// that depends on one of them, each turn in the order of cs.
func appTurns(cs []model.Container) [][]int {
	parent := make([]int, len(cs))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	union := func(a, b int) { parent[find(a)] = find(b) }
	byApp := map[appIdentity]int{}
	byName := map[string]int{}
	for i, c := range cs {
		byName[c.Name] = i
		if c.PriorName != "" {
			byName[c.PriorName] = i
		}
		if j, ok := byApp[identityOf(c)]; ok {
			union(i, j)
		} else {
			byApp[identityOf(c)] = i
		}
	}
	for i, c := range cs {
		for _, dep := range c.DependsOn {
			if j, ok := byName[dep]; ok {
				union(i, j)
			}
		}
	}
	var out [][]int
	at := map[int]int{}
	for i := range cs {
		r := find(i)
		k, ok := at[r]
		if !ok {
			k = len(out)
			at[r] = k
			out = append(out, nil)
		}
		out[k] = append(out[k], i)
	}
	return out
}

// lateHolds is the apps whose containers failed in their turn: the
// container that failed, by app, with why.
type lateHolds struct {
	mu   sync.Mutex
	apps map[appIdentity]bool
	own  map[string]string // container name -> why
	cs   []model.Container // the containers that failed, in order of failure
}

func (l *lateHolds) add(c model.Container, why string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.apps == nil {
		l.apps, l.own = map[appIdentity]bool{}, map[string]string{}
	}
	l.apps[identityOf(c)] = true
	if _, ok := l.own[c.Name]; !ok {
		l.own[c.Name] = why
		l.cs = append(l.cs, c)
	}
}

func (l *lateHolds) has(id appIdentity) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.apps[id]
}

// containerWhy is err's reason without its "container <name>: ".
func containerWhy(err error) string {
	var ce *containerErr
	if errors.As(err, &ce) {
		return ce.err.Error()
	}
	return err.Error()
}

// replaceStopFirst replaces the managed container ex with c, stop-first:
// ex stops (stop_grace) and is set aside as <name>-old-<suffix>; c is
// created and started; ex is then removed. When c can't be created or
// started, what was made of it is removed, and ex takes its name back and
// starts again: the app runs as it did. Errors are c's.
func (d *Driver) replaceStopFirst(ctx context.Context, c model.Container, ex container.Summary, dirs map[string]string, files fileSet, event func(string, ...any)) error {
	running := ex.State == container.StateRunning
	if !running {
		// It serves nothing: there is nothing to put back.
		if err := d.remove(ctx, ex.ID, stopGrace(c)); err != nil {
			return &containerErr{c.Name, err}
		}
		if _, err := d.create(ctx, c, dirs, files, 0); err != nil {
			return &containerErr{c.Name, err}
		}
		return nil
	}
	suffix := rollSuffix()
	aside := c.Name + "-old-" + suffix
	// Recorded before anything changes: an agent that dies at any step
	// below finds the old container again (recoverAside).
	d.noteAside(&asideRecord{Name: c.Name, Aside: aside, OldID: ex.ID, Key: failKey(c), At: d.clk().Now()})
	if d.crashAt("recorded") {
		return errCrash
	}
	var opts client.ContainerStopOptions
	if s := graceSeconds(stopGrace(c)); s > 0 {
		opts.Timeout = &s
	}
	if _, err := d.cli.ContainerStop(ctx, ex.ID, opts); err != nil && !cerrdefs.IsNotFound(err) {
		err = fmt.Errorf("stop: %w; %s", err, d.putBack(ctx, ex.ID, c.Name, false))
		d.clearAside(c.Name)
		return &containerErr{c.Name, err}
	}
	if d.crashAt("stopped") {
		return errCrash
	}
	if _, err := d.cli.ContainerRename(ctx, ex.ID, client.ContainerRenameOptions{NewName: aside}); err != nil {
		if cerrdefs.IsNotFound(err) {
			// Gone meanwhile (with a network made again): nothing to put back.
			d.clearAside(c.Name)
			if files.dir != "" {
				if _, err := writeFiles(c, files); err != nil {
					return &containerErr{c.Name, err}
				}
			}
			if _, err := d.create(ctx, c, dirs, files, 0); err != nil {
				return &containerErr{c.Name, err}
			}
			return nil
		}
		why := fmt.Errorf("set the old container aside: %w", err)
		err = fmt.Errorf("%w; %s", why, d.putBack(ctx, ex.ID, c.Name, false))
		d.clearAside(c.Name)
		return &containerErr{c.Name, err}
	}
	if d.crashAt("renamed") {
		return errCrash
	}
	// The new container's files go to a directory of its own: the old
	// one, should it start again, reads its own (sweepFiles removes what
	// nothing mounts).
	files = files.rollDir(suffix)
	if files.dir != "" {
		if _, err := writeFiles(c, files); err != nil {
			os.RemoveAll(files.dir)
			err = fmt.Errorf("%w; %s", err, d.putBack(ctx, ex.ID, c.Name, true))
			d.clearAside(c.Name)
			return &containerErr{c.Name, err}
		}
	}
	id, err := d.create(ctx, c, dirs, files, 0)
	if err != nil {
		if files.dir != "" {
			defer os.RemoveAll(files.dir)
		}
		if id != "" {
			uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			if _, rerr := d.removeContainer(uctx, id); rerr != nil && !cerrdefs.IsNotFound(rerr) {
				cancel()
				// Kept in the record: the next apply puts the old one back
				// once the new one is gone or stopped.
				return &containerErr{c.Name, fmt.Errorf("%w; the new container could not be removed, the old one stays stopped as %s for now", err, aside)}
			}
			cancel()
		}
		err = fmt.Errorf("%w; %s", err, d.putBack(ctx, ex.ID, c.Name, true))
		d.clearAside(c.Name)
		return &containerErr{c.Name, err}
	}
	if d.crashAt("started") {
		return errCrash
	}
	// The old container goes once the new one is confirmed, in this turn:
	// running, and ready by its check (Docker's, or the agent's HTTP probe),
	// within the bound a roll waits. One that isn't is removed, and the old
	// one starts again.
	if err := d.waitConfirmed(ctx, id, c.Name, d.firstCheckWait(c.Health)); err != nil {
		if ctx.Err() != nil {
			// The agent stops: the record settles it at the next apply.
			return &containerErr{c.Name, err}
		}
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second+stopGrace(c))
		_, rerr := d.removeContainer(uctx, id)
		cancel()
		if rerr != nil && !cerrdefs.IsNotFound(rerr) {
			return &containerErr{c.Name, fmt.Errorf("new container: %w; it could not be removed, the old one stays stopped as %s for now", err, aside)}
		}
		err = fmt.Errorf("new container: %w; %s", err, d.putBack(ctx, ex.ID, c.Name, true))
		d.clearAside(c.Name)
		return &containerErr{c.Name, err}
	}
	// Confirmed: from here on the old container is only removed, never
	// started again (dropConfirmed), whatever stops its removal.
	d.confirmAside(c.Name)
	if err := d.remove(ctx, ex.ID, 0); err != nil {
		event("the old container of %s, set aside as %s, was not removed: %v", c.Name, aside, err)
		return nil
	}
	if d.crashAt("removed") {
		return errCrash
	}
	d.clearAside(c.Name)
	return nil
}

// waitConfirmed waits, up to wait by the driver's clock, until container id
// runs and is ready by the check registered under checkName (readyRef:
// Docker's health, or the agent's HTTP probe; running, without either).
func (d *Driver) waitConfirmed(ctx context.Context, id, checkName string, wait time.Duration) error {
	poll := d.PollEvery
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	clk := d.clk()
	deadline := clk.Now().Add(wait)
	for {
		ok, state, err := d.readyRef(ctx, id, checkName, false)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if clk.Now().After(deadline) {
			return fmt.Errorf("not healthy after %v (%s)", wait, state)
		}
		t := clk.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("not healthy (%s): %w", state, ctx.Err())
		case <-t.C():
		}
	}
}

// setsAside reports whether st replaces a running container stop-first,
// setting the old one aside (replaceStopFirst): its files are written by
// the replace, to a directory of the new container's own.
func setsAside(st step) bool {
	return st.act == actRecreate && !st.roll && !st.held && st.ex != nil && st.ex.State == container.StateRunning
}

// putBack starts the container id, stopped for a replace that failed,
// again, first renaming it to name when renamed; it says what became of it.
func (d *Driver) putBack(ctx context.Context, id, name string, renamed bool) string {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if renamed {
		if _, err := d.cli.ContainerRename(uctx, id, client.ContainerRenameOptions{NewName: name}); err != nil {
			return fmt.Sprintf("the old container could not take its name back (%v), and stays stopped", err)
		}
	}
	if _, err := d.cli.ContainerStart(uctx, id, client.ContainerStartOptions{}); err != nil {
		return fmt.Sprintf("the old container could not be started again (%v)", err)
	}
	return "the old container was started again"
}

// liveRoutes is, by container name, the Caddy config each container of cs
// that has one runs now, read before the apply writes anything: what a
// held app's routes are put back to (keepRoutesAfter).
func (d *Driver) liveRoutes(ctx context.Context, cs []model.Container, managed map[string]container.Summary, files map[string]fileSet) map[string][]byte {
	out := map[string][]byte{}
	for _, c := range cs {
		at := slices.IndexFunc(c.Files, func(f model.File) bool { return f.Reload && f.Path == ingress.CaddyConfigPath })
		ex, ok := managed[c.Name]
		if at < 0 || !ok {
			continue
		}
		if live, err := d.liveFile(ctx, ex, files[c.Name], c.Files[at].Path); err == nil {
			out[c.Name] = live
		}
	}
	return out
}

// keepRoutesAfter gives Caddy, once the turns are over, back the routes it
// had before the apply to the apps held in their turn (hosts: their
// containers' names), where it runs now: written to the files directory
// its container mounts, which it reloads.
func (d *Driver) keepRoutesAfter(ctx context.Context, cs []model.Container, live map[string][]byte, files map[string]fileSet, hosts map[string]bool, event func(string, ...any)) {
	for _, c := range cs {
		at := slices.IndexFunc(c.Files, func(f model.File) bool { return f.Reload && f.Path == ingress.CaddyConfigPath })
		before, ok := live[c.Name]
		if at < 0 || !ok {
			continue
		}
		kept, err := ingress.KeepRoutes(c.Files[at].Content, before, func(h string) bool { return hosts[h] })
		if err != nil {
			event("the routes of the held apps in container %s's config could not be kept: %v", c.Name, err)
			continue
		}
		r, err := d.cli.ContainerInspect(ctx, c.Name, client.ContainerInspectOptions{})
		if err != nil || r.Container.State == nil || !r.Container.State.Running {
			continue
		}
		ms, err := d.createdMounts(ctx, r.Container.ID)
		if err != nil {
			event("the routes of the held apps in container %s's config could not be kept: %v", c.Name, err)
			continue
		}
		fset, ok := mountedDir(ms, files[c.Name])
		if !ok {
			continue
		}
		c = reloadOnly(c)
		c.Files = slices.Clone(c.Files)
		for i := range c.Files {
			if c.Files[i].Path == ingress.CaddyConfigPath {
				c.Files[i].Content = kept
			}
		}
		changed, err := writeFiles(c, fset)
		if err != nil {
			event("the routes of the held apps in container %s's config could not be kept: %v", c.Name, err)
			continue
		}
		for _, p := range changed {
			event("wrote file %s of container %s (the routes of the apps held back as they were)", p, c.Name)
		}
	}
}
