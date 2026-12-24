package docker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A stop-first update of a running container sets the old one aside
// (replaceStopFirst): it is recorded first (asideRecord, in the driver's
// record), then stopped and renamed <name>-old-<suffix>, and the new one is
// created and started. The old one is removed only once the new one is
// confirmed: running, and healthy if it has a check. Whatever step an
// agent dies at, the record is read again at the next apply (the first of
// a restarted agent's included), before anything is listed or decided
// (recoverAside):
//
//   - the old container still has the name: it is started again if it was
//     stopped; nothing else changed;
//   - no container has the name: the old one takes it back and starts;
//   - the new container has it, running and healthy (or running, with no
//     check): the old one is removed;
//   - the new one has it, running and not ready yet by its check (Docker's,
//     or the agent's HTTP probe): both are left as they are, until
//     asideWait from the record; the agent is woken;
//   - the new one has it otherwise (stopped, unhealthy, still starting
//     past asideWait): it is removed, then the old one takes the name back
//     and starts, and the update is not tried again for that deploy.
//
// An update whose new container was confirmed (Confirmed: only removing
// the old one failed, or the agent died before it) is never undone: the
// old container is removed, never started, whatever the new one's state.
// An old container that should start again and can't (its port is taken,
// say) fails its app's deploy with asideNotRestarted, and is tried again at
// each apply of that deploy; a deploy of another version drops the record
// and goes on, the old container left stopped for the apply to replace or
// remove.
//
// A container the assignment no longer names (its app or service removed)
// is settled by removing both, never starting the old one (dropAside). An
// update settles in its own turn (replaceStopFirst waits for the new
// container); a record is left only by an agent that died, or stopped,
// mid-way.
//
// The old container never starts while the new one exists, and is never
// removed before the new one is confirmed. A record whose old container is
// gone is dropped. What can't be done now (an engine error) stays recorded
// and is tried again at the next apply; meanwhile no stale removal takes
// the old container (asideIDs).

// asideRecord is a stop-first update under way: the container's name, the
// name and id of its old container set aside, the failKey of the update,
// and when it began.
type asideRecord struct {
	Name  string    `json:"name"`
	Aside string    `json:"aside"`
	OldID string    `json:"old_id"`
	Key   string    `json:"key"`
	At    time.Time `json:"at"`
	// Confirmed: the new container was confirmed ready; only the old one's
	// removal is left.
	Confirmed bool `json:"confirmed,omitempty"`
}

// asideCheck is how soon the agent is woken to confirm a new container
// that was not ready when its update ended.
const asideCheck = 30 * time.Second

// asideWait is how long after its update began the new container of c may
// still be getting ready before the old one is put back instead: the bound
// its update waits in its turn (firstCheckWait), and a margin. Asked once
// the engine has answered: firstCheckWait reads the API version it speaks.
func (d *Driver) asideWait(c model.Container) time.Duration {
	return d.firstCheckWait(c.Health) + 2*asideCheck
}

// errCrash is what replaceStopFirst returns where a test's crashHook stops
// it: the agent died there.
var errCrash = errors.New("crash injected by a test")

// crashAt reports whether a test stops replaceStopFirst at step.
func (d *Driver) crashAt(step string) bool { return d.crashHook != nil && d.crashHook(step) }

func (d *Driver) noteAside(r *asideRecord) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	rec := d.record()
	if rec.Aside == nil {
		rec.Aside = map[string]*asideRecord{}
	}
	rec.Aside[r.Name] = r
	d.saveRecord()
}

// confirmAside marks the update of name confirmed: its old container is
// only to be removed from now on.
func (d *Driver) confirmAside(name string) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	rec := d.record()
	r, ok := rec.Aside[name]
	if !ok {
		return
	}
	r.Confirmed = true
	d.saveRecord()
}

func (d *Driver) clearAside(name string) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	rec := d.record()
	if _, ok := rec.Aside[name]; !ok {
		return
	}
	delete(rec.Aside, name)
	d.saveRecord()
}

// asidePending is the reason of a container whose update is under way, its
// new container not confirmed yet (after an agent restarted mid-way): its
// app waits, held as it is, and its deploy stays open.
const asidePending = "the new container of its update is not confirmed ready yet"

// asideUndone is the reason of a container whose update was undone after
// an agent restarted mid-way: the new container did not get ready.
const asideUndone = "the new container did not get ready after its update; the old container was started again"

// asideNotRestarted is the reason of a container whose update did not
// finish (the agent restarted mid-way) and whose old container could not
// be started again: its deploy fails, and a new deploy replaces it.
const asideNotRestarted = "its update did not finish, and its old container could not be started again; a new deploy replaces it"

// asideNames is the names of the updates under way whose new container is
// not confirmed yet: a confirmed one only has its old container to remove.
func (d *Driver) asideNames() map[string]bool {
	out := map[string]bool{}
	for _, r := range d.asides() {
		if !r.Confirmed {
			out[r.Name] = true
		}
	}
	return out
}

// asides is the updates under way, in name order.
func (d *Driver) asides() []asideRecord {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	rec := d.record()
	var out []asideRecord
	for _, n := range slices.Sorted(maps.Keys(rec.Aside)) {
		out = append(out, *rec.Aside[n])
	}
	return out
}

// asideIDs is the ids of the old containers set aside: no stale removal
// takes one.
func (d *Driver) asideIDs() map[string]bool {
	out := map[string]bool{}
	for _, r := range d.asides() {
		out[r.OldID] = true
	}
	return out
}

// wakeAfter wakes the agent to apply again after dt, by the driver's clock.
func (d *Driver) wakeAfter(dt time.Duration) {
	j := d.jobs()
	j.mu.Lock()
	d.wakeAt(j, d.clk(), d.clk().Now().Add(dt))
	j.mu.Unlock()
}

// recoverAside settles each recorded update under way, as above, cs being
// the assignment applied: a container it no longer names is removed, its
// old one and its new one, never started. A new container is checked as
// the update checks it (readyRef), its HTTP check taken from cs. It
// returns the containers whose deploy fails because the old container of
// their unfinished update could not be started again, with the reason.
func (d *Driver) recoverAside(ctx context.Context, cs []model.Container, event func(string, ...any)) map[string]string {
	failed := map[string]string{}
	byName := map[string]model.Container{}
	for _, c := range cs {
		byName[c.Name] = c
		if c.PriorName != "" {
			// Renamed in this apply, after the update settles: still named.
			byName[c.PriorName] = c
		}
	}
	for _, r := range d.asides() {
		c, wanted := byName[r.Name]
		if !wanted {
			if err := d.dropAside(ctx, r, event); err != nil {
				event("the update of container %s, whose old container is set aside as %s, could not be settled yet: %v", r.Name, r.Aside, err)
			}
			continue
		}
		if h := c.Health; h != nil && h.HTTPPath != "" && len(h.Cmd) == 0 && len(c.Networks) > 0 {
			d.mu.Lock()
			if _, ok := d.checks[r.Name]; !ok {
				d.checks[r.Name] = httpCheck{network: c.Networks[0], path: h.HTTPPath, port: h.Port}
			}
			d.mu.Unlock()
		}
		err := d.settleAside(ctx, r, c, event)
		var nr *notRestarted
		switch {
		case errors.As(err, &nr) && r.Key != failKey(c):
			// The assignment asks for another version: the record no
			// longer holds the app, and its new container replaces the
			// old one, which stays stopped.
			d.clearAside(r.Name)
			event("container %s: its update did not finish and its old container, set aside as %s, could not be started again (%v); the new deploy replaces it",
				r.Name, r.Aside, nr.err)
		case errors.As(err, &nr):
			failed[r.Name] = asideNotRestarted
			if c.Name != r.Name {
				failed[c.Name] = asideNotRestarted
			}
			event("container %s: its update did not finish and its old container, set aside as %s, could not be started again: %v", r.Name, r.Aside, nr.err)
		case err != nil:
			event("the update of container %s, whose old container is set aside as %s, could not be settled yet: %v", r.Name, r.Aside, err)
		}
	}
	return failed
}

// notRestarted is settleAside's error when the old container should start
// again and can't.
type notRestarted struct{ err error }

func (e *notRestarted) Error() string { return e.err.Error() }

func (d *Driver) settleAside(ctx context.Context, r asideRecord, c model.Container, event func(string, ...any)) error {
	old, err := d.cli.ContainerInspect(ctx, r.OldID, client.ContainerInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		d.clearAside(r.Name)
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect the old container: %w", err)
	}
	if r.Confirmed {
		return d.dropConfirmed(ctx, r, event)
	}
	cur, err := d.cli.ContainerInspect(ctx, r.Name, client.ContainerInspectOptions{})
	switch {
	case cerrdefs.IsNotFound(err):
		// Nothing has the name: the old container takes it back.
		if err := d.restartOld(ctx, r, old.Container.Name != "/"+r.Name); err != nil {
			return &notRestarted{err}
		}
		event("container %s: its update did not finish; the old container was started again", r.Name)
	case err != nil:
		return fmt.Errorf("inspect %s: %w", r.Name, err)
	case cur.Container.ID == r.OldID:
		// Never renamed: started again if it was stopped.
		if old.Container.State == nil || !old.Container.State.Running {
			if err := d.restartOld(ctx, r, false); err != nil {
				return &notRestarted{err}
			}
			event("container %s: its update did not finish; the old container was started again", r.Name)
		} else {
			d.clearAside(r.Name)
		}
	default:
		ok, _, rerr := d.readyRef(ctx, cur.Container.ID, r.Name, false)
		if rerr != nil {
			// Not known: nothing changes until it is.
			return fmt.Errorf("check the new container: %w", rerr)
		}
		if ok {
			if err := d.remove(ctx, r.OldID, 0); err != nil {
				return fmt.Errorf("remove the old container: %w", err)
			}
			d.clearAside(r.Name)
			event("removed container %s, set aside by the update of %s", r.Aside, r.Name)
			return nil
		}
		// Running and not ready yet, by its check, whichever it is: it has
		// its time.
		st := cur.Container.State
		if st != nil && st.Running && d.clk().Now().Before(r.At.Add(d.asideWait(c))) {
			d.wakeAfter(asideCheck)
			return nil
		}
		// The new one is not confirmed: it goes, then the old one comes back.
		if _, err := d.removeContainer(ctx, cur.Container.ID); err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("remove the new container: %w", err)
		}
		if err := d.restartOld(ctx, r, true); err != nil {
			return &notRestarted{err}
		}
		d.noteFailed(r.Name, r.Key, asideUndone, true)
		if c.Name != r.Name && strings.HasPrefix(r.Key, wantHash(c)+"\x00") {
			// Renamed since: the same version is held under its new name.
			d.noteFailed(c.Name, failKey(c), asideUndone, true)
		}
		event("container %s: the new container did not get ready; the old container was started again", r.Name)
	}
	return nil
}

// dropConfirmed removes the old container of the confirmed update r, never
// starting it, whatever its new container's state now: the new version
// may have written data the old one doesn't know.
func (d *Driver) dropConfirmed(ctx context.Context, r asideRecord, event func(string, ...any)) error {
	cur, err := d.cli.ContainerInspect(ctx, r.Name, client.ContainerInspectOptions{})
	switch {
	case err != nil && !cerrdefs.IsNotFound(err):
		return fmt.Errorf("inspect %s: %w", r.Name, err)
	case err == nil && cur.Container.ID == r.OldID:
		// Not set aside after all: the apply decides on it as on any.
		d.clearAside(r.Name)
		return nil
	}
	if err := d.remove(ctx, r.OldID, 0); err != nil {
		return fmt.Errorf("remove the old container: %w", err)
	}
	d.clearAside(r.Name)
	event("removed container %s, set aside by the update of %s", r.Aside, r.Name)
	return nil
}

// dropAside removes what the update r left of a container the assignment
// no longer names: the new container (one of the update's: not the old
// one) and the old one, which is never started.
func (d *Driver) dropAside(ctx context.Context, r asideRecord, event func(string, ...any)) error {
	cur, err := d.cli.ContainerInspect(ctx, r.Name, client.ContainerInspectOptions{})
	switch {
	case cerrdefs.IsNotFound(err):
	case err != nil:
		return fmt.Errorf("inspect %s: %w", r.Name, err)
	case cur.Container.ID != r.OldID && cur.Container.Config != nil && isManaged(cur.Container.Config.Labels, d.Selector):
		if err := d.remove(ctx, cur.Container.ID, 0); err != nil {
			return fmt.Errorf("remove the new container: %w", err)
		}
		event("removed container %s (not in the assignment)", r.Name)
	}
	if _, err := d.removeContainer(ctx, r.OldID); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("remove the old container: %w", err)
	}
	d.clearAside(r.Name)
	event("removed container %s, set aside by an update of %s (not in the assignment)", r.Aside, r.Name)
	return nil
}

// restartOld gives the old container of r its name back (renamed) and
// starts it, then drops r.
func (d *Driver) restartOld(ctx context.Context, r asideRecord, renamed bool) error {
	if renamed {
		if _, err := d.cli.ContainerRename(ctx, r.OldID, client.ContainerRenameOptions{NewName: r.Name}); err != nil {
			return fmt.Errorf("give the old container its name back: %w", err)
		}
	}
	if _, err := d.cli.ContainerStart(ctx, r.OldID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("start the old container: %w", err)
	}
	d.clearAside(r.Name)
	return nil
}
