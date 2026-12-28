package docker

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// watchActions are the container events Watch passes on. health_status
// matches every "health_status: <status>" action (the engine matches it as
// a prefix).
var watchActions = []events.Action{events.ActionDie, events.ActionStart, events.ActionRestart, events.ActionHealthStatus}

// Watch calls changed on each die, start, restart or health_status event of
// a managed container that is not a run container. The engine filters the
// stream on type=container, sheerglass.managed=true (and the Selector's
// labels) and those events; each event's labels are checked again here. It
// returns ctx's error when ctx ends and the stream's error when it breaks
// (io.ErrUnexpectedEOF for a stream that ended). Only the event's labels are
// read: nothing of a container's env is in an event or kept.
func (d *Driver) Watch(ctx context.Context, changed func()) error {
	f := make(client.Filters).Add("type", string(events.ContainerEventType)).Add("label", resolve.LabelManaged+"=true")
	for k, v := range d.Selector {
		f.Add("label", k+"="+v)
	}
	for _, a := range watchActions {
		f.Add("event", string(a))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends the client's reading goroutine
	res := d.cli.Events(ctx, client.EventsListOptions{Filters: f})
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err, ok := <-res.Err:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !ok || err == nil || errors.Is(err, io.EOF) {
				return fmt.Errorf("docker events: %w", io.ErrUnexpectedEOF)
			}
			return fmt.Errorf("docker events: %w", err)
		case m := <-res.Messages:
			if d.watched(ctx, m) {
				changed()
				if m.Action == events.ActionStart || m.Action == events.ActionRestart {
					d.holderStarted(m.Actor.ID, m.Actor.Attributes["name"])
				}
			}
		}
	}
}

// watched says whether m is an event Watch passes on: of a container
// SheerGlass manages (its labels as ownLabels reads them), no run.
func (d *Driver) watched(ctx context.Context, m events.Message) bool {
	if m.Type != events.ContainerEventType {
		return false
	}
	name := m.Actor.Attributes["name"]
	labels := d.ownLabels(ctx, m.Actor.ID, name, m.Actor.Attributes["image"], m.Actor.Attributes)
	if !isManaged(labels, d.Selector) || isRun(name, labels) {
		return false
	}
	switch m.Action {
	case events.ActionDie, events.ActionStart, events.ActionRestart, events.ActionHealthStatus,
		events.ActionHealthStatusRunning, events.ActionHealthStatusHealthy, events.ActionHealthStatusUnhealthy:
		return true
	}
	return false
}

// Disks measures the filesystems of Docker's root directory (from the
// engine's info) and of the data root. On a system where they cannot be
// measured (not Linux) it returns nil.
func (d *Driver) Disks(ctx context.Context) ([]runtime.Disk, error) {
	if !canStatfs {
		return nil, nil
	}
	info, err := d.cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return nil, fmt.Errorf("docker info: %w", err)
	}
	var out []runtime.Disk
	var errs []error
	for _, p := range []struct{ name, dir string }{{"docker", info.Info.DockerRootDir}, {"data", d.DataRoot}} {
		if p.dir == "" {
			continue
		}
		used, total, err := statfs(p.dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("measure %s filesystem: %w", p.name, err))
			continue
		}
		out = append(out, runtime.Disk{Name: p.name, UsedBytes: used, TotalBytes: total})
	}
	return out, errors.Join(errs...)
}
