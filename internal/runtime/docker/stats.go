package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Stats measures the running managed containers (labelled
// sheerglass.managed=true; no other container is listed): one quick sample
// each, which a counter needs, and its restart count. A container that goes
// away meanwhile is left out.
func (d *Driver) Stats(ctx context.Context) ([]runtime.ContainerStats, error) {
	f := make(client.Filters).Add("label", resolve.LabelManaged+"=true")
	for k, v := range d.Selector {
		f.Add("label", k+"="+v)
	}
	list, err := d.cli.ContainerList(ctx, client.ContainerListOptions{Filters: f})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	var out []runtime.ContainerStats
	for _, c := range list.Items {
		if !isManaged(c.Labels, d.Selector) || isRun(c.Labels) {
			continue
		}
		s, err := d.statsOf(ctx, c)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue // gone meanwhile, or not answering: the next round
		}
		out = append(out, s)
	}
	return out, nil
}

func (d *Driver) statsOf(ctx context.Context, c container.Summary) (runtime.ContainerStats, error) {
	r, err := d.cli.ContainerStats(ctx, c.ID, client.ContainerStatsOptions{})
	if err != nil {
		return runtime.ContainerStats{}, err
	}
	defer r.Body.Close()
	var st container.StatsResponse
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&st); err != nil {
		return runtime.ContainerStats{}, err
	}
	in, err := d.cli.ContainerInspect(ctx, c.ID, client.ContainerInspectOptions{})
	if err != nil {
		return runtime.ContainerStats{}, err
	}
	out := runtime.ContainerStats{
		ID: c.ID, Name: containerName(c), Image: c.Image, Labels: maps.Clone(c.Labels),
		CPUNanos: st.CPUStats.CPUUsage.TotalUsage, MemoryBytes: memoryNoCache(st.MemoryStats),
	}
	if in.Container.Config != nil {
		out.Hostname = in.Container.Config.Hostname
		if in.Container.Config.Image != "" {
			out.Image = in.Container.Config.Image
		}
	}
	out.Restarts = in.Container.RestartCount
	return out, nil
}

// memoryNoCache is the memory used without the inactive file cache, as
// docker stats shows it: inactive_file on cgroup v2, total_inactive_file
// on v1.
func memoryNoCache(m container.MemoryStats) uint64 {
	inactive, ok := m.Stats["inactive_file"]
	if !ok {
		inactive = m.Stats["total_inactive_file"]
	}
	if inactive > m.Usage {
		return 0
	}
	return m.Usage - inactive
}
