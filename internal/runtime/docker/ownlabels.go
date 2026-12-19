package docker

import (
	"context"
	"maps"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// An image's labels are a container's too: Docker merges them into the
// labels the container is created with, which win only for the keys they
// set. An image may carry sheerglass.* labels, by mistake or on purpose, and
// nothing SheerGlass reads of a container may come from them.
//
// So every container the driver creates carries each key SheerGlass reads
// (resolve.ContainerLabels), empty where it has no value (withOwnLabels), and
// every container it lists is read without empty sheerglass.* labels, and
// without the run labels unless it is a run (cleanLabels). A container made
// before this, whose image's labels still stand, is told apart by its name
// where that matters most: only a run's name makes a run (isRun).

// withOwnLabels sets in l, the labels a container is created with, each key
// SheerGlass reads that l has no value for, to "": the image's value, if it
// has one, then never stands.
func withOwnLabels(l map[string]string) map[string]string {
	for _, k := range resolve.ContainerLabels {
		if _, ok := l[k]; !ok {
			l[k] = ""
		}
	}
	return l
}

// cleanLabels is l, a listed container's labels, as SheerGlass reads them:
// without the sheerglass.* labels that are empty (withOwnLabels set them so
// that an image's don't stand), and without the run labels on a container
// that is no run (name's): SheerGlass sets them only on runs. l is not
// changed.
func cleanLabels(name string, l map[string]string) map[string]string {
	if l == nil {
		return nil
	}
	run := isRun(name, l)
	out := maps.Clone(l)
	maps.DeleteFunc(out, func(k, v string) bool {
		if !strings.HasPrefix(k, "sheerglass.") {
			return false
		}
		return v == "" || !run && (k == resolve.LabelRun || k == resolve.LabelRunDeadline)
	})
	return out
}

// listContainers lists the engine's containers, each with its labels as
// SheerGlass reads them (cleanLabels). Every listing of the driver goes
// through it.
func (d *Driver) listContainers(ctx context.Context, opts client.ContainerListOptions) (client.ContainerListResult, error) {
	list, err := d.cli.ContainerList(ctx, opts)
	if err != nil {
		return list, err
	}
	items := make([]container.Summary, len(list.Items))
	for i, c := range list.Items {
		c.Labels = cleanLabels(containerName(c), c.Labels)
		items[i] = c
	}
	list.Items = items
	return list, nil
}
