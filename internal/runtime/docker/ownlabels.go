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
//
// Nor is a container SheerGlass's because its image says so: one somebody
// made by hand (docker run) from an image labelled sheerglass.managed=true
// carries that label too. A container that has each key SheerGlass sets
// (made by this release or a later one) is SheerGlass's; one that lacks
// them, from an older release or not SheerGlass's at all, is only when its
// image carries no sheerglass.managed label of its own, which then came
// from SheerGlass (madeBySheerGlass). When that can't be told, it is not:
// what SheerGlass does not manage, it never removes.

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

// hasOwnLabels reports whether l, a container's labels as the engine has
// them, carries every key SheerGlass sets (withOwnLabels): the container was
// made by SheerGlass from this release on.
func hasOwnLabels(l map[string]string) bool {
	for _, k := range resolve.ContainerLabels {
		if _, ok := l[k]; !ok {
			return false
		}
	}
	return true
}

// madeBySheerGlass reports whether a container whose engine labels are l,
// and which says sheerglass.managed=true, was made by SheerGlass: it has
// every key SheerGlass sets, or its image (imageLabels, of its image id) has
// no sheerglass.managed label that the container's could have come from.
func (d *Driver) madeBySheerGlass(ctx context.Context, imageID string, l map[string]string) bool {
	if hasOwnLabels(l) {
		return true
	}
	img, err := d.imageLabelsOf(ctx, imageID)
	if err != nil {
		return false // can't be told: not SheerGlass's
	}
	_, fromImage := img[resolve.LabelManaged]
	return !fromImage
}

// imageLabelsOf is the labels of the image id, remembered: an image id names
// one image for good.
func (d *Driver) imageLabelsOf(ctx context.Context, id string) (map[string]string, error) {
	d.labelMu.Lock()
	l, ok := d.imageLabelCache[id]
	d.labelMu.Unlock()
	if ok {
		return l, nil
	}
	inspect := d.imageLabels
	if inspect == nil {
		inspect = d.inspectImageLabels
	}
	l, err := inspect(ctx, id)
	if err != nil {
		return nil, err
	}
	d.labelMu.Lock()
	if d.imageLabelCache == nil {
		d.imageLabelCache = map[string]map[string]string{}
	}
	d.imageLabelCache[id] = l
	d.labelMu.Unlock()
	return l, nil
}

// fakeImageLabels, when set (the unit tests, whose fake engines serve no
// image), is every new driver's imageLabels.
var fakeImageLabels func(ctx context.Context, id string) (map[string]string, error)

// inspectImageLabels is the engine's labels of the image id.
func (d *Driver) inspectImageLabels(ctx context.Context, id string) (map[string]string, error) {
	r, err := d.cli.ImageInspect(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.Config == nil {
		return map[string]string{}, nil
	}
	return maps.Clone(r.Config.Labels), nil
}

// ownContainer is c, as listed by the engine, with its labels as SheerGlass
// reads them (cleanLabels), and without its sheerglass.* labels when it says
// sheerglass.managed=true but SheerGlass did not make it
// (madeBySheerGlass).
func (d *Driver) ownContainer(ctx context.Context, c container.Summary) container.Summary {
	if c.Labels[resolve.LabelManaged] == "true" && !d.madeBySheerGlass(ctx, c.ImageID, c.Labels) {
		l := maps.Clone(c.Labels)
		maps.DeleteFunc(l, func(k, _ string) bool { return strings.HasPrefix(k, "sheerglass.") })
		c.Labels = l
	}
	c.Labels = cleanLabels(containerName(c), c.Labels)
	return c
}

// listContainers lists the engine's containers, each as SheerGlass reads it
// (ownContainer). Every listing of the driver goes through it.
func (d *Driver) listContainers(ctx context.Context, opts client.ContainerListOptions) (client.ContainerListResult, error) {
	list, err := d.cli.ContainerList(ctx, opts)
	if err != nil {
		return list, err
	}
	items := make([]container.Summary, len(list.Items))
	for i, c := range list.Items {
		items[i] = d.ownContainer(ctx, c)
	}
	list.Items = items
	return list, nil
}
