package docker

import (
	"slices"
	"strings"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// imageFound is an image ensureImage has on the node: its local ID and
// repo digests from the engine's inspect, and whether it pulled it.
type imageFound struct {
	ID      string
	Digests []string
	Pulled  bool
	// Labelled: the image carries sheerglass.* labels (which its containers
	// never take: withOwnLabels).
	Labelled bool
}

// foundFrom is the image r describes; pulled says ensureImage pulled it.
func foundFrom(r client.ImageInspectResult, pulled bool) imageFound {
	f := imageFound{ID: r.ID, Digests: slices.Clone(r.RepoDigests), Pulled: pulled}
	if r.Config != nil {
		for k := range r.Config.Labels {
			f.Labelled = f.Labelled || strings.HasPrefix(k, "sheerglass.")
		}
	}
	return f
}

// imageOrg is one organisation's use of an image ref.
type imageOrg struct{ ref, org string }

// ensuredImages is what ensureImages had: each image by ref, and the
// (ref, organisation) pairs that passed: pulled or found with that
// organisation's access shown.
type ensuredImages struct {
	byRef map[string]imageFound
	ok    map[imageOrg]bool
}

// imageUses is the use of each container of cs whose image ensureImages
// had for the container's own organisation, one entry per container, in
// cs's order. A container whose organisation was refused the image, or
// never checked (an earlier one failed), has none: one organisation's
// access never stands for another's.
func imageUses(cs []model.Container, images ensuredImages) []runtime.ImageUse {
	var out []runtime.ImageUse
	for _, c := range cs {
		f, ok := images.byRef[c.Image]
		if !ok || f.ID == "" || !images.ok[imageOrg{c.Image, c.Labels[resolve.LabelOrg]}] {
			continue
		}
		u := imageUse(c.Image, f, c.Labels, serviceOf(c.Labels))
		u.Container = c.Name
		out = append(out, u)
	}
	return out
}

// imageUse is the use of image f, named ref, by a container labelled l as
// service.
func imageUse(ref string, f imageFound, l map[string]string, service string) runtime.ImageUse {
	return runtime.ImageUse{
		Ref: ref, ID: f.ID, Digests: slices.Clone(f.Digests), Pulled: f.Pulled,
		Org: l[resolve.LabelOrg], App: l[resolve.LabelApp], Service: service,
		Deployment: l[resolve.LabelDeployment], Labelled: f.Labelled,
	}
}

// runService is the Service of a run's image use: a run container carries
// neither a service nor a job label.
const runService = "run:run"

// serviceOf names the service a container's labels say it runs: the
// service label, else "resource:" and the resource label.
func serviceOf(l map[string]string) string {
	if s, ok := l[resolve.LabelService]; ok {
		return s
	}
	if r, ok := l[resolve.LabelResource]; ok {
		return "resource:" + r
	}
	return ""
}
