package docker

import (
	"slices"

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
}

// foundFrom is the image r describes; pulled says ensureImage pulled it.
func foundFrom(r client.ImageInspectResult, pulled bool) imageFound {
	return imageFound{ID: r.ID, Digests: slices.Clone(r.RepoDigests), Pulled: pulled}
}

// imageUses is the use of each container of cs whose image is in images
// (by ref), one entry per container, in cs's order. A container whose
// image is not there (its pull failed) has none.
func imageUses(cs []model.Container, images map[string]imageFound) []runtime.ImageUse {
	var out []runtime.ImageUse
	for _, c := range cs {
		f, ok := images[c.Image]
		if !ok || f.ID == "" {
			continue
		}
		out = append(out, imageUse(c.Image, f, c.Labels, serviceOf(c.Labels)))
	}
	return out
}

// imageUse is the use of image f, named ref, by a container labelled l as
// service.
func imageUse(ref string, f imageFound, l map[string]string, service string) runtime.ImageUse {
	return runtime.ImageUse{
		Ref: ref, ID: f.ID, Digests: slices.Clone(f.Digests), Pulled: f.Pulled,
		Org: l[resolve.LabelOrg], App: l[resolve.LabelApp], Service: service,
		Deployment: l[resolve.LabelDeployment],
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
