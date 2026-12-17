package api

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// noImage is what an image that isn't one is refused with. It never quotes
// it: it may be any text, and one with a password in it, too.
const noImage = "is not an image reference: give one like ghcr.io/acme/web:1.2 or ghcr.io/acme/web@sha256:..., its name in lower case"

// newNoImages is why a deploy may not use the images of sp and images (by
// service), "" when it may. What the app's stored spec prev (nil for none),
// its latest deployment or its running services have is let through: an app
// from before this was asked for can still be deployed. An agent's request is
// refused by the same function before it is held, so no approval shows a
// sentence in an image's place.
func newNoImages(ctx context.Context, sc *store.Scoped, app string, prev, sp *spec.App, images map[string]string) (string, error) {
	var odd []string // the services
	for name, svc := range sp.Services {
		if svc.Image != "" && !spec.IsImage(svc.Image) || images[name] != "" && !spec.IsImage(images[name]) {
			odd = append(odd, name)
		}
	}
	for name, image := range images {
		if _, ok := sp.Services[name]; !ok && image != "" && !spec.IsImage(image) {
			odd = append(odd, name)
		}
	}
	if len(odd) == 0 {
		return "", nil
	}
	deps, err := sc.Deployments(ctx, app)
	if err != nil {
		return "", err
	}
	live, err := liveImages(ctx, sc, app, deps)
	if err != nil {
		return "", err
	}
	had := slices.Collect(maps.Values(live))
	if len(deps) > 0 {
		had = slices.AppendSeq(had, maps.Values(deps[0].Images))
	}
	if prev != nil {
		for _, svc := range prev.Services {
			had = append(had, svc.Image)
		}
	}
	isNew := func(image string) bool {
		return image != "" && !spec.IsImage(image) && !slices.Contains(had, image)
	}
	slices.Sort(odd)
	for _, name := range odd {
		if isNew(sp.Services[name].Image) || isNew(images[name]) {
			return fmt.Sprintf("the image of service %q %s", shorten(name, maxCode), noImage), nil
		}
	}
	return "", nil
}

// checkRunForm refuses an image of its own that a run may not be given. "" is
// none.
func checkRunForm(image string) error {
	if image != "" && !spec.IsImage(image) {
		return serviceErr(KindInvalid, "the run's image %s", noImage)
	}
	return nil
}
