package api

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// plainImageRef is an image reference with no @, or with one that starts its
// digest, the reference's end. Anything else before an @ would be a user name
// and a password, which no image reference holds and which would be shown
// wherever the image is. Docker checks the digest itself.
var plainImageRef = regexp.MustCompile(`^[^@]*(@sha(256|512):[0-9A-Za-z]+)?$`)

// oddAt is what an image with another @ is refused with. It never quotes it.
const oddAt = "has an @ that is not followed by a digest (@sha256:...): an image reference holds no user name or password; " +
	"give the registry's login with the registry.pull_token setting, or docker login on the node"

// newImagesRefusal is why a deploy may not use the images of sp and images (by
// service), "" when it may. An image with an @ that doesn't start a digest
// is refused always, stored before this rule (in the app's stored spec or its
// latest deployment) or not: it would be a user name and a password, Docker
// can't pull it either, and it would be stored again in the clear
// (deployments.images). Then the form rule (newNoImages), which lets an
// image the app had through. The refusal says what to change.
func newImagesRefusal(ctx context.Context, sc *store.Scoped, app string, prev, sp *spec.App, images map[string]string) (string, error) {
	bad := func(image string) bool { return !plainImageRef.MatchString(image) }
	var names []string
	for name, svc := range sp.Services {
		if bad(svc.Image) {
			names = append(names, name)
		}
	}
	for name, image := range images {
		if bad(image) {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		return fmt.Sprintf("the image of service %q %s", shorten(slices.Min(names), maxCode), oddAt), nil
	}
	return newNoImages(ctx, sc, app, prev, sp, images)
}

// checkRunImage refuses an image that a run may not be given. "" is no image.
func checkRunImage(image string) error {
	if strings.ContainsFunc(image, func(r rune) bool { return r <= ' ' || r == 0x7f }) || len(image) > 512 {
		return serviceErr(KindInvalid, "the image is not an image reference")
	}
	if !plainImageRef.MatchString(image) {
		return serviceErr(KindInvalid, "the image %s", oddAt)
	}
	return nil
}

// shownImage is image as a summary, an audit entry or a reason names it: one
// stored before plainImageRef was asked for loses what is before its @.
func shownImage(image string) string {
	if plainImageRef.MatchString(image) {
		return image
	}
	ref := image
	at := strings.LastIndexByte(ref, '@')
	if plainImageRef.MatchString(ref[at:]) { // the digest's
		at = strings.LastIndexByte(ref[:at], '@')
	}
	return ref[at+1:]
}

// shownImages is shownImage of each of images, by service.
func shownImages(images map[string]string) map[string]string {
	out := maps.Clone(images)
	for name, image := range out {
		out[name] = shownImage(image)
	}
	return out
}
