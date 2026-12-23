package docker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Images lists the engine's images (not the intermediate layers of a local
// build), each with whether any container uses it. The images are listed
// before the containers, so a container made in between still marks its
// image used.
func (d *Driver) Images(ctx context.Context) ([]runtime.Image, error) {
	list, err := d.cli.ImageList(ctx, client.ImageListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list images: %w", err)
	}
	used, err := d.imagesInUse(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]runtime.Image, 0, len(list.Items))
	for _, s := range list.Items {
		if s.ID == "" {
			return nil, errors.New("list images: the engine listed an image without an ID")
		}
		im := runtime.Image{ID: s.ID, Size: s.Size}
		im.Tags, im.Digests = splitRefs(s.RepoTags, s.RepoDigests)
		im.InUse = used.uses(im.ID, im.Tags, im.Digests)
		out = append(out, im)
	}
	return out, nil
}

// imagesUsed is what every container on the node names as its image: by
// ID, and by the ref the engine lists for it.
type imagesUsed struct{ ids, refs map[string]bool }

// imagesInUse reads it from every container, running or not, whoever made
// it. A container that names no image ID is an error: which image it uses
// is then unknown, and no image may be taken for unused.
func (d *Driver) imagesInUse(ctx context.Context) (imagesUsed, error) {
	u := imagesUsed{ids: map[string]bool{}, refs: map[string]bool{}}
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return u, fmt.Errorf("list containers: %w", err)
	}
	for _, c := range list.Items {
		if c.ImageID == "" {
			return u, fmt.Errorf("list containers: the engine names no image ID for container %s", c.ID)
		}
		u.ids[c.ImageID] = true
		r := runtime.ParseImageRef(c.Image)
		u.refs[r.Tag], u.refs[r.Digest] = true, true
	}
	delete(u.refs, "")
	return u, nil
}

// uses says whether a container names the image by its ID or by one of its
// tags or digests.
func (u imagesUsed) uses(id string, tags, digests []string) bool {
	if u.ids[id] {
		return true
	}
	for _, ref := range slices.Concat(tags, digests) {
		if r := runtime.ParseImageRef(ref); u.refs[r.Tag] || u.refs[r.Digest] {
			return true
		}
	}
	return false
}

// splitRefs is the tags and the digest refs an engine lists for an image,
// without the "<none>" placeholders of older engines. The containerd image
// store lists an image pulled by digest with its digest ref among the tags
// too: that one is a digest, not a tag.
func splitRefs(repoTags, repoDigests []string) (tags, digests []string) {
	for _, r := range slices.Concat(repoTags, repoDigests) {
		switch {
		case r == "" || strings.Contains(r, "<none>"):
		case !strings.Contains(r, "@"):
			tags = append(tags, r)
		case !slices.Contains(digests, r):
			digests = append(digests, r)
		}
	}
	return tags, digests
}

// UntagImage removes ref from image id, after checking again, right
// before, that the engine still has ref on that image and that no container
// uses it. The removal is never forced (the engine refuses an image a
// container uses) and never prunes parents.
//
// A digest ref is removed only from an image without a tag: an engine with
// the containerd image store takes a digest for every tag of its repository
// on the image, another tool's included.
func (d *Driver) UntagImage(ctx context.Context, id, ref string) (deleted bool, err error) {
	kept := func(why string) (bool, error) {
		return false, fmt.Errorf("untag %s: %s: %w", ref, why, runtime.ErrImageKept)
	}
	// A pull beside the apply (imagejobs.go) may move a tag of the
	// repository: kept while one is under way, or its image not yet
	// reported. No job starts while this holds the jobs' lock.
	j := d.jobs()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.pullUnderWay(ref) {
		return kept("an image of its repository is being pulled")
	}
	r, err := d.cli.ImageInspect(ctx, ref)
	if cerrdefs.IsNotFound(err) {
		return kept("the engine no longer has it")
	}
	if err != nil {
		return false, fmt.Errorf("untag %s: inspect: %w", ref, err)
	}
	tags, digests := splitRefs(r.RepoTags, r.RepoDigests)
	isTag := slices.Contains(tags, ref)
	switch {
	case id == "" || r.ID != id:
		return kept("it names another image now")
	case !isTag && !slices.Contains(digests, ref):
		return kept("the image does not list it")
	case !isTag && len(tags) > 0:
		return kept("the image has a tag")
	}
	used, err := d.imagesInUse(ctx)
	if err != nil {
		return false, fmt.Errorf("untag %s: %w", ref, err)
	}
	if used.uses(id, tags, digests) {
		return kept("a container uses the image")
	}
	res, err := d.cli.ImageRemove(ctx, ref, client.ImageRemoveOptions{Force: false, PruneChildren: false})
	switch {
	case cerrdefs.IsConflict(err):
		return kept("the engine refused: " + err.Error())
	case cerrdefs.IsNotFound(err):
		return kept("the engine no longer has it")
	case err != nil:
		return false, fmt.Errorf("untag %s: %w", ref, err)
	}
	for _, it := range res.Items {
		deleted = deleted || it.Deleted == id
	}
	return deleted, nil
}
