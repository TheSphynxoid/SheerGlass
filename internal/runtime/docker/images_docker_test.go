//go:build docker

package docker

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"testing"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// ownImage makes an image only this test has (its one file holds the
// test's id), tagged tags, and returns its ID. The tags are removed at the
// test's end, and the image with them.
func (e *env) ownImage(tags ...string) string {
	e.t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "id", Mode: 0o644, Size: int64(len(e.id))}); err != nil {
		e.t.Fatal(err)
	}
	w.Write([]byte(e.id))
	w.Close()
	res, err := e.d.cli.ImageImport(e.ctx, client.ImageImportSource{Source: &b, SourceName: "-"}, tags[0], client.ImageImportOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(io.Discard, res)
	res.Close()
	e.t.Cleanup(func() {
		for _, ref := range tags {
			if _, err := e.d.cli.ImageRemove(e.ctx, ref, client.ImageRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
				e.t.Errorf("remove the test's image %s: %v", ref, err)
			}
		}
	})
	for _, ref := range tags[1:] {
		if _, err := e.d.cli.ImageTag(e.ctx, client.ImageTagOptions{Source: tags[0], Target: ref}); err != nil {
			e.t.Fatal(err)
		}
	}
	r, err := e.d.cli.ImageInspect(e.ctx, tags[0])
	if err != nil {
		e.t.Fatal(err)
	}
	return r.ID
}

// listed is image id as Images has it.
func (e *env) listed(id string) (runtime.Image, bool) {
	e.t.Helper()
	imgs, err := e.d.Images(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	i := slices.IndexFunc(imgs, func(i runtime.Image) bool { return i.ID == id })
	if i < 0 {
		return runtime.Image{}, false
	}
	return imgs[i], true
}

// On a real engine: an image a stopped container uses is kept; untagging
// SheerGlass's ref leaves the image under another tool's tag, in the same
// repository or not; and the last ref takes the image with it.
func TestCleanupKeepsForeignTag(t *testing.T) {
	e := newEnv(t)
	repo := "sg-test-" + e.id
	ours, sibling, other := repo+"/app:1", repo+"/app:theirs", repo+"-other/tool:1"
	id := e.ownImage(ours, sibling, other)

	name := e.name("stopped")
	c, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name, HostConfig: &container.HostConfig{},
		Config: &container.Config{Image: ours, Cmd: []string{"/none"}, Labels: map[string]string{resolve.LabelManaged: "true", testLabel: e.id}}})
	if err != nil {
		t.Fatal(err)
	}
	if im, ok := e.listed(id); !ok || !im.InUse || len(im.Tags) != 3 {
		t.Fatalf("image with a stopped container = %+v, %v; want it used, with three tags", im, ok)
	}
	if deleted, err := e.d.UntagImage(e.ctx, id, ours); deleted || !errors.Is(err, runtime.ErrImageKept) {
		t.Fatalf("untag an image a stopped container uses = %v, %v; want ErrImageKept", deleted, err)
	}
	if _, err := e.d.cli.ContainerRemove(e.ctx, c.ID, client.ContainerRemoveOptions{}); err != nil {
		t.Fatal(err)
	}

	if deleted, err := e.d.UntagImage(e.ctx, id, ours); deleted || err != nil {
		t.Fatalf("untag ours = %v, %v; want only the tag gone", deleted, err)
	}
	im, ok := e.listed(id)
	slices.Sort(im.Tags)
	want := []string{sibling, other}
	slices.Sort(want)
	if !ok || im.InUse || !slices.Equal(im.Tags, want) {
		t.Fatalf("after untagging ours: %+v, %v; want the image with %v", im, ok, want)
	}
	if _, err := e.d.UntagImage(e.ctx, id, ours); !errors.Is(err, runtime.ErrImageKept) {
		t.Errorf("untag a ref that is gone = %v, want ErrImageKept", err)
	}

	if deleted, err := e.d.UntagImage(e.ctx, id, sibling); deleted || err != nil {
		t.Fatalf("untag the sibling = %v, %v", deleted, err)
	}
	if deleted, err := e.d.UntagImage(e.ctx, id, other); !deleted || err != nil {
		t.Fatalf("untag the last ref = %v, %v; want the image deleted", deleted, err)
	}
	if im, ok := e.listed(id); ok {
		t.Errorf("the image is still there: %+v", im)
	}
}

const registryImage = "registry:2"

// registry starts a throwaway registry for this test and returns its
// address, which the engine takes as a local one (no TLS).
func (e *env) registry() string {
	e.t.Helper()
	if _, err := e.d.ensureImage(e.ctx, registryImage, ""); err != nil {
		e.t.Fatal(err)
	}
	port := network.MustParsePort("5000/tcp")
	c, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: e.name("registry"),
		Config:     &container.Config{Image: registryImage, Labels: map[string]string{testLabel: e.id}, ExposedPorts: network.PortSet{port: {}}},
		HostConfig: &container.HostConfig{PortBindings: network.PortMap{port: {{HostIP: netip.MustParseAddr("127.0.0.1")}}}}})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, c.ID, client.ContainerStartOptions{}); err != nil {
		e.t.Fatal(err)
	}
	addr := ""
	testwait.For(e.t, "the registry to answer", func() bool {
		b := e.inspect(c.ID).NetworkSettings.Ports[port]
		if len(b) == 0 {
			return false
		}
		addr = "127.0.0.1:" + b[0].HostPort
		r, err := http.Get("http://" + addr + "/v2/")
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == http.StatusOK
	})
	return addr
}

// On a real engine, an image pulled by digest has no tag and goes by its
// digest ref; with another tool's tag beside it, the digest ref is left
// alone, and so is the tag.
func TestCleanupRemovesByDigest(t *testing.T) {
	e := newEnv(t)
	tag := e.registry() + "/sg-test-" + e.id + "/app:1"
	e.ownImage(tag)
	push, err := e.d.cli.ImagePush(e.ctx, tag, client.ImagePushOptions{RegistryAuth: "e30="}) // {}
	if err != nil {
		t.Fatal(err)
	}
	err = push.Wait(e.ctx)
	push.Close()
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.d.cli.ImageInspect(e.ctx, tag)
	if err != nil || len(r.RepoDigests) != 1 {
		t.Fatalf("the pushed image's digests %v, %v; want one", r.RepoDigests, err)
	}
	digest := r.RepoDigests[0]
	if deleted, err := e.d.UntagImage(e.ctx, r.ID, tag); !deleted || err != nil {
		t.Fatalf("untag the pushed image = %v, %v", deleted, err)
	}

	f, err := e.d.ensureImage(e.ctx, digest, "")
	if err != nil || !f.Pulled {
		t.Fatalf("pull by digest = %+v, %v", f, err)
	}
	t.Cleanup(func() {
		if _, err := e.d.cli.ImageRemove(e.ctx, digest, client.ImageRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
			t.Errorf("remove the test's image: %v", err)
		}
	})
	if im, ok := e.listed(f.ID); !ok || len(im.Tags) != 0 || !slices.Equal(im.Digests, []string{digest}) {
		t.Fatalf("pulled by digest: %+v, %v; want the digest and no tag", im, ok)
	}
	if deleted, err := e.d.UntagImage(e.ctx, f.ID, digest); !deleted || err != nil {
		t.Fatalf("remove by digest = %v, %v; want the image deleted", deleted, err)
	}
	if im, ok := e.listed(f.ID); ok {
		t.Fatalf("the image is still there: %+v", im)
	}

	if f, err = e.d.ensureImage(e.ctx, digest, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.cli.ImageTag(e.ctx, client.ImageTagOptions{Source: digest, Target: tag}); err != nil {
		t.Fatal(err)
	}
	if deleted, err := e.d.UntagImage(e.ctx, f.ID, digest); deleted || !errors.Is(err, runtime.ErrImageKept) {
		t.Fatalf("remove the digest of a tagged image = %v, %v; want ErrImageKept", deleted, err)
	}
	if im, ok := e.listed(f.ID); !ok || !slices.Equal(im.Tags, []string{tag}) {
		t.Fatalf("after the refusal: %+v, %v; want the tag there", im, ok)
	}
	// The tag moves to another image, as a new push and pull would do: the
	// first keeps only its digest.
	id := e.id
	e.id += "-next" // another content, so another image
	e.ownImage(tag)
	e.id = id
	im, ok := e.listed(f.ID)
	if !ok || len(im.Tags) != 0 {
		t.Fatalf("after the tag moved: %+v, %v; want the image without a tag", im, ok)
	}
	if !slices.Contains(im.Digests, digest) {
		t.Logf("this engine lists no digest for an image whose tag moved (%v): cleanup leaves it (docs/follow-ups.md)", im.Digests)
		return
	}
	if deleted, err := e.d.UntagImage(e.ctx, f.ID, digest); !deleted || err != nil {
		t.Fatalf("remove by digest = %v, %v; want the image deleted", deleted, err)
	}
	if im, ok := e.listed(f.ID); ok {
		t.Errorf("the image is still there: %+v", im)
	}
}
