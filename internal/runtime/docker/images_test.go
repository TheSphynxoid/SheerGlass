package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// storedImage is one image of imageStore.
type storedImage struct {
	ID          string
	RepoTags    []string
	RepoDigests []string
	Size        int64
}

// imageStore is an engine with images and containers, as cleanup uses it.
// It records every request that is not a read.
type imageStore struct {
	mu         sync.Mutex
	images     []storedImage
	containers []map[string]any
	listQuery  url.Values // of the last container list
	failLists  bool       // container lists answer 500
	removeCode int        // image removals answer this, when set
	writes     []string   // "METHOD path?query"
}

func (f *imageStore) driver(t *testing.T) *Driver {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return newDriver(cli, t.TempDir())
}

func (f *imageStore) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Api-Version", "1.52")
	w.Header().Set("Content-Type", "application/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	p := versioned.ReplaceAllString(r.URL.Path, "")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		f.writes = append(f.writes, r.Method+" "+p+"?"+r.URL.RawQuery)
	}
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"message": msg})
	}
	find := func(ref string) int {
		return slices.IndexFunc(f.images, func(i storedImage) bool {
			return slices.Contains(i.RepoTags, ref) || slices.Contains(i.RepoDigests, ref)
		})
	}
	switch {
	case p == "/_ping":
		w.Write([]byte("OK"))
	case r.Method == http.MethodGet && p == "/images/json":
		json.NewEncoder(w).Encode(f.images)
	case r.Method == http.MethodGet && p == "/containers/json":
		f.listQuery = r.URL.Query()
		if f.failLists {
			fail(http.StatusInternalServerError, "no list")
			return
		}
		json.NewEncoder(w).Encode(f.containers)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
		i := find(strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json"))
		if i < 0 {
			fail(http.StatusNotFound, "No such image")
			return
		}
		json.NewEncoder(w).Encode(f.images[i])
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/images/"):
		if f.removeCode != 0 {
			fail(f.removeCode, "conflict: unable to remove")
			return
		}
		ref := strings.TrimPrefix(p, "/images/")
		i := find(ref)
		if i < 0 {
			fail(http.StatusNotFound, "No such image")
			return
		}
		im := &f.images[i]
		not := func(v string) bool { return v == ref }
		im.RepoTags, im.RepoDigests = slices.DeleteFunc(im.RepoTags, not), slices.DeleteFunc(im.RepoDigests, not)
		out := []map[string]string{{"Untagged": ref}}
		if len(im.RepoTags)+len(im.RepoDigests) == 0 {
			out = append(out, map[string]string{"Deleted": im.ID})
			f.images = slices.Delete(f.images, i, i+1)
		}
		json.NewEncoder(w).Encode(out)
	default:
		fail(http.StatusNotFound, "unexpected")
	}
}

// Images asks for every container, stopped ones too, with no filter, and
// marks an image used by the ID or the ref of any of them.
func TestImagesSeesEveryContainer(t *testing.T) {
	f := &imageStore{
		images: []storedImage{
			{ID: "sha256:a", RepoTags: []string{"a:1"}, RepoDigests: []string{"a@sha256:" + strings.Repeat("1", 64)}, Size: 7},
			{ID: "sha256:b", RepoTags: []string{"b:latest"}},
			{ID: "sha256:c", RepoTags: []string{"<none>:<none>"}, RepoDigests: []string{"<none>@<none>"}},
			// As the containerd image store lists one pulled by digest.
			{ID: "sha256:d", RepoTags: []string{"d@sha256:" + strings.Repeat("4", 64)}, RepoDigests: []string{"d@sha256:" + strings.Repeat("4", 64)}},
		},
		containers: []map[string]any{
			{"Id": "c1", "ImageID": "sha256:a", "Image": "sha256:a", "State": "exited"},
			{"Id": "c2", "ImageID": "sha256:other", "Image": "docker.io/library/b", "State": "running"},
		},
	}
	got, err := f.driver(t).Images(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []runtime.Image{
		{ID: "sha256:a", Tags: []string{"a:1"}, Digests: []string{"a@sha256:" + strings.Repeat("1", 64)}, Size: 7, InUse: true},
		{ID: "sha256:b", Tags: []string{"b:latest"}, InUse: true},
		{ID: "sha256:c"},
		{ID: "sha256:d", Digests: []string{"d@sha256:" + strings.Repeat("4", 64)}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("images %+v\nwant   %+v", got, want)
	}
	if f.listQuery.Get("all") != "1" || f.listQuery.Get("filters") != "" || f.listQuery.Get("limit") != "" {
		t.Errorf("containers listed with %v, want all of them", f.listQuery)
	}
}

// When which image a container uses is not known, there is no list.
func TestImagesUnknownUseIsAnError(t *testing.T) {
	f := &imageStore{images: []storedImage{{ID: "sha256:a", RepoTags: []string{"a:1"}}}, failLists: true}
	if got, err := f.driver(t).Images(context.Background()); err == nil || got != nil {
		t.Errorf("a failed container list gave %v, %v", got, err)
	}
	f = &imageStore{images: f.images, containers: []map[string]any{{"Id": "c1", "ImageID": ""}}}
	if got, err := f.driver(t).Images(context.Background()); err == nil || got != nil {
		t.Errorf("a container without an image ID gave %v, %v", got, err)
	}
}

// Every removal names one exact ref, never an ID, and is neither forced nor
// pruning; nothing else on the engine is changed.
func TestCleanupNeverForces(t *testing.T) {
	f := &imageStore{images: []storedImage{
		{ID: "sha256:a", RepoTags: []string{"example.net/a:1", "other/tool:1"}},
		{ID: "sha256:b", RepoDigests: []string{"example.net/b@sha256:" + strings.Repeat("2", 64)}},
	}}
	d := f.driver(t)
	if deleted, err := d.UntagImage(context.Background(), "sha256:a", "example.net/a:1"); err != nil || deleted {
		t.Errorf("untag one of two tags = %v, %v; want the image left", deleted, err)
	}
	dref := "example.net/b@sha256:" + strings.Repeat("2", 64)
	if deleted, err := d.UntagImage(context.Background(), "sha256:b", dref); err != nil || !deleted {
		t.Errorf("untag the last ref = %v, %v; want the image deleted", deleted, err)
	}
	want := []string{"DELETE /images/example.net/a:1?noprune=1", "DELETE /images/" + dref + "?noprune=1"}
	if !slices.Equal(f.writes, want) {
		t.Errorf("writes %q, want %q", f.writes, want)
	}
	if len(f.images) != 1 || !slices.Equal(f.images[0].RepoTags, []string{"other/tool:1"}) {
		t.Errorf("images left %+v, want the other tool's tag", f.images)
	}
}

// The checks right before a removal: each leaves the image, sends no
// removal and says ErrImageKept; so does the engine's own refusal.
func TestUntagImageKeeps(t *testing.T) {
	digest := "example.net/a@sha256:" + strings.Repeat("1", 64)
	store := func() *imageStore {
		return &imageStore{images: []storedImage{{ID: "sha256:a", RepoTags: []string{"example.net/a:1"}, RepoDigests: []string{digest}}}}
	}
	for _, tc := range []struct {
		name, id, ref string
		change        func(f *imageStore)
		sent          int
	}{
		{"the tag names another image", "sha256:old", "example.net/a:1", nil, 0},
		{"no image is named", "", "example.net/a:1", nil, 0},
		{"the ref is gone", "sha256:a", "example.net/a:2", nil, 0},
		{"a digest of a tagged image", "sha256:a", digest, nil, 0},
		{"a digest listed among the tags of a tagged image", "sha256:a", digest, func(f *imageStore) {
			f.images[0].RepoTags = []string{"example.net/a:1", digest}
		}, 0},
		{"a stopped container uses it", "sha256:a", "example.net/a:1", func(f *imageStore) {
			f.containers = []map[string]any{{"Id": "c", "ImageID": "sha256:a", "State": "exited"}}
		}, 0},
		{"the engine refuses", "sha256:a", "example.net/a:1", func(f *imageStore) { f.removeCode = http.StatusConflict }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := store()
			if tc.change != nil {
				tc.change(f)
			}
			deleted, err := f.driver(t).UntagImage(context.Background(), tc.id, tc.ref)
			if deleted || !errors.Is(err, runtime.ErrImageKept) {
				t.Errorf("UntagImage = %v, %v; want ErrImageKept", deleted, err)
			}
			if len(f.writes) != tc.sent || len(f.images) != 1 || !slices.Contains(f.images[0].RepoTags, "example.net/a:1") {
				t.Errorf("writes %q, images %+v", f.writes, f.images)
			}
		})
	}
	// Engine trouble is not a refusal: the pass ends at it.
	for name, change := range map[string]func(f *imageStore){
		"remove fails":      func(f *imageStore) { f.removeCode = http.StatusInternalServerError },
		"containers fail":   func(f *imageStore) { f.failLists = true },
		"unknown container": func(f *imageStore) { f.containers = []map[string]any{{"Id": "c"}} },
	} {
		f := store()
		change(f)
		if _, err := f.driver(t).UntagImage(context.Background(), "sha256:a", "example.net/a:1"); err == nil || errors.Is(err, runtime.ErrImageKept) {
			t.Errorf("%s: %v, want a failure", name, err)
		}
	}
}
