package docker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// imageDaemon answers image inspects and pulls: have holds the refs on
// the node, refuse the refs whose pull fails. Every image's ID is
// "sha256:id-<ref>" and its one repo digest "example.net/<ref>@sha256:d".
type imageDaemon struct {
	mu     sync.Mutex
	have   map[string]bool
	refuse map[string]bool
	pulls  []string
}

func imageID(ref string) string     { return "sha256:id-" + ref }
func imageDigest(ref string) string { return "example.net/" + ref + "@sha256:d" }

func (f *imageDaemon) client(t *testing.T) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		defer f.mu.Unlock()
		p := versioned.ReplaceAllString(r.URL.Path, "")
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodPost && p == "/images/create":
			ref := strings.TrimPrefix(r.URL.Query().Get("fromImage"), "docker.io/library/")
			if tag := r.URL.Query().Get("tag"); tag != "" {
				ref += ":" + tag
			}
			f.pulls = append(f.pulls, ref)
			if f.refuse[ref] {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte(`{"message":"pull refused"}`))
				return
			}
			f.have[ref] = true
			w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
			ref, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json"))
			if !f.have[ref] {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"message":"No such image"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": imageID(ref), "RepoDigests": []string{imageDigest(ref)}})
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"unexpected"}`))
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// An image on the node is reported with the ID and repo digests of its
// inspect and Pulled false; one ensureImage pulls, with Pulled true.
func TestEnsureImageReportsIDAndDigest(t *testing.T) {
	f := &imageDaemon{have: map[string]bool{"present:1": true}}
	d := newDriver(f.client(t), t.TempDir())
	d.AuthFile = authFile(t)
	ctx := context.Background()

	got, err := d.ensureImage(ctx, "present:1", "")
	if err != nil {
		t.Fatal(err)
	}
	want := imageFound{ID: imageID("present:1"), Digests: []string{imageDigest("present:1")}}
	if got.ID != want.ID || !slices.Equal(got.Digests, want.Digests) || got.Pulled {
		t.Errorf("present image = %+v, want %+v", got, want)
	}
	if len(f.pulls) != 0 {
		t.Errorf("pulled %v, want nothing", f.pulls)
	}

	got, err = d.ensureImage(ctx, "missing:2", "")
	if err != nil {
		t.Fatal(err)
	}
	want = imageFound{ID: imageID("missing:2"), Digests: []string{imageDigest("missing:2")}, Pulled: true}
	if got.ID != want.ID || !slices.Equal(got.Digests, want.Digests) || !got.Pulled {
		t.Errorf("pulled image = %+v, want %+v", got, want)
	}
	// No registry credential travels with what is reported.
	b, _ := json.Marshal(imageUse("missing:2", got, nil, "web"))
	if strings.Contains(string(b), sentinelPass) {
		t.Errorf("an image use carries the registry password: %s", b)
	}
}

// ensureImages reports each image it has, also when another one's pull
// failed; an image pulled for one organisation's turn stays Pulled when
// the next organisation finds it.
func TestEnsureImagesReportsWhatItHas(t *testing.T) {
	f := &imageDaemon{have: map[string]bool{"present:1": true}, refuse: map[string]bool{"broken:1": true}}
	d := newDriver(f.client(t), t.TempDir())
	d.AuthFile = t.TempDir() + "/no-such-config.json"
	org := func(o string) map[string]string { return map[string]string{resolve.LabelOrg: o} }
	cs := []model.Container{
		{Name: "a", Image: "present:1", Labels: org("o1")},
		{Name: "b", Image: "fresh:1", Labels: org("o1")},
		{Name: "c", Image: "fresh:1", Labels: org("o2")},
		{Name: "d", Image: "broken:1", Labels: org("o1")},
	}
	images, err := d.ensureImages(context.Background(), cs)
	if err == nil || !strings.Contains(err.Error(), "container d") {
		t.Fatalf("err = %v, want container d's pull failure", err)
	}
	if len(images) != 2 || images["present:1"].Pulled || !images["fresh:1"].Pulled ||
		images["fresh:1"].ID != imageID("fresh:1") {
		t.Errorf("images = %+v, want present:1 found and fresh:1 pulled", images)
	}
	uses := imageUses(cs, images)
	var names []string
	for _, u := range uses {
		names = append(names, u.Ref+"/"+u.Org)
	}
	if !slices.Equal(names, []string{"present:1/o1", "fresh:1/o1", "fresh:1/o2"}) {
		t.Errorf("uses = %v", names)
	}
}

// Apply's report carries one image use per container, with its labels'
// organisation, app, service (a resource's as "resource:<name>") and
// deployment.
func TestApplyReportsImages(t *testing.T) {
	d, f := renameEngine(t, galerieRunning())
	f.networks = []network.Inspect{{Network: network.Network{Name: relabelNet, ID: "net-galerie",
		Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "galerie"}}}}
	a := relabelAssignment("default", "galerie")
	for i := range a.Containers {
		a.Containers[i].Labels[resolve.LabelDeployment] = "dp-7"
	}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	want := []runtime.ImageUse{
		{Ref: "galerie:1", ID: "sha256:abc", Org: "default", App: "galerie", Service: "web", Deployment: "dp-7"},
		{Ref: "galerie:1", ID: "sha256:abc", Org: "default", App: "galerie", Service: "worker", Deployment: "dp-7"},
		{Ref: "galerie:1", ID: "sha256:abc", Org: "default", App: "galerie", Service: "resource:db", Deployment: "dp-7"},
	}
	if len(rep.Images) != len(want) {
		t.Fatalf("images = %+v, want %+v", rep.Images, want)
	}
	for i := range want {
		g := rep.Images[i]
		g.Digests = nil
		if g.Ref != want[i].Ref || g.ID != want[i].ID || g.Org != want[i].Org || g.App != want[i].App ||
			g.Service != want[i].Service || g.Deployment != want[i].Deployment || g.Pulled {
			t.Errorf("image %d = %+v, want %+v", i, rep.Images[i], want[i])
		}
	}
}

// StartRun reports its image's use through OnImage, as service "run:run",
// before it creates the container.
func TestStartRunReportsItsImage(t *testing.T) {
	root := t.TempDir()
	f := &fakeEngine{images: true, networks: []network.Inspect{{Network: network.Network{Name: "sg-shop-default", ID: "net1",
		Labels: map[string]string{resolve.LabelManaged: "true"}}}}}
	d := newDriver(f.client(t), root)
	spec := runSpec(root)
	spec.Container.Mounts, spec.Volumes = nil, nil
	spec.Container.Labels = map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "o-acme", resolve.LabelApp: "shop"}
	var got []runtime.ImageUse
	spec.OnImage = func(u runtime.ImageUse) {
		if c := f.changed(); len(c) != 0 {
			t.Errorf("OnImage after %v; want it before the create", c)
		}
		got = append(got, u)
	}
	if err := d.StartRun(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "sha256:abc" || got[0].Ref != spec.Container.Image || got[0].Org != "o-acme" ||
		got[0].App != "shop" || got[0].Service != "run:run" || got[0].Deployment != "" {
		t.Errorf("OnImage got %+v", got)
	}
}
