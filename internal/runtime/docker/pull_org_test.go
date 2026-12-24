package docker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/moby/moby/client"
)

// fakeRegistryDaemon is a Docker daemon whose registry lets only user
// allow pull or inspect an image; present says whether the image is
// already on the node. It records the auth of each pull and inspect.
type fakeRegistryDaemon struct {
	mu       sync.Mutex
	present  bool
	allow    string
	pulls    []string
	inspects []string
}

func (f *fakeRegistryDaemon) client(t *testing.T) *client.Client {
	t.Helper()
	allowed := func(t *testing.T, auth string) bool {
		return auth != "" && decodeAuth(t, auth)["username"] == f.allow
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		defer f.mu.Unlock()
		auth := r.Header.Get("X-Registry-Auth")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/images/create"):
			f.pulls = append(f.pulls, auth)
			if !allowed(t, auth) {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte(`{"message":"unauthorized"}`))
				return
			}
			f.present = true
			w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
		case strings.Contains(r.URL.Path, "/distribution/"):
			f.inspects = append(f.inspects, auth)
			if !allowed(t, auth) {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"message":"unauthorized"}`))
				return
			}
			w.Write([]byte(`{"Descriptor":{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:` + strings.Repeat("d", 64) + `","size":1},"Platforms":[]}`))
		case strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/images/"):
			if !f.present {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"message":"No such image"}`))
				return
			}
			w.Write([]byte(`{"Id":"sha256:abc"}`))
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

const privRef = "ghcr.io/owner/private@sha256:0000000000000000000000000000000000000000000000000000000000000000"

// servedFor serves user's login for org and says whether org owns the node.
func servedFor(user string, ownOrg string) func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
	return func(_ context.Context, _, org string) (*model.RegistryAuth, bool, error) {
		var l *model.RegistryAuth
		if user != "" {
			l = &model.RegistryAuth{Host: "ghcr.io", Username: user, Password: "p"}
		}
		return l, org == ownOrg, nil
	}
}

// An image the box owner pulled is not used for another organisation's
// container unless that organisation's own login reaches it.
func TestCachedImageNeedsTheOrgsAccess(t *testing.T) {
	f := &fakeRegistryDaemon{present: true, allow: "ghuser"}
	d := newDriver(f.client(t), t.TempDir())
	d.AuthFile = authFile(t)
	d.PullLogin = servedFor("", "default")
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err == nil {
		t.Fatal("acme used the box owner's private image without access")
	}
	if len(f.pulls) != 0 || len(f.inspects) != 1 || f.inspects[0] != "" {
		t.Errorf("pulls %v inspects %v, want one anonymous registry check", f.pulls, f.inspects)
	}
	// The default organisation uses it as before, without a check.
	if _, err := d.ensureImage(context.Background(), privRef, "default"); err != nil {
		t.Fatal(err)
	}
	if len(f.inspects) != 1 {
		t.Errorf("the box owner's container was checked: %v", f.inspects)
	}
	// An organisation whose own login reaches the image uses the copy.
	f.allow = "acmebot"
	d.PullLogin = servedFor("acmebot", "default")
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err != nil {
		t.Fatalf("acme with access: %v", err)
	}
	if got := decodeAuth(t, f.inspects[len(f.inspects)-1])["username"]; got != "acmebot" {
		t.Errorf("checked with %q, want acme's login", got)
	}
}

// Another organisation's pull never falls back to the node's own login.
func TestOrgPullNeverUsesTheNodesLogin(t *testing.T) {
	f := &fakeRegistryDaemon{allow: "ghuser"}
	d := newDriver(f.client(t), t.TempDir())
	d.AuthFile = authFile(t)
	d.PullLogin = servedFor("", "default")
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err == nil {
		t.Fatal("acme pulled with the node's own login")
	}
	if len(f.pulls) != 1 || f.pulls[0] != "" {
		t.Errorf("pulls %v, want one anonymous pull", f.pulls)
	}
	// Nor after its own login is refused.
	f.pulls = nil
	d.PullLogin = servedFor("acmebot", "default")
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err == nil {
		t.Fatal("acme pulled after its login was refused")
	}
	for _, a := range f.pulls {
		if a != "" && decodeAuth(t, a)["username"] == "ghuser" {
			t.Errorf("acme's pull used the node's login: %v", f.pulls)
		}
	}
	// The default organisation's pull still may.
	d.PullLogin = servedFor("", "default")
	if _, err := d.ensureImage(context.Background(), privRef, "default"); err != nil {
		t.Fatalf("default organisation's pull: %v", err)
	}
}

// When the control plane cannot answer, a cached image is used for another
// organisation only once its access was shown.
func TestCachedImageWithoutAnAnswerFailsClosed(t *testing.T) {
	f := &fakeRegistryDaemon{present: true, allow: "acmebot"}
	d := newDriver(f.client(t), t.TempDir())
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return nil, false, errors.New("unreachable")
	}
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err == nil {
		t.Fatal("acme used a cached image with no answer")
	}
	d.PullLogin = servedFor("acmebot", "default")
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err != nil {
		t.Fatal(err)
	}
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return nil, false, errors.New("unreachable")
	}
	if _, err := d.ensureImage(context.Background(), privRef, "acme"); err != nil {
		t.Errorf("acme's shown access was forgotten: %v", err)
	}
}

// Every organisation's use of an image on the node is checked with its own
// login, whatever came of another's: the first refused, the next is still
// asked, and only the one its own login reaches may run it.
func TestEveryOrgIsCheckedForAnImageOnTheNode(t *testing.T) {
	for _, order := range [][]string{{"o-a", "o-b", "o-c"}, {"o-b", "o-a", "o-c"}} {
		f := &fakeRegistryDaemon{present: true, allow: "user-o-b"}
		d := newDriver(f.client(t), t.TempDir())
		d.AuthFile = authFile(t)
		d.PullLogin = func(_ context.Context, _, org string) (*model.RegistryAuth, bool, error) {
			return &model.RegistryAuth{Host: "ghcr.io", Username: "user-" + org, Password: "p"}, false, nil
		}
		var cs []model.Container
		for _, o := range order {
			cs = append(cs, imageOf(o, o, privRef, "d1"))
		}
		images, failed, _ := settle(t, d, nil, cs)
		for _, o := range order {
			if ok := images.ok[imageOrg{privRef, o}]; ok != (o == "o-b") || (failed[o] == nil) != ok {
				t.Errorf("%v: %s ok %v, failed %v", order, o, ok, failed[o])
			}
		}
		f.mu.Lock()
		asked := map[string]bool{}
		for _, a := range f.inspects {
			asked[decodeAuth(t, a)["username"]] = true
		}
		f.mu.Unlock()
		if len(asked) != 3 {
			t.Errorf("%v: asked the registry for %v, want each organisation's own login", order, asked)
		}
	}
}
