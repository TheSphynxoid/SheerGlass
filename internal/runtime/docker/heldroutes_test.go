package docker

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

const testEdge = "10.0.10.0/24"

// caddyOn is the box's Caddy, image image, given routes, with its files
// directory under root, live with the routes live there; and its running
// container.
func caddyOn(t *testing.T, root, image string, routes, live []ingress.Route) (model.Container, container.Summary, mount.Mount) {
	t.Helper()
	conf, err := ingress.CaddyConfig(routes, ingress.CaddyOptions{EdgeSubnet: testEdge})
	if err != nil {
		t.Fatal(err)
	}
	l := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: ingress.PlatformApp,
		resolve.LabelService: "caddy", resolve.LabelConfigHash: "h-caddy", resolve.LabelBuildVersion: "1"}
	c := model.Container{Name: ingress.CaddyName, Image: image, Labels: l, ConfigHash: "h-caddy", BuildVersion: 1,
		Files: []model.File{{Path: ingress.CaddyConfigPath, Content: conf, Mode: 0o644, Reload: true}}}
	s := summary(c.Name, l, container.StateRunning)
	s.ImageID = "sha256:abc"
	dir := filepath.Join(root, "platform", ingress.CaddyName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	liveConf, err := ingress.CaddyConfig(live, ingress.CaddyOptions{EdgeSubnet: testEdge})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "caddy.json"), liveConf, 0o644); err != nil {
		t.Fatal(err)
	}
	return c, s, mount.Mount{Type: mount.TypeBind, Source: dir, Target: "/etc/sheerglass"}
}

// routesOn is each domain's upstream in the Caddy config written under root.
func routesOn(t *testing.T, root string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "platform", ingress.CaddyName, "caddy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match  []struct{ Host []string }
						Handle []struct {
							Handler   string
							Upstreams []struct{ Dial string }
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range cfg.Apps.HTTP.Servers["sheerglass"].Routes {
		if len(r.Match) == 1 && len(r.Match[0].Host) == 1 && len(r.Handle) == 1 && r.Handle[0].Handler == "reverse_proxy" {
			out[r.Match[0].Host[0]] = r.Handle[0].Upstreams[0].Dial
		}
	}
	return out
}

func unpullable(f *fakeEngine, refs ...string) {
	f.imagesExcept = map[string]bool{}
	for _, r := range refs {
		f.imagesExcept[r] = true
	}
	f.pull = func(w http.ResponseWriter, r *http.Request) {
		for _, ref := range refs {
			name, _, _ := strings.Cut(ref, ":")
			if strings.Contains(r.URL.RawQuery, name) {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"message":"manifest unknown"}`))
				return
			}
		}
		w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
	}
}

// A deploy that moves its app's domain to another port, and whose image
// can't be had, leaves the app as it was, and Caddy routing to it where it
// still listens: the old port. Another app's change in the same apply
// reaches Caddy.
func TestHeldAppKeepsItsRoute(t *testing.T) {
	root := t.TempDir()
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.Image = "shop:typo"
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	caddy, caddyRunning, m := caddyOn(t, root, "caddy:2",
		[]ingress.Route{{Domain: "shop.example.net", Upstream: shop.Name + ":8080"}, {Domain: "crm.example.net", Upstream: crm.Name + ":9000"}},
		[]ingress.Route{{Domain: "shop.example.net", Upstream: shop.Name + ":80"}, {Domain: "crm.example.net", Upstream: crm.Name + ":80"}})
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, crmRunning, caddyRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")},
		mounts:   map[string][]mount.Mount{caddyRunning.ID: {m}}}
	unpullable(f, "shop:typo")
	d := newDriver(f.client(t), root)
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
		Containers: []model.Container{shop, crm, caddy},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if rep.Held[shop.Name] == "" {
		t.Fatalf("held %q", rep.Held)
	}
	got := routesOn(t, root)
	if got["shop.example.net"] != shop.Name+":80" || got["crm.example.net"] != crm.Name+":9000" {
		t.Errorf("routes %v: want the held shop on its old port, crm on its new one", got)
	}
}

// Caddy's own new image can't be had: the platform is held, its running
// Caddy kept, and the other apps' route changes still reach it.
func TestHeldCaddyStillTakesRoutes(t *testing.T) {
	root := t.TempDir()
	crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
	caddy, caddyRunning, m := caddyOn(t, root, "caddy:typo",
		[]ingress.Route{{Domain: "crm.example.net", Upstream: crm.Name + ":9000"}},
		[]ingress.Route{{Domain: "crm.example.net", Upstream: crm.Name + ":80"}})
	caddy.ConfigHash, caddy.Labels[resolve.LabelConfigHash] = "h-caddy-new", "h-caddy-new"
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{crmRunning, caddyRunning},
		networks: []network.Inspect{holdNet("acme", "crm", ",")},
		mounts:   map[string][]mount.Mount{caddyRunning.ID: {m}}}
	unpullable(f, "caddy:typo")
	d := newDriver(f.client(t), root)
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-acme-crm-default"}},
		Containers: []model.Container{crm, caddy},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if rep.Held[caddy.Name] == "" {
		t.Fatalf("held %q", rep.Held)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, caddyRunning.ID) || strings.Contains(c, ingress.CaddyName) {
			t.Errorf("changed %q: the held Caddy is kept as it runs", c)
		}
	}
	if got := routesOn(t, root); got["crm.example.net"] != crm.Name+":9000" {
		t.Errorf("routes %v: want crm's new route", got)
	}
}
