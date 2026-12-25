package docker

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A value of one app that the node refuses (a volume's owner, a NUL byte in
// an env value, a log option, a mount) holds back that app alone, with the
// reason: another organisation's deploy on the same node is applied, and an
// app it no longer has is removed.
func TestOneAppsRefusedValueHoldsOnlyItsApp(t *testing.T) {
	cases := map[string]struct {
		bad  func(c *model.Container, a *model.Assignment)
		want string
	}{
		"volume owner": {func(c *model.Container, a *model.Assignment) {
			a.Volumes = append(a.Volumes, model.VolumeSpec{Name: "sg-erin-shop-data", Path: "erin/shop/data", Owner: "x"})
			c.Mounts = []model.Mount{{Volume: "sg-erin-shop-data", ContainerPath: "/data"}}
		}, `container sg-erin-shop-web: volume sg-erin-shop-data: owner "x" is not numeric uid:gid`},
		"volume path": {func(c *model.Container, a *model.Assignment) {
			a.Volumes = append(a.Volumes, model.VolumeSpec{Name: "sg-erin-shop-data", Path: "erin/shop"})
			c.Mounts = []model.Mount{{Volume: "sg-erin-shop-data", ContainerPath: "/data"}}
		}, "container sg-erin-shop-web: volume sg-erin-shop-data: path"},
		"NUL in an env value": {func(c *model.Container, a *model.Assignment) {
			c.Env = map[string]string{"GREETING": "x\x00y"}
		}, "container sg-erin-shop-web: env variable GREETING has a value containing a NUL byte"},
		"log option": {func(c *model.Container, a *model.Assignment) {
			c.Log = &model.LogConfig{Driver: "syslog"}
		}, `container sg-erin-shop-web: log driver "syslog"`},
		"host path": {func(c *model.Container, a *model.Assignment) {
			c.Mounts = []model.Mount{{HostPath: "/var/run/docker.sock", ContainerPath: "/s", ReadOnly: true}}
		}, "container sg-erin-shop-web: mount at \"/s\": host path /var/run/docker.sock: only SheerGlass's platform containers"},
		"volume not assigned": {func(c *model.Container, a *model.Assignment) {
			c.Mounts = []model.Mount{{Volume: "sg-nowhere", ContainerPath: "/data"}}
		}, "container sg-erin-shop-web: mounts volume sg-nowhere, which is not in the assignment"},
		"network not assigned": {func(c *model.Container, a *model.Assignment) {
			c.Networks = append(c.Networks, "sg-erin-elsewhere")
		}, "container sg-erin-shop-web: joins network sg-erin-elsewhere, which is not in the assignment"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
			shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
			cache, _ := holdApp("erin", "shop", "cache", "valkey:8")
			crm, crmRunning := holdApp("acme", "crm", "web", "crm:1")
			worker, _ := holdApp("acme", "crm", "worker", "crm:1")
			worker.Mounts = []model.Mount{{Volume: "sg-acme-crm-files", ContainerPath: "/files"}}
			_, goneRunning := holdApp("acme", "old", "web", "old:1")
			f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, crmRunning, goneRunning},
				networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("acme", "crm", ",")}}
			root := t.TempDir()
			d := newDriver(f.client(t), root)
			d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
			a := &model.Assignment{
				Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-acme-crm-default"}},
				Volumes:  []model.VolumeSpec{{Name: "sg-acme-crm-files", Path: "acme/crm/files"}},
			}
			tc.bad(&shop, a)
			a.Containers = []model.Container{shop, cache, crm, worker}
			rep, err := applySettled(t, d, a)
			if err != nil {
				t.Fatalf("apply: %v, want only erin's shop held", err)
			}
			if !slices.Contains(createdNames(f), worker.Name) {
				t.Errorf("acme's new service was not made: created %v", createdNames(f))
			}
			if fi, err := os.Stat(filepath.Join(root, "volumes", "acme", "crm", "files")); err != nil || !fi.IsDir() {
				t.Errorf("acme's volume was not made: %v", err)
			}
			for _, c := range f.changed() {
				if strings.Contains(c, "erin") {
					t.Errorf("changed %q: the held app is left as it was", c)
				}
			}
			if !slices.Contains(f.changed(), "DELETE /containers/"+goneRunning.ID) {
				t.Errorf("acme's removed app was not removed: changes %q", f.changed())
			}
			if !strings.HasPrefix(rep.Held[shop.Name], tc.want) || rep.Held[cache.Name] != "container sg-erin-shop-cache: "+heldSibling || len(rep.Held) != 2 {
				t.Errorf("held %q, want shop: %q", rep.Held, tc.want)
			}
		})
	}
}

// Two organisations' apps on one node, one with a volume owner the node
// refuses and one with a NUL byte in an env value: each is held back with
// its reason, and a third organisation's deploy on the node is applied.
func TestTwoOrganisationsRefusedValuesHoldOnlyTheirApps(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Mounts = []model.Mount{{Volume: "sg-erin-shop-data", ContainerPath: "/data"}}
	blog, blogRunning := holdApp("bob", "blog", "web", "blog:1")
	blog.ConfigHash, blog.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	blog.Env = map[string]string{"TITLE": "a\x00b"}
	crm, _ := holdApp("acme", "crm", "web", "crm:1")
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, blogRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ","), holdNet("bob", "blog", ",")}}
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks:   []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-bob-blog-default"}, {Name: "sg-acme-crm-default"}},
		Volumes:    []model.VolumeSpec{{Name: "sg-erin-shop-data", Path: "erin/shop/data", Owner: "x"}},
		Containers: []model.Container{shop, blog, crm},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := createdNames(f); !slices.Equal(got, []string{crm.Name}) {
		t.Errorf("created %v, want acme's crm alone", got)
	}
	if !strings.Contains(rep.Held[shop.Name], `owner "x"`) || !strings.Contains(rep.Held[blog.Name], "NUL byte") || len(rep.Held) != 2 {
		t.Errorf("held %q", rep.Held)
	}
	for _, c := range f.changed() {
		if strings.Contains(c, "erin") || strings.Contains(c, "bob") {
			t.Errorf("changed %q: a held app is left as it was", c)
		}
	}
}

// An app held back keeps its volumes as they are: one that exists is not
// given to a new owner, though the deploy names one. A volume it has never
// had is made, empty and 0750, as a first deploy makes it: its runs,
// imports and backups find it while the app is held, and nothing the app
// runs with changes.
func TestHeldAppKeepsItsVolumesAndGetsItsNewOnes(t *testing.T) {
	var chowned []string
	chownVolume = func(f *os.File, _, _ int) error {
		chowned = append(chowned, filepath.Base(f.Name()))
		return nil
	}
	t.Cleanup(func() { chownVolume = chown })
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shop.ConfigHash, shop.Labels[resolve.LabelConfigHash] = "h-new", "h-new"
	shop.Env = map[string]string{"TITLE": "a\x00b"}
	shop.Mounts = []model.Mount{{Volume: "sg-erin-shop-data", ContainerPath: "/data"}}
	blog, _ := holdApp("erin", "blog", "web", "blog:1")
	blog.Env = map[string]string{"TITLE": "a\x00b"}
	blog.Mounts = []model.Mount{{Volume: "sg-erin-blog-new", ContainerPath: "/data"}}
	crm, _ := holdApp("acme", "crm", "web", "crm:1")
	crm.Mounts = []model.Mount{{Volume: "sg-acme-crm-data", ContainerPath: "/data"}}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning},
		networks: []network.Inspect{holdNet("erin", "shop", ",")}}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "volumes", "erin", "shop", "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	d := newDriver(f.client(t), root)
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks: []model.NetworkSpec{{Name: "sg-erin-shop-default"}, {Name: "sg-erin-blog-default"}, {Name: "sg-acme-crm-default"}},
		Volumes: []model.VolumeSpec{{Name: "sg-erin-shop-data", Path: "erin/shop/data", Owner: "999"},
			{Name: "sg-erin-blog-new", Path: "erin/blog/new", Owner: "999"},
			{Name: "sg-acme-crm-data", Path: "acme/crm/data", Owner: "998"}},
		Containers: []model.Container{shop, blog, crm},
	}
	rep, err := applySettled(t, d, a)
	if err != nil || rep.Held[shop.Name] == "" || rep.Held[blog.Name] == "" {
		t.Fatalf("apply: %v, held %q", err, rep.Held)
	}
	for _, v := range []string{"erin/blog/new", "acme/crm/data"} {
		fi, err := os.Stat(filepath.Join(root, "volumes", filepath.FromSlash(v)))
		if err != nil || !fi.IsDir() {
			t.Errorf("%s was not made: %v", v, err)
			continue
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o750 {
			t.Errorf("%s is %v, want 0750", v, fi.Mode().Perm())
		}
		if ents, _ := os.ReadDir(filepath.Join(root, "volumes", filepath.FromSlash(v))); len(ents) != 0 {
			t.Errorf("%s holds %v", v, ents)
		}
	}
	if want := []string{"new", "data"}; !slices.Equal(chowned, want) {
		t.Errorf("chowned %q, want blog's new volume and crm's (shop's existing one left)", chowned)
	}
}
