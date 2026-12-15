package resolve

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

func mustDeploy(t *testing.T, c model.Container) string {
	t.Helper()
	h, err := DeployHash(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestDeployHashGolden pins the deploy hash of a fixed container. It may
// never change: a change would recreate every container on every node.
func TestDeployHashGolden(t *testing.T) {
	const want = "2bc1228ae54a248072fb26e3b1d0f773a241c0d85dca9c8ca6f453135cf804de"
	if got := mustDeploy(t, goldenContainer()); got != want {
		t.Fatalf("deploy hash = %s, want %s", got, want)
	}
}

// TestDeployHashGoldenNested pins the deploy hash of a container with
// every nested type the hash marshals as it is (Mount, PortBinding, a
// non-Reload File, a Docker-command Health) filled in: a field added to
// one of them without omitempty moves it, and with it every container's
// hash at the next upgrade.
func TestDeployHashGoldenNested(t *testing.T) {
	c := goldenContainer()
	c.Mounts = []model.Mount{{Volume: "data", ContainerPath: "/data", ReadOnly: true}}
	c.Ports = []model.PortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80}}
	c.Files = []model.File{{Path: "/etc/a/a.conf", Content: []byte("x=1"), Mode: 0o600}}
	c.Health = &model.Health{Cmd: []string{"CMD", "true"}, Interval: 5 * time.Second, Timeout: 2 * time.Second, Retries: 4}
	const want = "39a7d1fc720d14cb751e0914c05ef7c3a828681bc8815ff2ec46f238dee9f232"
	if got := mustDeploy(t, c); got != want {
		t.Fatalf("deploy hash = %s, want %s", got, want)
	}
}

func TestDeployHashIgnores(t *testing.T) {
	base := func() model.Container {
		c := goldenContainer()
		c.Files = []model.File{{Path: "/etc/x/c.conf", Content: []byte("a"), Reload: true}}
		return c
	}
	want := mustDeploy(t, base())
	cases := map[string]func(c *model.Container){
		"networks":    func(c *model.Container) { c.Networks = []string{"sg-a-default", "sg-edge"} },
		"deployment":  func(c *model.Container) { c.Labels[LabelDeployment] = "d2" },
		"build label": func(c *model.Container) { c.Labels[LabelBuildVersion] = "9" },
		"hash label":  func(c *model.Container) { c.Labels[LabelConfigHash] = "zz" },
		"unaddressed": func(c *model.Container) { c.Unaddressed = true },
		"org label":   func(c *model.Container) { c.Labels[LabelOrg] = "other" },
		"log opts":    func(c *model.Container) { c.Log.Opts["max-size"] = "20m" },
		"update":      func(c *model.Container) { c.Update = model.UpdateStopFirst },
		"stop grace":  func(c *model.Container) { c.StopGrace = time.Minute },
		"prior hash":  func(c *model.Container) { c.PriorHash = "p" },
		"build ver":   func(c *model.Container) { c.BuildVersion = 3 },
		"secret env":  func(c *model.Container) { c.SecretEnv = []string{"A"} },
		"reload file": func(c *model.Container) { c.Files[0].Content = []byte("b") },
	}
	for name, f := range cases {
		c := base()
		f(&c)
		if got := mustDeploy(t, c); got != want {
			t.Errorf("%s changed the deploy hash", name)
		}
	}
}

func TestDeployHashCovers(t *testing.T) {
	base := func() model.Container {
		c := goldenContainer()
		c.Files = []model.File{{Path: "/etc/x/c.conf", Content: []byte("a")}}
		return c
	}
	want := mustDeploy(t, base())
	cases := map[string]func(c *model.Container){
		"image":      func(c *model.Container) { c.Image = "img@sha256:01" },
		"env":        func(c *model.Container) { c.Env["A"] = "2" },
		"cmd":        func(c *model.Container) { c.Cmd = []string{"run"} },
		"mounts":     func(c *model.Container) { c.Mounts = []model.Mount{{Volume: "v", ContainerPath: "/d"}} },
		"aliases":    func(c *model.Container) { c.Aliases = []string{"web", "w2"} },
		"health":     func(c *model.Container) { c.Health.HTTPPath = "/x" },
		"cpus":       func(c *model.Container) { c.CPUs = 1 },
		"memory":     func(c *model.Container) { c.MemoryMB = 512 },
		"ports":      func(c *model.Container) { c.Ports = []model.PortBinding{{HostPort: 80, ContainerPort: 80}} },
		"ipv4":       func(c *model.Container) { c.IPv4 = map[string]string{"n": "10.0.0.2"} },
		"ipv4 alt":   func(c *model.Container) { c.IPv4Alt = map[string]string{"n": "10.0.0.3"} },
		"log driver": func(c *model.Container) { c.Log.Driver = "fluentd" },
		"file":       func(c *model.Container) { c.Files[0].Content = []byte("b") },
		"label":      func(c *model.Container) { c.Labels["x"] = "y" },
	}
	for name, f := range cases {
		c := base()
		f(&c)
		if got := mustDeploy(t, c); got == want {
			t.Errorf("%s did not change the deploy hash", name)
		}
	}
}

func TestDeployHashRefusesSealed(t *testing.T) {
	c := model.Container{Name: "c", Image: "i", Env: map[string]string{"A": "sgs1.secretvalue", "B": "plainvalue"}, SecretEnv: []string{"A"}, Sealed: []string{"A"}}
	_, err := DeployHash(c)
	if err == nil || !strings.Contains(err.Error(), "deploy hash after sealing") {
		t.Fatalf("err = %v", err)
	}
	for _, v := range c.Env {
		if strings.Contains(err.Error(), v) {
			t.Fatalf("error carries an env value: %v", err)
		}
	}
}

func TestStampBuildPriorHash(t *testing.T) {
	fresh := func() model.Container {
		c := goldenContainer()
		if err := SetConfigHash(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	l := fresh().ConfigHash
	d := mustDeploy(t, goldenContainer())
	if l == d {
		t.Fatal("legacy and deploy hash coincide; the test proves nothing")
	}
	cases := []struct {
		name string
		old  *model.Container
		want string
	}{
		{"nil old", nil, ""},
		{"legacy matching", &model.Container{ConfigHash: l}, l},
		{"legacy other", &model.Container{ConfigHash: "other"}, ""},
		{"u1 carry", &model.Container{BuildVersion: 1, ConfigHash: d, PriorHash: "p0"}, "p0"},
		{"u1 changed", &model.Container{BuildVersion: 1, ConfigHash: "other", PriorHash: "p0"}, ""},
		// A U1 container carries the deploy hash: one whose hash is the
		// legacy L is no proof of anything.
		{"u1 with the legacy hash", &model.Container{BuildVersion: 1, ConfigHash: l, PriorHash: "p0"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fresh()
			if err := StampBuild(&c, tc.old); err != nil {
				t.Fatal(err)
			}
			if c.PriorHash != tc.want {
				t.Errorf("PriorHash = %q, want %q", c.PriorHash, tc.want)
			}
			if c.ConfigHash != d || c.Labels[LabelConfigHash] != c.ConfigHash {
				t.Errorf("config hash %q, label %q, want %q", c.ConfigHash, c.Labels[LabelConfigHash], d)
			}
			if c.Labels[LabelBuildVersion] != "1" || c.BuildVersion != 1 {
				t.Errorf("build version %d, label %q", c.BuildVersion, c.Labels[LabelBuildVersion])
			}
		})
	}
}

func TestStripU1(t *testing.T) {
	c := goldenContainer()
	c.Update = model.UpdateStartFirst
	c.StopGrace = time.Second
	c.BuildVersion = 1
	c.PriorHash = "p"
	c.IPv4Alt = map[string]string{"n": "10.0.0.5"}
	c.Unaddressed = true
	c.ConfigHash = "h"
	c.Labels[LabelBuildVersion] = "1"
	StripU1(&c)
	if c.Update != "" || c.StopGrace != 0 || c.BuildVersion != 0 || c.PriorHash != "" || c.IPv4Alt != nil || c.Unaddressed {
		t.Fatalf("not stripped: %+v", c)
	}
	if _, ok := c.Labels[LabelBuildVersion]; ok {
		t.Fatal("build-version label kept")
	}
	if c.ConfigHash != "h" {
		t.Fatal("ConfigHash touched")
	}
}

// A new build version is stamped only on a container new to the
// assignment, one whose hash changed (the agent recreates it, so it is
// built by this release), or one of the app being deployed now (its
// deployment label moved); any other keeps the stored one, a container
// stored without one counting as build 1. An unchanged hash is never
// restamped outside its app's deploy, so an older agent rebuilds nothing.
func TestStampBuildKeepsBuildOutsideADeploy(t *testing.T) {
	old := BuildVersion
	BuildVersion = 2
	t.Cleanup(func() { BuildVersion = old })
	const changed = "a hash it no longer has"
	// stored is the stored container: with build 0 it carries the legacy
	// hash, else the deploy hash; hash, when set, replaces either.
	stored := func(build int, dep, app, hash string) *model.Container {
		return &model.Container{BuildVersion: build, ConfigHash: hash, Labels: map[string]string{LabelDeployment: dep, LabelApp: app}}
	}
	cases := []struct {
		name     string
		dep, app string
		old      *model.Container
		want     int
	}{
		{"new container", "dep1", "a", nil, 2},
		{"recompose", "dep1", "a", stored(1, "dep1", "a", ""), 1},
		{"recompose, stored without a build", "dep1", "a", stored(0, "dep1", "a", ""), 1},
		{"recompose, stored newer", "dep1", "a", stored(3, "dep1", "a", ""), 3},
		{"recompose that changes its hash", "dep1", "a", stored(1, "dep1", "a", changed), 2},
		{"recompose that changes its hash, stored without a build", "dep1", "a", stored(0, "dep1", "a", changed), 2},
		{"deploy of its app", "dep2", "a", stored(1, "dep1", "a", ""), 2},
		{"platform at a deploy", "dep2", PlatformApp, stored(1, "dep1", PlatformApp, ""), 1},
		{"platform whose hash changes", "dep2", PlatformApp, stored(1, "dep1", PlatformApp, changed), 2},
	}
	for _, tc := range cases {
		c := goldenContainer()
		c.Labels = map[string]string{LabelDeployment: tc.dep, LabelApp: tc.app}
		if err := SetConfigHash(&c); err != nil {
			t.Fatal(err)
		}
		if tc.old != nil && tc.old.ConfigHash == "" {
			tc.old.ConfigHash = mustDeploy(t, c)
			if tc.old.BuildVersion == 0 {
				tc.old.ConfigHash = c.ConfigHash // the legacy hash
			}
		}
		if err := StampBuild(&c, tc.old); err != nil {
			t.Fatal(err)
		}
		if c.BuildVersion != tc.want || c.Labels[LabelBuildVersion] != strconv.Itoa(tc.want) {
			t.Errorf("%s: build version %d, label %q, want %d", tc.name, c.BuildVersion, c.Labels[LabelBuildVersion], tc.want)
		}
	}
}

// StampBuild writes its labels to a copy: the map it was given (a stored
// fragment's, say) is left as it was.
func TestStampBuildClonesLabels(t *testing.T) {
	c := goldenContainer()
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	shared := c.Labels
	if err := StampBuild(&c, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := shared[LabelBuildVersion]; ok {
		t.Error("StampBuild wrote the build version into the map it was given")
	}
	if c.Labels[LabelBuildVersion] != "1" {
		t.Errorf("stamped labels %v", c.Labels)
	}
}

// TestRestartZeroGenKeepsHashes keeps a container never restarted on the
// hashes it had before restart generations existed (golden values computed
// on main's code): Restart is omitempty in both hashes.
func TestRestartZeroGenKeepsHashes(t *testing.T) {
	c := goldenContainer()
	c.Restart = 0
	if got := mustDeploy(t, c); got != "2bc1228ae54a248072fb26e3b1d0f773a241c0d85dca9c8ca6f453135cf804de" {
		t.Fatalf("deploy hash = %s", got)
	}
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	if c.ConfigHash != "857ff52246bf68f263b257dd82f0467b761e3e236af77602d89da05b5dfc17de" {
		t.Fatalf("config hash = %s", c.ConfigHash)
	}
	// A generation moves both.
	r := goldenContainer()
	r.Restart = 1
	if mustDeploy(t, r) == mustDeploy(t, goldenContainer()) {
		t.Fatal("deploy hash ignores the restart generation")
	}
	if err := SetConfigHash(&r); err != nil {
		t.Fatal(err)
	}
	if r.ConfigHash == c.ConfigHash {
		t.Fatal("config hash ignores the restart generation")
	}
}
