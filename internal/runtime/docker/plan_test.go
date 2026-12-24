package docker

import (
	"context"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

func containerNames(cs []model.Container) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func TestOrderPutsDependenciesFirst(t *testing.T) {
	cs := []model.Container{
		{Name: "sg-a-web", DependsOn: []string{"sg-a-api"}},
		{Name: "sg-a-api", DependsOn: []string{"sg-a-db", "sg-other-node"}},
		{Name: "sg-a-db"},
	}
	got, err := order(cs)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"sg-a-db", "sg-a-api", "sg-a-web"}; !slices.Equal(containerNames(got), want) {
		t.Fatalf("order = %v, want %v", containerNames(got), want)
	}
}

func TestOrderRejectsCycle(t *testing.T) {
	_, err := order([]model.Container{
		{Name: "sg-a-x", DependsOn: []string{"sg-a-y"}},
		{Name: "sg-a-y", DependsOn: []string{"sg-a-x"}},
	})
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("err = %v, want a dependency cycle error", err)
	}
}

func summary(name string, labels map[string]string, state container.ContainerState) container.Summary {
	return container.Summary{ID: "id-" + name, Names: []string{"/" + name}, Labels: labels, State: state}
}

var managedLabels = map[string]string{resolve.LabelManaged: "true"}

func TestManagedNeedsLabelAndSelector(t *testing.T) {
	sel := map[string]string{"sheerglass.test": "t1"}
	cases := []struct {
		labels map[string]string
		sel    map[string]string
		want   bool
	}{
		{nil, nil, false},
		{map[string]string{resolve.LabelManaged: "false"}, nil, false},
		{managedLabels, nil, true},
		{managedLabels, sel, false},
		{map[string]string{resolve.LabelManaged: "true", "sheerglass.test": "t1"}, sel, true},
		{map[string]string{"sheerglass.test": "t1"}, sel, false},
	}
	for i, c := range cases {
		if got := isManaged(c.labels, c.sel); got != c.want {
			t.Errorf("case %d: isManaged(%v, %v) = %v, want %v", i, c.labels, c.sel, got, c.want)
		}
	}
}

func TestNameConflictsNameUnlabeledObjects(t *testing.T) {
	a := &model.Assignment{
		Containers: []model.Container{{Name: "sg-a-web"}, {Name: "sg-a-db"}},
		Networks:   []model.NetworkSpec{{Name: "sg-a-default"}},
	}
	cs := []container.Summary{
		summary("sg-a-web", nil, container.StateRunning),          // unlabeled, same name
		summary("sg-a-db", managedLabels, container.StateRunning), // ours
		summary("sg-zz-unrelated", nil, container.StateRunning),   // not in the assignment
		summary("hand-run", map[string]string{"x": "y"}, container.StateRunning),
	}
	ns := []network.Summary{{Network: network.Network{Name: "sg-a-default", Labels: map[string]string{"other": "1"}}}}
	err := nameConflicts(a, cs, ns, nil)
	if err == nil {
		t.Fatal("no error for unlabeled objects named like assignment objects")
	}
	for _, want := range []string{"sg-a-web", "sg-a-default"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
	for _, not := range []string{"sg-a-db", "sg-zz-unrelated", "hand-run"} {
		if strings.Contains(err.Error(), not) {
			t.Errorf("error %q names %s, which is not a conflict", err, not)
		}
	}
	if err := nameConflicts(a, cs[1:], nil, nil); err != nil {
		t.Fatalf("managed same-name objects are not conflicts: %v", err)
	}
}

func TestDecide(t *testing.T) {
	c := model.Container{Name: "sg-a-web", ConfigHash: "h1"}
	ex := func(hash, image string, st container.ContainerState) *container.Summary {
		s := summary("sg-a-web", map[string]string{resolve.LabelManaged: "true", resolve.LabelConfigHash: hash}, st)
		s.ImageID = image
		return &s
	}
	cases := []struct {
		name  string
		ex    *container.Summary
		force bool
		want  action
	}{
		{"absent", nil, false, actCreate},
		{"same running", ex("h1", "sha256:i1", container.StateRunning), false, actKeep},
		{"same exited", ex("h1", "sha256:i1", container.StateExited), false, actStart},
		{"same created", ex("h1", "sha256:i1", container.StateCreated), false, actStart},
		{"hash differs", ex("h0", "sha256:i1", container.StateRunning), false, actRecreate},
		{"image differs", ex("h1", "sha256:i0", container.StateRunning), false, actRecreate},
		{"forced", ex("h1", "sha256:i1", container.StateRunning), true, actRecreate},
	}
	for _, tc := range cases {
		if got, _ := decide(c, tc.ex, "sha256:i1", tc.force); got != tc.want {
			t.Errorf("%s: decide = %v, want %v", tc.name, got, tc.want)
		}
	}

	// U1: a pre-U1 container matches its prior hash; a build change waits
	// for a deploy, and never touches the platform.
	running := func(labels map[string]string) *container.Summary {
		l := map[string]string{resolve.LabelManaged: "true"}
		maps.Copy(l, labels)
		s := summary("sg-a-web", l, container.StateRunning)
		s.ImageID = "sha256:i1"
		return &s
	}
	wantC := func(hash, prior string, build int, dep, app string) model.Container {
		return model.Container{Name: "sg-a-web", ConfigHash: hash, PriorHash: prior, BuildVersion: build,
			Labels: map[string]string{resolve.LabelDeployment: dep, resolve.LabelApp: app}}
	}
	u1 := []struct {
		name string
		c    model.Container
		ex   *container.Summary
		want action
		why  string
	}{
		{"legacy label matches prior",
			model.Container{Name: "sg-a-web", ConfigHash: "D", PriorHash: "L", BuildVersion: 1},
			running(map[string]string{resolve.LabelConfigHash: "L"}), actKeep, ""},
		{"legacy, no prior",
			model.Container{Name: "sg-a-web", ConfigHash: "D", BuildVersion: 1},
			running(map[string]string{resolve.LabelConfigHash: "L"}), actRecreate, "config changed"},
		{"U1 label ignores prior",
			model.Container{Name: "sg-a-web", ConfigHash: "D", PriorHash: "L", BuildVersion: 1},
			running(map[string]string{resolve.LabelConfigHash: "L", resolve.LabelBuildVersion: "1"}), actRecreate, "config changed"},
		{"older build at a deploy", wantC("D", "", 2, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "D", resolve.LabelBuildVersion: "1",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actRecreate, "built by an older SheerGlass"},
		{"older build at a recompose", wantC("D", "", 2, "dep1", "a"),
			running(map[string]string{resolve.LabelConfigHash: "D", resolve.LabelBuildVersion: "1",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actKeep, ""},
		// A container kept across an earlier deploy keeps the deployment
		// label it was created with, while the server sends the app's
		// latest: at a recompose the server carries the stored build, so
		// it is kept.
		{"kept across a deploy, at a recompose", wantC("D", "", 1, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "D", resolve.LabelBuildVersion: "1",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actKeep, ""},
		{"older build, platform", wantC("D", "", 2, "dep2", resolve.PlatformApp),
			running(map[string]string{resolve.LabelConfigHash: "D", resolve.LabelBuildVersion: "1",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: resolve.PlatformApp}), actKeep, ""},
		// A pre-U1 container (no build label) is build 1: kept at build 1,
		// rebuilt at a deploy of a later build.
		{"legacy at a deploy", wantC("D", "L", 1, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "L",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actKeep, ""},
		{"legacy at a deploy of build 2", wantC("D", "L", 2, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "L",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actRecreate, "built by an older SheerGlass"},
		{"legacy at a recompose", wantC("D", "L", 1, "dep1", "a"),
			running(map[string]string{resolve.LabelConfigHash: "L",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actKeep, ""},
		{"unreadable build at a deploy", wantC("D", "", 1, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "D", resolve.LabelBuildVersion: "x",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actRecreate, "built by an older SheerGlass"},
		{"current build at a deploy", wantC("D", "", 1, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "D", resolve.LabelBuildVersion: "1",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actKeep, ""},
		{"pre-U1 server, no build version", wantC("D", "", 0, "dep2", "a"),
			running(map[string]string{resolve.LabelConfigHash: "D",
				resolve.LabelDeployment: "dep1", resolve.LabelApp: "a"}), actKeep, ""},
	}
	for _, tc := range u1 {
		got, why := decide(tc.c, tc.ex, "sha256:i1", false)
		if got != tc.want || why != tc.why {
			t.Errorf("%s: decide = %v %q, want %v %q", tc.name, got, why, tc.want, tc.why)
		}
	}
}

func TestGraceSeconds(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want int
	}{{0, 0}, {1500 * time.Millisecond, 2}, {45 * time.Second, 45}, {time.Second, 1}} {
		if got := graceSeconds(tc.d); got != tc.want {
			t.Errorf("graceSeconds(%v) = %d, want %d", tc.d, got, tc.want)
		}
	}
	if stopGrace(model.Container{}) != DefaultStopGrace || DefaultStopGrace != 30*time.Second {
		t.Errorf("stopGrace of no stop_grace = %v, want 30s", stopGrace(model.Container{}))
	}
	if g := stopGrace(model.Container{StopGrace: 45 * time.Second}); g != 45*time.Second {
		t.Errorf("stopGrace = %v, want 45s", g)
	}
}

func TestStaleListsOnlyManagedContainersNotWanted(t *testing.T) {
	sel := map[string]string{"sheerglass.test": "t1"}
	lab := map[string]string{resolve.LabelManaged: "true", "sheerglass.test": "t1"}
	cs := []container.Summary{
		summary("sg-a-web", lab, container.StateRunning),
		summary("sg-a-old", lab, container.StateExited),
		summary("sg-a-hand", nil, container.StateRunning),
		summary("sg-b-other-test", managedLabels, container.StateRunning),
	}
	got := stale(cs, []model.Container{{Name: "sg-a-web"}}, sel, nil)
	if len(got) != 1 || containerName(got[0]) != "sg-a-old" {
		t.Fatalf("stale = %v, want only sg-a-old", got)
	}
	// An adopted (or already removed) container, listed under its old
	// name, is skipped by id.
	if got := stale(cs, []model.Container{{Name: "sg-a-web"}}, sel, map[string]bool{"id-sg-a-old": true}); len(got) != 0 {
		t.Fatalf("stale with skip = %v, want none", got)
	}
}

func TestLeftovers(t *testing.T) {
	sel := map[string]string{"sheerglass.test": "t1"}
	lab := func(kv ...string) map[string]string {
		l := map[string]string{resolve.LabelManaged: "true", "sheerglass.test": "t1"}
		for i := 0; i+1 < len(kv); i += 2 {
			l[kv[i]] = kv[i+1]
		}
		return l
	}
	next := func(name, of, hash string, state container.ContainerState) container.Summary {
		return summary(name, lab(resolve.LabelNextOf, of, resolve.LabelConfigHash, hash), state)
	}
	want := []model.Container{{Name: "sg-a-web", ConfigHash: "h1"}, {Name: "sg-a-api", ConfigHash: "a1"}}
	web := summary("sg-a-web", lab(resolve.LabelConfigHash, "h0"), container.StateRunning)
	cases := []struct {
		name  string
		all   []container.Summary
		adopt map[string]string // wanted name -> adopted container name
		drop  []string
	}{
		{"a: web absent, running, hash matches", []container.Summary{
			next("sg-a-web-next-deadbeef", "sg-a-web", "h1", container.StateRunning),
		}, map[string]string{"sg-a-web": "sg-a-web-next-deadbeef"}, nil},
		{"b: web present", []container.Summary{
			web, next("sg-a-web-next-deadbeef", "sg-a-web", "h1", container.StateRunning),
		}, nil, []string{"sg-a-web-next-deadbeef"}},
		{"c: web present, hash differs", []container.Summary{
			web, next("sg-a-web-next-deadbeef", "sg-a-web", "h0", container.StateRunning),
		}, nil, []string{"sg-a-web-next-deadbeef"}},
		{"web absent, hash differs: adopted (then rolled)", []container.Summary{
			next("sg-a-web-next-deadbeef", "sg-a-web", "h0", container.StateRunning),
		}, map[string]string{"sg-a-web": "sg-a-web-next-deadbeef"}, nil},
		{"d: unmanaged with the label", []container.Summary{
			summary("sg-a-web-next-deadbeef", map[string]string{resolve.LabelNextOf: "sg-a-web", resolve.LabelConfigHash: "h1"}, container.StateRunning),
		}, nil, nil},
		{"e: a next whose image carries a run label is no run", []container.Summary{
			summary("sg-a-web-next-deadbeef", lab(resolve.LabelNextOf, "sg-a-web", resolve.LabelConfigHash, "h1", resolve.LabelRun, "rn-1"), container.StateRunning),
		}, map[string]string{"sg-a-web": "sg-a-web-next-deadbeef"}, nil},
		{"f: next name without the label", []container.Summary{
			summary("sg-a-web-next-deadbeef", lab(resolve.LabelConfigHash, "h1"), container.StateRunning),
		}, nil, nil},
		{"g: label equal to its own name", []container.Summary{
			next("sg-a-web", "sg-a-web", "h1", container.StateRunning),
		}, nil, nil},
		{"not running", []container.Summary{
			next("sg-a-web-next-deadbeef", "sg-a-web", "h1", container.StateExited),
		}, nil, []string{"sg-a-web-next-deadbeef"}},
		{"next of a service not wanted", []container.Summary{
			next("sg-a-gone-next-deadbeef", "sg-a-gone", "h1", container.StateRunning),
		}, nil, []string{"sg-a-gone-next-deadbeef"}},
		{"an -old- container is never adopted nor dropped (stale removes it)", []container.Summary{
			next("sg-a-web-old-deadbeef", "sg-a-web", "h1", container.StateRunning),
		}, nil, nil},
	}
	for _, c := range cases {
		adopt, drop := leftovers(c.all, want, sel)
		got := map[string]string{}
		for x, s := range adopt {
			got[x] = containerName(s)
		}
		if !maps.Equal(got, c.adopt) {
			t.Errorf("%s: adopt = %v, want %v", c.name, got, c.adopt)
		}
		var dropped []string
		for _, s := range drop {
			dropped = append(dropped, containerName(s))
		}
		if !slices.Equal(dropped, c.drop) {
			t.Errorf("%s: drop = %v, want %v", c.name, dropped, c.drop)
		}
	}

	// Several: the newest is adopted, the others dropped.
	older := next("sg-a-web-next-00000001", "sg-a-web", "h1", container.StateRunning)
	older.Created = 100
	newer := next("sg-a-web-next-00000002", "sg-a-web", "h1", container.StateRunning)
	newer.Created = 200
	adopt, drop := leftovers([]container.Summary{newer, older}, want, sel)
	if s, ok := adopt["sg-a-web"]; !ok || s.ID != newer.ID {
		t.Errorf("adopt = %v, want the newer", adopt)
	}
	if len(drop) != 1 || drop[0].ID != older.ID {
		t.Errorf("drop = %v, want the older", drop)
	}
}

func TestStaleGrace(t *testing.T) {
	want := []model.Container{{Name: "sg-a-web", StopGrace: 45 * time.Second}, {Name: "sg-a-api"}}
	cases := map[string]time.Duration{
		"sg-a-web-old-deadbeef": 45 * time.Second,
		"sg-a-api-old-deadbeef": DefaultStopGrace,
		"sg-a-gone":             0,
		"sg-a-gone-old-x":       0,
	}
	for name, g := range cases {
		if got := staleGrace(summary(name, nil, container.StateRunning), want); got != g {
			t.Errorf("staleGrace(%s) = %v, want %v", name, got, g)
		}
	}
}

func TestNetworkMatchesComparesOnlyPinnedConfig(t *testing.T) {
	v4 := netip.MustParsePrefix("172.28.5.0/24")
	v6 := netip.MustParsePrefix("fd00:28:5::/64")
	n := network.Network{
		EnableIPv6: true,
		IPAM:       network.IPAM{Config: []network.IPAMConfig{{Subnet: v4}, {Subnet: v6}}},
		Labels:     map[string]string{resolve.LabelDeployment: "old"},
	}
	cases := []struct {
		spec model.NetworkSpec
		want bool
	}{
		{model.NetworkSpec{IPv4Subnet: "172.28.5.0/24", IPv6Subnet: "fd00:28:5::/64",
			Labels: map[string]string{resolve.LabelDeployment: "new"}}, true}, // labels never matter
		{model.NetworkSpec{}, true},
		{model.NetworkSpec{IPv4Subnet: "172.28.6.0/24"}, false},
		{model.NetworkSpec{IPv6Subnet: "fd00:28:6::/64"}, false},
	}
	for i, c := range cases {
		if got := networkMatches(c.spec, n); got != c.want {
			t.Errorf("case %d: networkMatches = %v, want %v", i, got, c.want)
		}
	}
	noV6 := n
	noV6.EnableIPv6 = false
	if networkMatches(model.NetworkSpec{IPv6Subnet: "fd00:28:5::/64"}, noV6) {
		t.Error("IPv6 subnet pinned but IPv6 disabled: want mismatch")
	}
}

func TestParseOwner(t *testing.T) {
	for in, want := range map[string][2]int{"1000:1000": {1000, 1000}, "70:0": {70, 0}, "33": {33, 33}} {
		u, g, err := parseOwner(in)
		if err != nil || u != want[0] || g != want[1] {
			t.Errorf("parseOwner(%q) = %d, %d, %v", in, u, g, err)
		}
	}
	for _, bad := range []string{"www-data", "1:x", "-1:0", ":"} {
		if _, _, err := parseOwner(bad); err == nil {
			t.Errorf("parseOwner(%q): no error", bad)
		}
	}
}

func TestHealthConfig(t *testing.T) {
	if healthConfig(nil, 0) != nil {
		t.Error("nil health: want no healthcheck")
	}
	if healthConfig(&model.Health{HTTPPath: "/healthz", Port: 8080}, time.Minute) != nil {
		t.Error("http health is probed by the agent, not Docker")
	}
	h := healthConfig(&model.Health{Cmd: []string{"pg_isready", "-U", "app"}, Retries: 3}, 0)
	if h == nil || !slices.Equal(h.Test, []string{"CMD", "pg_isready", "-U", "app"}) || h.Retries != 3 {
		t.Errorf("exec form: %+v", h)
	}
	if h.StartPeriod != 0 || h.StartInterval != 0 {
		t.Errorf("no start period asked: %+v", h)
	}
	h = healthConfig(&model.Health{Cmd: []string{"CMD-SHELL", "curl -f localhost"}}, 2*time.Minute)
	if h == nil || !slices.Equal(h.Test, []string{"CMD-SHELL", "curl -f localhost"}) {
		t.Errorf("explicit form: %+v", h)
	}
	if h.StartPeriod != 2*time.Minute || h.StartInterval != 2*time.Second {
		t.Errorf("start period: %v interval %v", h.StartPeriod, h.StartInterval)
	}
}

func TestRollMode(t *testing.T) {
	health := &model.Health{HTTPPath: "/", Port: 80}
	nets := []string{"n"}
	cases := []struct {
		name  string
		c     model.Container
		start bool
		why   string
	}{
		{"health and no ports", model.Container{Health: health, Networks: nets}, true, "health check"},
		{"cmd health without networks", model.Container{Health: &model.Health{Cmd: []string{"true"}}}, true, "health check"},
		{"update stop-first", model.Container{Health: health, Networks: nets, Update: model.UpdateStopFirst}, false, "update: stop-first"},
		{"update start-first", model.Container{Health: health, Networks: nets, Update: model.UpdateStartFirst}, true, "health check"},
		{"resource", model.Container{Health: health, Networks: nets, Labels: map[string]string{resolve.LabelResource: "db"}}, false, "a resource keeps one writer"},
		{"stop-first before resource", model.Container{Health: health, Networks: nets, Update: model.UpdateStopFirst,
			Labels: map[string]string{resolve.LabelResource: "db"}}, false, "update: stop-first"},
		{"host port", model.Container{Health: health, Networks: nets, Ports: []model.PortBinding{{HostPort: 0, ContainerPort: 80}, {HostPort: 8443, ContainerPort: 443}}},
			false, "publishes host port 8443"},
		{"host port 0", model.Container{Health: health, Networks: nets, Ports: []model.PortBinding{{HostPort: 0, ContainerPort: 80}}}, true, "health check"},
		{"pinned address", model.Container{Health: health, Networks: nets, IPv4: map[string]string{"sg-edge": "10.0.0.2"}}, false, "pinned address on sg-edge"},
		{"pinned address with alt", model.Container{Health: health, Networks: nets, IPv4: map[string]string{"sg-edge": "10.0.0.2"},
			IPv4Alt: map[string]string{"sg-edge": "10.0.0.5"}}, true, "health check"},
		{"alt on another network", model.Container{Health: health, Networks: nets, IPv4: map[string]string{"sg-edge": "10.0.0.2"},
			IPv4Alt: map[string]string{"other": "10.0.0.5"}}, false, "pinned address on sg-edge"},
		{"no health", model.Container{Networks: nets}, false, "no health check"},
		{"empty health", model.Container{Health: &model.Health{}, Networks: nets}, false, "no health check"},
		{"health NONE", model.Container{Health: &model.Health{Cmd: []string{"NONE"}}, Networks: nets}, false, "no health check"},
		{"http health without networks", model.Container{Health: health}, false, "no health check"},
	}
	for _, tc := range cases {
		start, why := rollMode(tc.c)
		if start != tc.start || why != tc.why {
			t.Errorf("%s: rollMode = %v, %q; want %v, %q", tc.name, start, why, tc.start, tc.why)
		}
	}
}

func TestNextContainer(t *testing.T) {
	c := model.Container{Name: "sg-a-web", Aliases: []string{"web"}, Labels: map[string]string{resolve.LabelConfigHash: "h"},
		IPv4: map[string]string{"n": "10.0.0.2"}}
	n := nextContainer(c, container.Summary{}, "0123abcd")
	if n.Name != "sg-a-web-next-0123abcd" {
		t.Errorf("name %q", n.Name)
	}
	if len(n.Aliases) != 0 {
		t.Errorf("aliases at create %q, want none", n.Aliases)
	}
	if n.Labels[resolve.LabelNextOf] != "sg-a-web" || n.Labels[resolve.LabelConfigHash] != "h" {
		t.Errorf("labels %v", n.Labels)
	}
	if n.IPv4["n"] != "10.0.0.2" {
		t.Errorf("ipv4 %v", n.IPv4)
	}
	if !slices.Equal(c.Aliases, []string{"web"}) {
		t.Errorf("c.Aliases changed: %q", c.Aliases)
	}
	if _, ok := c.Labels[resolve.LabelNextOf]; ok {
		t.Error("c.Labels changed")
	}
	if got := rollAliases(c); !slices.Equal(got, []string{"web", "sg-a-web"}) {
		t.Errorf("rollAliases %q", got)
	}
	if !slices.Equal(c.Aliases, []string{"web"}) {
		t.Errorf("rollAliases changed c.Aliases: %q", c.Aliases)
	}
	c.Aliases = []string{"sg-a-web"}
	if got := rollAliases(c); !slices.Equal(got, []string{"sg-a-web"}) {
		t.Errorf("rollAliases with the name already an alias: %q", got)
	}
}

func TestCheckCommand(t *testing.T) {
	cases := []struct {
		h    *model.Health
		want []string
	}{
		{&model.Health{Cmd: []string{"wget", "-q", "http://127.0.0.1/"}}, []string{"wget", "-q", "http://127.0.0.1/"}},
		{&model.Health{Cmd: []string{"CMD", "pg_isready"}}, []string{"pg_isready"}},
		{&model.Health{Cmd: []string{"CMD-SHELL", "curl -f localhost || exit 1"}}, []string{"/bin/sh", "-c", "curl -f localhost || exit 1"}},
		{&model.Health{Cmd: []string{"NONE"}}, nil},
	}
	for _, tc := range cases {
		hc := healthConfig(tc.h, 0)
		if got := checkCommand(hc.Test); !slices.Equal(got, tc.want) {
			t.Errorf("checkCommand(%q) = %q, want %q", hc.Test, got, tc.want)
		}
	}
}

func TestRollSuffix(t *testing.T) {
	a, b := rollSuffix(), rollSuffix()
	if len(a) != 8 || strings.Trim(a, "0123456789abcdef") != "" || a == b {
		t.Errorf("rollSuffix: %q, %q", a, b)
	}
}

func TestEnvListIsSorted(t *testing.T) {
	got := envList(map[string]string{"B": "2", "A": "1"})
	if !slices.Equal(got, []string{"A=1", "B=2"}) {
		t.Fatalf("envList = %v", got)
	}
}

func publish(s container.Summary, ip string, port uint16) container.Summary {
	var a netip.Addr
	if ip != "" {
		a = netip.MustParseAddr(ip)
	}
	s.Ports = append(s.Ports, container.PortSummary{IP: a, PrivatePort: 80, PublicPort: port, Type: "tcp"})
	return s
}

func TestPortsToCheckSkipsPortsHeldBySameManagedContainer(t *testing.T) {
	existing := map[string]container.Summary{
		"sg-a-web": publish(summary("sg-a-web", managedLabels, container.StateRunning), "0.0.0.0", 8080),
	}
	cs := []model.Container{
		{Name: "sg-a-web", Ports: []model.PortBinding{{HostPort: 8080, ContainerPort: 80}, {HostPort: 8443, ContainerPort: 443}}},
		{Name: "sg-a-api", Ports: []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 9000, ContainerPort: 9000}, {HostPort: 0, ContainerPort: 1}}},
	}
	got := portsToCheck(cs, existing)
	want := []model.PortBinding{{HostPort: 8443, ContainerPort: 443}, {HostIP: "127.0.0.1", HostPort: 9000, ContainerPort: 9000}}
	if !slices.Equal(got, want) {
		t.Fatalf("portsToCheck = %+v, want %+v", got, want)
	}
}

func TestPortHolder(t *testing.T) {
	running := []container.Summary{
		publish(summary("hand-nginx", nil, container.StateRunning), "0.0.0.0", 8080),
		publish(summary("loopback-only", nil, container.StateRunning), "127.0.0.1", 9000),
		publish(summary("stopped", nil, container.StateExited), "0.0.0.0", 7000),
	}
	cases := []struct {
		p    model.PortBinding
		want string
	}{
		{model.PortBinding{HostPort: 8080}, "hand-nginx"},
		{model.PortBinding{HostIP: "100.64.0.1", HostPort: 8080}, "hand-nginx"}, // wildcard holder
		{model.PortBinding{HostPort: 9000}, "loopback-only"},                    // wildcard wanted
		{model.PortBinding{HostIP: "127.0.0.1", HostPort: 9000}, "loopback-only"},
		{model.PortBinding{HostIP: "100.64.0.1", HostPort: 9000}, ""},
		{model.PortBinding{HostPort: 7000}, ""},
		{model.PortBinding{HostPort: 1234}, ""},
	}
	for _, c := range cases {
		if got := portHolder(c.p, running); got != c.want {
			t.Errorf("portHolder(%+v) = %q, want %q", c.p, got, c.want)
		}
	}
}

func TestCheckPortsNamesHolders(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	busy := l.Addr().(*net.TCPAddr).Port
	free := freePort(t)
	running := []container.Summary{publish(summary("hand-nginx", nil, container.StateRunning), "0.0.0.0", 18080)}

	err = checkPorts(context.Background(), running, []model.PortBinding{
		{HostPort: 18080},
		{HostIP: "127.0.0.1", HostPort: busy},
		{HostIP: "127.0.0.1", HostPort: free},
	})
	if err == nil {
		t.Fatal("no error for ports in use")
	}
	msg := err.Error()
	for _, want := range []string{"18080", "hand-nginx", strconv.Itoa(busy), "a host process"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	if strings.Contains(msg, strconv.Itoa(free)) {
		t.Errorf("error %q names free port %d", msg, free)
	}
	if err := checkPorts(context.Background(), running, []model.PortBinding{{HostIP: "127.0.0.1", HostPort: free}}); err != nil {
		t.Fatalf("free port: %v", err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func TestProbeHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusNoContent)
		case "/redirect":
			http.Redirect(w, r, "/broken", http.StatusFound) // 3xx counts; not followed
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	hc := probeClient()
	for path, want := range map[string]string{"/ok": "healthy", "/redirect": "healthy", "/broken": "unhealthy"} {
		if got := probeHTTP(ctx, hc, srv.URL+path); got != want {
			t.Errorf("probe %s = %q, want %q", path, got, want)
		}
	}
	if got := probeHTTP(ctx, hc, "http://127.0.0.1:"+strconv.Itoa(freePort(t))+"/"); got != "unhealthy" {
		t.Errorf("probe of closed port = %q, want unhealthy", got)
	}
}

func TestCheckEnvNamesKeysOnly(t *testing.T) {
	const secret = "hunter2-sentinel"
	if err := checkEnv(map[string]string{"A": secret, "B_2": ""}); err != nil {
		t.Fatalf("valid env: %v", err)
	}
	for _, env := range []map[string]string{
		{"": secret},
		{"A=B": secret},
		{"A": "x\x00" + secret},
	} {
		err := checkEnv(env)
		if err == nil {
			t.Errorf("checkEnv(%q): no error", env)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q contains the value", err)
		}
	}
}

func TestUnmanagedUsersRefusesBeforeAnyRemoval(t *testing.T) {
	sel := map[string]string{"sheerglass.test": "t1"}
	lab := map[string]string{resolve.LabelManaged: "true", "sheerglass.test": "t1"}
	ours := summary("sg-a-web", lab, container.StateRunning)
	hand := summary("hand-run", nil, container.StateRunning)
	otherTest := summary("sg-b-web", managedLabels, container.StateRunning) // managed, other selector
	if err := unmanagedUsers("sg-a-net", []container.Summary{ours}, sel); err != nil {
		t.Fatalf("only managed users: %v", err)
	}
	for _, users := range [][]container.Summary{
		{ours, hand},
		{hand, ours},
		{ours, otherTest},
	} {
		err := unmanagedUsers("sg-a-net", users, sel)
		if err == nil {
			t.Fatalf("users %v: no error", users)
		}
		for _, u := range users {
			if !isManaged(u.Labels, sel) && !strings.Contains(err.Error(), containerName(u)) {
				t.Errorf("error %q does not name %s", err, containerName(u))
			}
		}
		if !strings.Contains(err.Error(), "sg-a-net") {
			t.Errorf("error %q does not name the network", err)
		}
	}
}

func TestCheckPortSpecs(t *testing.T) {
	ok := []model.Container{
		{Name: "a", Ports: []model.PortBinding{{HostPort: 80, ContainerPort: 80}, {HostIP: "127.0.0.1", HostPort: 9000, ContainerPort: 9000}}},
		{Name: "b", Ports: []model.PortBinding{{HostIP: "100.64.0.1", HostPort: 9000, ContainerPort: 1}, {HostPort: 0, ContainerPort: 2}, {HostPort: 0, ContainerPort: 3}}},
	}
	if err := checkPortSpecs(ok); err != nil {
		t.Fatalf("valid ports: %v", err)
	}
	bad := map[string][]model.Container{
		"container port 0":   {{Name: "a", Ports: []model.PortBinding{{HostPort: 80}}}},
		"container port big": {{Name: "a", Ports: []model.PortBinding{{HostPort: 80, ContainerPort: 70000}}}},
		"host port negative": {{Name: "a", Ports: []model.PortBinding{{HostPort: -1, ContainerPort: 80}}}},
		"host port big":      {{Name: "a", Ports: []model.PortBinding{{HostPort: 65536, ContainerPort: 80}}}},
		"host ip":            {{Name: "a", Ports: []model.PortBinding{{HostIP: "not-an-ip", HostPort: 80, ContainerPort: 80}}}},
		"dup across": {
			{Name: "a", Ports: []model.PortBinding{{HostPort: 8080, ContainerPort: 80}}},
			{Name: "b", Ports: []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80}}},
		},
		"dup within": {{Name: "a", Ports: []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80}, {HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 81}}}},
	}
	for name, cs := range bad {
		err := checkPortSpecs(cs)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if !strings.Contains(err.Error(), "container a") && !strings.Contains(err.Error(), "container b") {
			t.Errorf("%s: error %q names no container", name, err)
		}
	}
}

func TestNetworkMatchesComparesPinnedRange(t *testing.T) {
	n := network.Network{IPAM: network.IPAM{Config: []network.IPAMConfig{{
		Subnet: netip.MustParsePrefix("10.254.254.0/24"), IPRange: netip.MustParsePrefix("10.254.254.128/25")}}}}
	if !networkMatches(model.NetworkSpec{IPv4Subnet: "10.254.254.0/24", IPv4Range: "10.254.254.128/25"}, n) {
		t.Error("same subnet and range: want match")
	}
	if networkMatches(model.NetworkSpec{IPv4Subnet: "10.254.254.0/24", IPv4Range: "10.254.254.192/26"}, n) {
		t.Error("other range: want mismatch")
	}
	// sg-edge as a server before 0.11.1 made it: Docker put the gateway at
	// the range's first address. A gateway is never pinned, so it matches
	// and is not recreated.
	oldEdge := network.Network{IPAM: network.IPAM{Config: []network.IPAMConfig{{
		Subnet: netip.MustParsePrefix("10.254.254.0/24"), IPRange: netip.MustParsePrefix("10.254.254.128/25"),
		Gateway: netip.MustParseAddr("10.254.254.128")}}}}
	if !networkMatches(model.NetworkSpec{IPv4Subnet: "10.254.254.0/24", IPv4Range: "10.254.254.128/25"}, oldEdge) {
		t.Error("a network whose gateway is not the first host: want match (no recreate)")
	}
	noRange := network.Network{IPAM: network.IPAM{Config: []network.IPAMConfig{{Subnet: netip.MustParsePrefix("10.254.254.0/24")}}}}
	if networkMatches(model.NetworkSpec{IPv4Subnet: "10.254.254.0/24", IPv4Range: "10.254.254.128/25"}, noRange) {
		t.Error("range pinned but network has none: want mismatch")
	}
}

func TestCheckStaticIPs(t *testing.T) {
	nets := []model.NetworkSpec{
		{Name: "edge", IPv4Subnet: "10.254.254.0/24", IPv4Range: "10.254.254.128/25"},
		{Name: "loose"},
	}
	ok := model.Container{Name: "cfd", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "10.254.254.2"}}
	if err := checkStaticIPs([]model.Container{ok, {Name: "other", Networks: []string{"edge"}}}, nets); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		c    model.Container
		want string
	}{
		{model.Container{Name: "a", Networks: []string{"edge"}, IPv4: map[string]string{"loose": "10.0.0.2"}}, "does not join"},
		{model.Container{Name: "a", Networks: []string{"loose"}, IPv4: map[string]string{"loose": "10.0.0.2"}}, "no pinned IPv4 subnet"},
		{model.Container{Name: "a", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "10.9.9.2"}}, "not in"},
		{model.Container{Name: "a", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "nope"}}, "not an IPv4"},
		{model.Container{Name: "a", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "fd00::2"}}, "not an IPv4"},
		{model.Container{Name: "a", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "10.254.254.0"}}, "network address"},
		{model.Container{Name: "a", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "10.254.254.200"}}, "dynamic range"},
	} {
		err := checkStaticIPs([]model.Container{tc.c}, nets)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err = %v, want %q", tc.c.IPv4, err, tc.want)
		}
	}
	if err := checkStaticIPs([]model.Container{ok, {Name: "twin", Networks: []string{"edge"}, IPv4: ok.IPv4}}, nets); err == nil ||
		!strings.Contains(err.Error(), "also") {
		t.Errorf("same address twice: err = %v", err)
	}
}

// on is a container summary holding addr on network n.
func on(n, addr string) container.Summary {
	return container.Summary{NetworkSettings: &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{
		n: {IPAddress: netip.MustParseAddr(addr)},
	}}}
}

// A rolled container takes the slot its running one does not hold.
func TestSlotFor(t *testing.T) {
	c := model.Container{Name: "sg-cloudflared", Networks: []string{"sg-edge"},
		IPv4: map[string]string{"sg-edge": "10.254.254.2"}, IPv4Alt: map[string]string{"sg-edge": "10.254.254.5"}}
	if got := slotFor(c, on("sg-edge", "10.254.254.2")); !maps.Equal(got, map[string]string{"sg-edge": "10.254.254.5"}) {
		t.Errorf("ex on .2: slot %v, want .5", got)
	}
	if got := slotFor(c, on("sg-edge", "10.254.254.5")); !maps.Equal(got, map[string]string{"sg-edge": "10.254.254.2"}) {
		t.Errorf("ex on .5: slot %v, want .2", got)
	}
	if got := slotFor(c, container.Summary{}); !maps.Equal(got, c.IPv4) {
		t.Errorf("no ex network: slot %v, want the primary", got)
	}
	one := c
	one.IPv4Alt = nil
	if got := slotFor(one, on("sg-edge", "10.254.254.2")); !maps.Equal(got, c.IPv4) {
		t.Errorf("no alternate: slot %v, want the primary", got)
	}
	if got := slotFor(model.Container{}, on("sg-edge", "10.254.254.2")); got != nil {
		t.Errorf("nothing pinned: slot %v, want nil", got)
	}
	if n := nextContainer(c, on("sg-edge", "10.254.254.2"), "0123abcd"); !maps.Equal(n.IPv4, map[string]string{"sg-edge": "10.254.254.5"}) ||
		c.IPv4["sg-edge"] != "10.254.254.2" {
		t.Errorf("nextContainer IPv4 %v (c's %v)", n.IPv4, c.IPv4)
	}
}

// An alternate slot is checked as a pinned address is.
func TestCheckStaticIPsAlt(t *testing.T) {
	nets := []model.NetworkSpec{{Name: "edge", IPv4Subnet: "10.254.254.0/24", IPv4Range: "10.254.254.128/25"}}
	cfd := model.Container{Name: "cfd", Networks: []string{"edge"},
		IPv4: map[string]string{"edge": "10.254.254.2"}, IPv4Alt: map[string]string{"edge": "10.254.254.5"}}
	caddy := model.Container{Name: "caddy", Networks: []string{"edge"}, IPv4: map[string]string{"edge": "10.254.254.3"}}
	if err := checkStaticIPs([]model.Container{cfd, caddy}, nets); err != nil {
		t.Fatal(err)
	}
	dyn := cfd
	dyn.IPv4Alt = map[string]string{"edge": "10.254.254.200"}
	if err := checkStaticIPs([]model.Container{dyn}, nets); err == nil || !strings.Contains(err.Error(), "inside the dynamic range") {
		t.Errorf("alt in the dynamic range: err = %v", err)
	}
	clash := cfd
	clash.IPv4Alt = map[string]string{"edge": "10.254.254.3"}
	for _, cs := range [][]model.Container{{clash, caddy}, {caddy, clash}} {
		if err := checkStaticIPs(cs, nets); err == nil || !strings.Contains(err.Error(), "also wanted by") {
			t.Errorf("alt on caddy's address: err = %v", err)
		}
	}
	self := cfd
	self.IPv4Alt = map[string]string{"edge": "10.254.254.2"}
	if err := checkStaticIPs([]model.Container{self}, nets); err == nil {
		t.Error("alt equal to its own primary was accepted")
	}
	stray := cfd
	stray.IPv4Alt = map[string]string{"loose": "10.254.254.6"}
	if err := checkStaticIPs([]model.Container{stray}, nets); err == nil || !strings.Contains(err.Error(), "does not join") {
		t.Errorf("alt on a network it does not join: err = %v", err)
	}
}

func TestCheckMounts(t *testing.T) {
	platform := map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: resolve.PlatformApp}
	app := map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop"}
	sock := model.Mount{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock", ReadOnly: true}
	const otel = "otel/opentelemetry-collector-contrib:0.120.0"
	allowed := []string{otel}
	ok := []model.Container{
		{Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{sock}},
		{Name: "sg-shop-web", Labels: app, Mounts: []model.Mount{{Volume: "sg-shop-media", ContainerPath: "/data"}}},
	}
	for _, c := range ok {
		if err := checkMounts(c, allowed); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	bad := map[string]model.Container{
		"app container":   {Name: "sg-shop-web", Image: otel, Labels: app, Mounts: []model.Mount{sock}},
		"unlabelled":      {Name: "sg-x", Image: otel, Mounts: []model.Mount{sock}},
		"not allowlisted": {Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{{HostPath: "/etc", ContainerPath: "/etc", ReadOnly: true}}},
		"unclean path":    {Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{{HostPath: "/var/run/../run/docker.sock", ContainerPath: "/s", ReadOnly: true}}},
		"writable":        {Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{{HostPath: "/var/run/docker.sock", ContainerPath: "/s"}}},
		"both":            {Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{{Volume: "v", HostPath: "/var/run/docker.sock", ContainerPath: "/s", ReadOnly: true}}},
		"neither":         {Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{{ContainerPath: "/s"}}},
		"relative target": {Name: "sg-otel", Image: otel, Labels: platform, Mounts: []model.Mount{{HostPath: "/var/run/docker.sock", ContainerPath: "s", ReadOnly: true}}},
		"another image":   {Name: "sg-otel", Image: "alpine:3", Labels: platform, Mounts: []model.Mount{sock}},
		"another tag":     {Name: "sg-otel", Image: "otel/opentelemetry-collector-contrib:latest", Labels: platform, Mounts: []model.Mount{sock}},
	}
	for why, c := range bad {
		err := checkMounts(c, allowed)
		if err == nil {
			t.Errorf("%s: accepted", why)
			continue
		}
		if !strings.Contains(err.Error(), c.Name) {
			t.Errorf("%s: err %q does not name the container", why, err)
		}
	}
}

// The Docker socket is bound only into an image the node's own agent.yaml
// names (docker_socket_images): with none named, a platform container that
// asks for it is refused, whatever the control plane says it is.
func TestSocketOnlyForImagesTheNodeNames(t *testing.T) {
	platform := map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: resolve.PlatformApp}
	sock := model.Mount{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock", ReadOnly: true}
	c := model.Container{Name: "sg-otel", Image: "otel/opentelemetry-collector-contrib:0.120.0", Labels: platform, Mounts: []model.Mount{sock}}
	err := checkMounts(c, nil)
	if err == nil {
		t.Fatal("the socket was bound with no image named in agent.yaml")
	}
	if !strings.Contains(err.Error(), "docker_socket_images") {
		t.Errorf("err %q does not say how to allow it", err)
	}
}

func TestNetworkDiff(t *testing.T) {
	ex := container.Summary{ID: "id-caddy", NetworkSettings: &container.NetworkSettingsSummary{
		Networks: map[string]*network.EndpointSettings{"sg-edge": {}, "sg-a-default": {}, "bridge": {}},
	}}
	managedNets := map[string]bool{"sg-edge": true, "sg-a-default": true}
	c := model.Container{Name: "sg-caddy", Networks: []string{"sg-edge", "sg-b-default"}}
	connect, disconnect := networkDiff(c, ex, managedNets)
	if !slices.Equal(connect, []string{"sg-b-default"}) {
		t.Errorf("connect = %q, want [sg-b-default]", connect)
	}
	if !slices.Equal(disconnect, []string{"sg-a-default"}) {
		t.Errorf("disconnect = %q, want [sg-a-default]", disconnect)
	}
	// Docker's own networks are never left, even if called managed, and
	// an unmanaged network is never left.
	ex.NetworkSettings.Networks["host"] = &network.EndpointSettings{}
	ex.NetworkSettings.Networks["theirs"] = &network.EndpointSettings{}
	managedNets["bridge"], managedNets["host"] = true, true
	_, disconnect = networkDiff(c, ex, managedNets)
	if !slices.Equal(disconnect, []string{"sg-a-default"}) {
		t.Errorf("disconnect = %q, want [sg-a-default] only", disconnect)
	}
	// Already on exactly its networks: nothing to do.
	c.Networks = []string{"sg-a-default", "sg-edge"}
	delete(ex.NetworkSettings.Networks, "theirs")
	if connect, disconnect := networkDiff(c, ex, managedNets); len(connect)+len(disconnect) != 0 {
		t.Errorf("diff = %q, %q, want none", connect, disconnect)
	}
	// No network settings listed: every wanted network is joined, sorted.
	if connect, _ := networkDiff(model.Container{Networks: []string{"sg-b", "sg-a"}}, container.Summary{}, nil); !slices.Equal(connect, []string{"sg-a", "sg-b"}) {
		t.Errorf("connect = %q, want [sg-a sg-b]", connect)
	}
}

func TestLeavesNetworkMode(t *testing.T) {
	ex := container.Summary{ID: "id-web", NetworkSettings: &container.NetworkSettingsSummary{
		Networks: map[string]*network.EndpointSettings{"sg-a-default": {}, "sg-edge": {}},
	}}
	ex.HostConfig.NetworkMode = "sg-a-default"
	managedNets := map[string]bool{"sg-edge": true, "sg-a-default": true}
	if leavesNetworkMode(model.Container{Networks: []string{"sg-a-default"}}, ex, managedNets) {
		t.Error("leaving another network counts as leaving the network mode")
	}
	if !leavesNetworkMode(model.Container{Networks: []string{"sg-edge"}}, ex, managedNets) {
		t.Error("leaving the network mode not reported")
	}
	// A network mode SheerGlass does not manage is never left.
	delete(managedNets, "sg-a-default")
	if leavesNetworkMode(model.Container{Networks: []string{"sg-edge"}}, ex, managedNets) {
		t.Error("an unmanaged network mode counts as left")
	}
	ex.HostConfig.NetworkMode = ""
	if leavesNetworkMode(model.Container{}, ex, map[string]bool{"sg-edge": true, "sg-a-default": true}) {
		t.Error("no network mode counts as left")
	}
}
