//go:build docker

package docker

import (
	"bytes"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// rollAssignment is web (nginx, health by wget every second) with hash h
// on its own network.
func (e *env) rollAssignment(hash string, health []string) (*model.Assignment, string) {
	v4, _ := subnet()
	return e.rollAssignmentOn(hash, health, v4)
}

// rollAssignmentOn is rollAssignment on a network with IPv4 subnet v4
// ("" lets Docker pick one).
func (e *env) rollAssignmentOn(hash string, health []string, v4 string) (*model.Assignment, string) {
	net := e.name("n")
	web := e.web(hash)
	web.Networks, web.Aliases = []string{net}, []string{"web"}
	web.Health = &model.Health{Cmd: health, Interval: time.Second, Timeout: 2 * time.Second, Retries: 2}
	return &model.Assignment{
		Containers: []model.Container{web},
		Networks:   []model.NetworkSpec{{Name: net, IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "n")}},
	}, net
}

var wgetHealth = []string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"}

// probe starts an unmanaged busybox on net (only the test label) that GETs
// url every 100 ms and prints FAIL for each failure, OK for each success.
func (e *env) probe(name, net, url string) string {
	e.t.Helper()
	if _, err := e.d.ensureImage(e.ctx, plainImage, ""); err != nil {
		e.t.Fatal(err)
	}
	script := "while true; do if wget -q -T 2 -O /dev/null " + url + " 2>/tmp/err; then echo OK; else echo FAIL $(date +%s) $(cat /tmp/err); fi; sleep 0.1; done"
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name,
		Config:     &container.Config{Image: plainImage, Cmd: []string{"sh", "-c", script}, Labels: map[string]string{testLabel: e.id}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(net)}})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		e.t.Fatal(err)
	}
	return r.ID
}

func (e *env) logs(id string) string {
	e.t.Helper()
	rc, err := e.d.cli.ContainerLogs(e.ctx, id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		e.t.Fatal(err)
	}
	defer rc.Close()
	var out bytes.Buffer
	if _, err := stdcopy.StdCopy(&out, &out, rc); err != nil && err != io.EOF {
		e.t.Fatal(err)
	}
	return out.String()
}

// nextLeft lists the containers of this test carrying LabelNextOf.
func (e *env) nextLeft() []string {
	e.t.Helper()
	f := make(client.Filters).Add("label", testLabel+"="+e.id)
	cs, err := e.d.cli.ContainerList(e.ctx, client.ContainerListOptions{All: true, Filters: f})
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, c := range cs.Items {
		if c.Labels[resolve.LabelNextOf] != "" { // every container has the key (withOwnLabels)
			out = append(out, containerName(c))
		}
	}
	return out
}

var ipv4RE = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

func TestRollStartsNewBeforeStoppingOld(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, net := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(name).ID
	probe := e.probe(e.name("probe"), net, "http://"+name+"/")
	// The alias probe measures the accepted drain gap: the old container
	// keeps its aliases until it exits (docs/follow-ups.md).
	aliasProbe := e.probe(e.name("aprobe"), net, "http://web/")
	// The probes reach web before the roll starts.
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(e.logs(probe), "OK") || !strings.Contains(e.logs(aliasProbe), "OK") {
		if time.Now().After(deadline) {
			t.Fatalf("probes never reached web: %q / %q", e.logs(probe), e.logs(aliasProbe))
		}
		time.Sleep(200 * time.Millisecond)
	}
	// The new container keeps its address when it rejoins with the aliases.
	var nextIP string
	e.d.beforeReconnect = func(id string) {
		if ep := e.inspect(id).NetworkSettings.Networks[net]; ep != nil {
			nextIP = ep.IPAddress.String()
		}
	}

	a.Containers[0].ConfigHash = "h2"
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply h2: %v (events %q)", err, rep.Events)
	}
	t.Logf("events: %q (roll ended %d)", rep.Events, time.Now().Unix())
	time.Sleep(time.Second) // the probe keeps going after the roll

	after := e.inspect(name)
	if after.ID == before {
		t.Fatal("not rolled: same id")
	}
	if e.exists(before) {
		t.Error("the old container still exists")
	}
	if !after.State.Running || after.Config.Labels[resolve.LabelConfigHash] != "h2" {
		t.Errorf("new container: running %v hash %q", after.State.Running, after.Config.Labels[resolve.LabelConfigHash])
	}
	if !slices.ContainsFunc(rep.Events, func(s string) bool { return strings.Contains(s, "rolled container "+name+" start-first") }) {
		t.Errorf("no roll event: %q", rep.Events)
	}
	if ep := after.NetworkSettings.Networks[net]; ep == nil || !containsStr(ep.Aliases, "web") || !containsStr(ep.Aliases, name) {
		t.Errorf("new container's endpoint on %s: %+v", net, ep)
	}
	// Only a roll's new container gets a start period.
	if hc := after.Config.Healthcheck; hc == nil || hc.StartPeriod != e.d.HealthWait || hc.StartInterval != 2*time.Second {
		t.Errorf("new container's healthcheck: %+v", hc)
	}
	// The rolled container keeps LabelNextOf (its own name now, which a
	// leftover never has); no temporary name is left.
	for _, n := range e.nextLeft() {
		if n != name {
			t.Errorf("temporary container left: %s", n)
		}
	}
	logs := e.logs(probe)
	if n := strings.Count(logs, "FAIL"); n != 0 {
		var fails []string
		for _, l := range strings.Split(logs, "\n") {
			if strings.HasPrefix(l, "FAIL") {
				fails = append(fails, l)
			}
		}
		t.Errorf("probe failed %d times during the roll (OK %d): %q", n, strings.Count(logs, "OK"), fails)
	}

	alogs := e.logs(aliasProbe)
	t.Logf("alias probe (not asserted): %d FAIL, %d OK", strings.Count(alogs, "FAIL"), strings.Count(alogs, "OK"))

	newIP := after.NetworkSettings.Networks[net].IPAddress.String()
	if nextIP == "" || nextIP != newIP {
		t.Errorf("new container's address before rejoining %q, after %q", nextIP, newIP)
	}
	// The trailing dot keeps the host's search domains (a CI runner's
	// cloud domain) out of the lookup: busybox's nslookup fails when a
	// name with a search domain appended is not found.
	code, out := e.rawExec(probe, []string{"sh", "-c", "getent hosts " + name + ". 2>/dev/null || nslookup " + name + "."})
	if code != 0 {
		t.Fatalf("resolve %s: exit %d: %s", name, code, out)
	}
	var ips []string
	for _, ip := range ipv4RE.FindAllString(out, -1) {
		if ip != "127.0.0.11" && !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	if !slices.Equal(ips, []string{newIP}) {
		t.Errorf("%s resolves to %q, want only the new container's %s (output %q)", name, ips, newIP, out)
	}
}

func TestRollUnhealthyKeepsOld(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 10 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(name).ID

	a.Containers[0].ConfigHash = "h2"
	a.Containers[0].Health.Cmd = []string{"false"}
	// The app is held back with the reason; the apply goes on.
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil || !strings.Contains(rep.Held[name], "not healthy after") {
		t.Fatalf("apply h2: err %v, held %q, want held: not healthy after", err, rep.Held)
	}
	t.Logf("held: %v; events %q", rep.Held[name], rep.Events)
	now := e.inspect(name)
	if now.ID != before || !now.State.Running {
		t.Errorf("old container: same id %v running %v", now.ID == before, now.State.Running)
	}
	if left := e.nextLeft(); len(left) > 0 {
		t.Errorf("-next- containers left: %q", left)
	}
	found := false
	for _, o := range rep.Containers {
		if o.Name == name {
			found = true
			if o.Error == "" {
				t.Errorf("report for %s carries no error: %+v", name, o)
			}
		}
	}
	if !found {
		t.Errorf("no report entry for %s: %+v", name, rep.Containers)
	}
}

func TestStopFirstForResource(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	a.Containers[0].Labels = e.labels(resolve.LabelResource, "db")
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(name).ID
	a.Containers[0].ConfigHash = "h2"
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	want := "recreated container " + name + " stop-first (config changed; a resource keeps one writer)"
	if !slices.Contains(rep.Events, want) {
		t.Errorf("events %q, want %q", rep.Events, want)
	}
	after := e.inspect(name)
	if after.ID == before || !after.State.Running {
		t.Errorf("not recreated: same id %v running %v", after.ID == before, after.State.Running)
	}
	if hc := after.Config.Healthcheck; hc == nil || hc.StartPeriod != 0 || hc.StartInterval != 0 {
		t.Errorf("a stop-first container got a start period: %+v", hc)
	}
}

func TestStopFirstWhenNotRunning(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStop(e.ctx, name, client.ContainerStopOptions{}); err != nil {
		t.Fatal(err)
	}
	a.Containers[0].ConfigHash = "h2"
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	want := "recreated container " + name + " stop-first (config changed; not running)"
	if !slices.Contains(rep.Events, want) {
		t.Errorf("events %q, want %q", rep.Events, want)
	}
}

// TestRollOnNetworkWithoutSubnet rolls on a network whose subnet Docker
// picked: the new container rejoins (with its address where Docker takes
// one, else unpinned) and the roll succeeds.
func TestRollOnNetworkWithoutSubnet(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, net := e.rollAssignmentOn("h1", wgetHealth, "")
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	var nextIP string
	e.d.beforeReconnect = func(id string) {
		if ep := e.inspect(id).NetworkSettings.Networks[net]; ep != nil {
			nextIP = ep.IPAddress.String()
		}
	}
	a.Containers[0].ConfigHash = "h2"
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply h2: %v (events %q)", err, rep.Events)
	}
	after := e.inspect(name)
	if !after.State.Running || after.Config.Labels[resolve.LabelConfigHash] != "h2" {
		t.Fatalf("new container: running %v hash %q", after.State.Running, after.Config.Labels[resolve.LabelConfigHash])
	}
	ep := after.NetworkSettings.Networks[net]
	if ep == nil || !containsStr(ep.Aliases, name) {
		t.Fatalf("endpoint %+v", ep)
	}
	t.Logf("address before rejoining %s, after %s", nextIP, ep.IPAddress)
}

// TestRollLongIntervalCheck rolls a service whose Docker check runs every
// 5 minutes: StartInterval gets it healthy, and the fresh check after it
// rejoins its networks is run by exec rather than waited for.
func TestRollLongIntervalCheck(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	a.Containers[0].Health.Interval = 5 * time.Minute
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(name).ID
	a.Containers[0].ConfigHash = "h2"
	start := time.Now()
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply h2: %v (events %q)", err, rep.Events)
	}
	t.Logf("rolled in %v", time.Since(start).Round(time.Millisecond))
	after := e.inspect(name)
	if after.ID == before || after.Config.Labels[resolve.LabelConfigHash] != "h2" || !after.State.Running {
		t.Errorf("not rolled: same id %v hash %q running %v", after.ID == before, after.Config.Labels[resolve.LabelConfigHash], after.State.Running)
	}
	if !slices.ContainsFunc(rep.Events, func(s string) bool { return strings.Contains(s, "rolled container "+name+" start-first") }) {
		t.Errorf("no roll event: %q", rep.Events)
	}
}

// leftoverNext creates (and starts) c's roll container under
// <name>-next-<suffix> with hash h, as a roll left it when it crashed:
// answering to the service's aliases (after it rejoined its networks) when
// withAliases, else with none (before). c's network must exist.
func (e *env) leftoverNext(c model.Container, suffix, h string, withAliases bool) (string, string) {
	e.t.Helper()
	c.ConfigHash = h
	n := nextContainer(c, container.Summary{}, suffix)
	if withAliases {
		n.Aliases = rollAliases(c)
	}
	id, err := e.d.create(e.ctx, n, nil, fileSet{}, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return id, n.Name
}

func hasEvent(events []string, prefix string) bool {
	return slices.ContainsFunc(events, func(s string) bool { return strings.HasPrefix(s, prefix) })
}

func TestApplyAdoptsUnfinishedNext(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, net := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	// The network only: web is absent, as after a crash between the roll's
	// two renames.
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Networks: a.Networks}); err != nil {
		t.Fatal(err)
	}
	id, next := e.leftoverNext(a.Containers[0], "deadbeef", "h1", true)

	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	if want := "adopted container " + next + " as " + name; !slices.Contains(rep.Events, want) {
		t.Errorf("events %q, want %q", rep.Events, want)
	}
	if hasEvent(rep.Events, "created container") || hasEvent(rep.Events, "removed") {
		t.Errorf("adoption also created or removed: %q", rep.Events)
	}
	got := e.inspect(name)
	if got.ID != id || !got.State.Running {
		t.Errorf("%s: same id %v running %v", name, got.ID == id, got.State.Running)
	}
	if ep := got.NetworkSettings.Networks[net]; ep == nil || !containsStr(ep.Aliases, "web") {
		t.Errorf("endpoint %+v", ep)
	}
	if e.exists(next) {
		t.Errorf("%s still exists", next)
	}
	for _, n := range e.nextLeft() {
		if n != name {
			t.Errorf("temporary container left: %s", n)
		}
	}
	// It stays: the next apply keeps it.
	rep, err = e.d.Apply(e.ctx, a)
	if err != nil || len(rep.Events) != 0 || e.inspect(name).ID != id {
		t.Errorf("second apply: %v %q", err, rep.Events)
	}
}

// TestApplyAdoptsUnfinishedNextThenRolls: with web absent, a serving
// leftover of an older hash is adopted all the same, then rolled
// start-first to the wanted hash.
func TestApplyAdoptsUnfinishedNextThenRolls(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Networks: a.Networks}); err != nil {
		t.Fatal(err)
	}
	id, next := e.leftoverNext(a.Containers[0], "deadbeef", "h2", true)

	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	if want := "adopted container " + next + " as " + name; !slices.Contains(rep.Events, want) {
		t.Errorf("events %q, want %q", rep.Events, want)
	}
	if !hasEvent(rep.Events, "rolled container "+name+" start-first") {
		t.Errorf("events %q, want a start-first roll", rep.Events)
	}
	got := e.inspect(name)
	if got.ID == id || !got.State.Running || got.Config.Labels[resolve.LabelConfigHash] != "h1" {
		t.Errorf("%s: same id %v running %v hash %q", name, got.ID == id, got.State.Running, got.Config.Labels[resolve.LabelConfigHash])
	}
	if e.exists(id) {
		t.Error("the adopted leftover still exists after the roll")
	}
	for _, n := range e.nextLeft() {
		if n != name {
			t.Errorf("temporary container left: %s", n)
		}
	}
}

// TestApplyRemovesUnfinishedNextWithoutAliases: a leftover that never took
// the service's aliases (a crash before it was healthy) is not adopted;
// the service is created as usual.
func TestApplyRemovesUnfinishedNextWithoutAliases(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Networks: a.Networks}); err != nil {
		t.Fatal(err)
	}
	id, next := e.leftoverNext(a.Containers[0], "deadbeef", "h1", false)
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	want := "removed leftover container " + next + " (an unfinished update of " + name + ")"
	if !slices.Contains(rep.Events, want) || !slices.Contains(rep.Events, "created container "+name) {
		t.Errorf("events %q, want %q and created", rep.Events, want)
	}
	if e.exists(id) || e.inspect(name).ID == id {
		t.Error("the leftover was kept")
	}
}

func TestApplyDropsUnfinishedNext(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(name).ID
	id, next := e.leftoverNext(a.Containers[0], "deadbeef", "h2", true)

	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	want := "removed leftover container " + next + " (an unfinished update of " + name + ")"
	if !slices.Contains(rep.Events, want) {
		t.Errorf("events %q, want %q", rep.Events, want)
	}
	if hasEvent(rep.Events, "removed container") {
		t.Errorf("stale removed the leftover again: %q", rep.Events)
	}
	if e.exists(id) {
		t.Error("the leftover still exists")
	}
	if got := e.inspect(name); got.ID != before || !got.State.Running {
		t.Errorf("web: same id %v running %v", got.ID == before, got.State.Running)
	}
}

// TestApplyRemovesLeftoverOld: a roll's old container left running beside
// a working web (a crash before it was removed) is removed as stale, never
// adopted, and web is kept.
func TestApplyRemovesLeftoverOld(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 20 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(name).ID
	// An old container that had itself been rolled carries LabelNextOf.
	old := a.Containers[0]
	old.ConfigHash = "h1"
	old.Name = name + "-old-deadbeef"
	old.Labels = maps.Clone(old.Labels)
	old.Labels[resolve.LabelNextOf] = name
	oldID, err := e.d.create(e.ctx, old, nil, fileSet{}, 0)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	if want := "removed container " + old.Name + " (not in the assignment)"; !slices.Equal(rep.Events, []string{want}) {
		t.Errorf("events %q, want only %q", rep.Events, want)
	}
	if e.exists(oldID) {
		t.Error("the old container still exists")
	}
	if got := e.inspect(name); got.ID != before || !got.State.Running {
		t.Errorf("web: same id %v running %v", got.ID == before, got.State.Running)
	}
}

// filesDirs lists the files directories of container name under the data
// root: <name> and <name>@<suffix>.
func (e *env) filesDirs(name string) []string {
	e.t.Helper()
	entries, err := os.ReadDir(filepath.Join(e.root, "platform"))
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, en := range entries {
		if en.Name() == name || strings.HasPrefix(en.Name(), name+"@") {
			out = append(out, filepath.Join(e.root, "platform", en.Name()))
		}
	}
	return out
}

// A roll writes the new container's files to a directory of its own. One
// whose new container never gets healthy leaves the old container's files
// as they were; a successful one leaves exactly one files directory for
// the service, the one the container mounts, where a Reload file of the
// kept container is then rewritten.
func TestRollFilesDirectory(t *testing.T) {
	e := newEnv(t)
	e.d.HealthWait = 15 * time.Second
	a, _ := e.rollAssignment("h1", wgetHealth)
	const page = "/usr/share/nginx/html/index.html"
	setPage := func(content string) {
		a.Containers[0].Files = []model.File{{Path: page, Content: []byte(content), Reload: true}}
	}
	setPage("v1")
	name := a.Containers[0].Name
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	cat := func(id string) string {
		t.Helper()
		code, out := e.rawExec(id, []string{"cat", page})
		if code != 0 {
			t.Fatalf("cat %s in %s: exit %d: %s", page, id, code, out)
		}
		return out
	}
	mountOf := func(id string) string {
		t.Helper()
		for _, m := range e.inspect(id).Mounts {
			if m.Destination == path.Dir(page) {
				return filepath.Clean(m.Source)
			}
		}
		t.Fatalf("%s mounts nothing at %s", id, path.Dir(page))
		return ""
	}
	before := e.inspect(name).ID
	if dirs := e.filesDirs(name); len(dirs) != 1 || dirs[0] != mountOf(before) {
		t.Fatalf("files directories %q, the container mounts %s", dirs, mountOf(before))
	}

	// A roll that fails: the old container's files are untouched.
	a.Containers[0].ConfigHash = "h2"
	a.Containers[0].Health.Cmd = []string{"false"}
	setPage("v2")
	if rep, err := e.d.Apply(e.ctx, a); err != nil || !strings.Contains(rep.Held[name], "not healthy after") {
		t.Fatalf("apply h2: err %v, held %q, want held: not healthy after", err, rep.Held)
	}
	if now := e.inspect(name); now.ID != before || !now.State.Running {
		t.Fatalf("old container not kept: same id %v, running %v", now.ID == before, now.State.Running)
	}
	if got := cat(before); got != "v1" {
		t.Errorf("the kept container sees %q, want v1", got)
	}
	dirs := e.filesDirs(name)
	if len(dirs) != 1 || dirs[0] != mountOf(before) {
		t.Errorf("after the failed roll: files directories %q, the container mounts %s", dirs, mountOf(before))
	}
	if b, err := os.ReadFile(filepath.Join(mountOf(before), "index.html")); err != nil || string(b) != "v1" {
		t.Errorf("the old container's file on the host: %q, %v", b, err)
	}

	// A roll that succeeds: one directory, the new container's.
	a.Containers[0].ConfigHash = "h3"
	a.Containers[0].Health.Cmd = wgetHealth
	setPage("v3")
	if rep, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatalf("apply h3: %v (events %q)", err, rep.Events)
	}
	after := e.inspect(name).ID
	if after == before {
		t.Fatal("not rolled")
	}
	dirs = e.filesDirs(name)
	if len(dirs) != 1 || dirs[0] != mountOf(after) || !strings.Contains(filepath.Base(dirs[0]), "@") {
		t.Fatalf("after the roll: files directories %q, the container mounts %s", dirs, mountOf(after))
	}
	if got := cat(after); got != "v3" {
		t.Errorf("the new container sees %q, want v3", got)
	}

	// A Reload change keeps the container and rewrites its own directory.
	setPage("v4")
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply v4: %v", err)
	}
	if e.inspect(name).ID != after {
		t.Fatalf("a Reload change replaced the container (events %q)", rep.Events)
	}
	if got := cat(after); got != "v4" {
		t.Errorf("the kept container sees %q after a Reload change, want v4 (events %q)", got, rep.Events)
	}
	if dirs := e.filesDirs(name); len(dirs) != 1 {
		t.Errorf("after the Reload change: files directories %q", dirs)
	}
}
